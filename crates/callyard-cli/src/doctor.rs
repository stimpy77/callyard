//! `callyard doctor` diagnostic command (`M6-02`, `M1`, `M2`, `M3`, `H9`).
//!
//! Runs comprehensive non-disruptive local diagnostics (and optional `--live` disposable
//! end-to-end smoke test) without ever touching live user memberships or sending real-member mail:
//! - Displays active guardrail mode (`standard`/`relaxed`/`yolo`) and telemetry posture.
//! - Reports per-harness status distinguishing **`ok`**, **`not_yet_tested`**, and **`broken`**,
//!   along with actual (weakest active) **isolation labels** (`H9`, `ADR-0007`, `ADR-0013`).
//! - Fails closed on non-connect RPC errors (`M1`: falls back to offline read-only SQLite ONLY
//!   when `broker.sock` is absent or fails with `ConnectBeforeSend`, never writing to or
//!   migrating the live DB).
//! - `--live` runs a genuine isolated disposable end-to-end cycle (temporary on-disk SQLite +
//!   `Broker`: register two disposable sessions -> join `@doc-a`/`@doc-b` -> send Type-2 request
//!   -> claim & accept delivery -> reply -> verify obligation closed -> clean teardown, `M2`).

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use callyard_daemon::{
    BROKER_SOCK_NAME, Broker, BrokerConfig, DB_FILE_NAME, OperatorProbe, OperatorTerminalVerdict,
    PeerCreds, SelfCheckPaths, SocketChannel, default_runtime_dir, default_state_dir,
    now_epoch_secs, run_non_disruptive_self_check_readonly,
};
use callyard_protocol::{
    CallerClaim, GuardrailMode, MessageType, RpcMethod, RpcRequest, RpcResult, SelfCheckReport,
};
use callyard_store::Store;
use callyard_telemetry::{
    TELEMETRY_TRANSPORT_NOTICE, TelemetryAttrValue, TelemetryEvent, TelemetryPolicy,
    encode_otlp_traces_json, sanitize_event,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::client::{BrokerClient, ClientError};

/// Full structured diagnostic report emitted by `callyard doctor --json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorReport {
    pub daemon_reachable: bool,
    pub guardrails_mode: GuardrailMode,
    pub bang_shell_session_auth: Option<bool>,
    pub telemetry_enabled: bool,
    pub telemetry_transport_notice: String,
    pub otel_redaction_self_check_ok: bool,
    pub disposable_live_smoke_ok: Option<bool>,
    pub self_check: SelfCheckReport,
}

/// Runs `callyard doctor` (`M6-02`) without touching live user memberships.
#[allow(clippy::too_many_lines)]
pub fn run_doctor(live_disposable: bool, as_json: bool, out: &mut impl Write) -> ExitCode {
    let runtime_dir = default_runtime_dir();
    let state_dir = default_state_dir();
    let report = collect_doctor_report(&runtime_dir, &state_dir, live_disposable);

    if as_json {
        let _ = writeln!(
            out,
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string())
        );
    } else {
        let _ = writeln!(out, "Callyard Doctor");
        let _ = writeln!(
            out,
            "  daemon reachable: {}",
            if report.daemon_reachable {
                "yes"
            } else {
                "no (offline local check)"
            }
        );
        let _ = writeln!(
            out,
            "  guardrails mode:  {}",
            report.guardrails_mode.as_str()
        );
        let _ = writeln!(
            out,
            "  bang-shell auth:  {}",
            match report.bang_shell_session_auth {
                Some(true) =>
                    "enabled (HOST OVERRIDE: `!` subshells may auth as speaking sessions)",
                Some(false) => "off (strict ADR-0008 default)",
                None => "unknown (config unavailable)",
            }
        );
        let _ = writeln!(
            out,
            "  telemetry:        {} ({})",
            if report.telemetry_enabled {
                "enabled (opt-in outbound OTLP)"
            } else {
                "off (default)"
            },
            report.telemetry_transport_notice
        );
        let _ = writeln!(
            out,
            "  OTel redaction:   {}",
            if report.otel_redaction_self_check_ok {
                "ok"
            } else {
                "broken"
            }
        );
        let _ = writeln!(
            out,
            "  socket hygiene:   {}",
            if report.self_check.socket_dir_ok {
                "ok"
            } else {
                "broken"
            }
        );
        let _ = writeln!(
            out,
            "  SQLite WAL/FULL:  {}",
            if report.self_check.sqlite_ok {
                "ok"
            } else {
                "broken"
            }
        );
        if let Some(live_ok) = report.disposable_live_smoke_ok {
            let _ = writeln!(
                out,
                "  disposable smoke: {}",
                if live_ok { "ok" } else { "broken" }
            );
        }
        let _ = writeln!(
            out,
            "  overall status:   {}",
            report.self_check.overall_status
        );
        let _ = writeln!(out, "  harnesses:");
        for h in &report.self_check.harnesses {
            let ver = h.version.as_deref().unwrap_or("unseen");
            let _ = writeln!(
                out,
                "    - {} [{}] (version={}): {} — {}",
                h.harness, h.status, ver, h.isolation_label, h.detail
            );
        }
        if !report.self_check.broken_reasons.is_empty() {
            let _ = writeln!(out, "  broken details:");
            for r in &report.self_check.broken_reasons {
                let _ = writeln!(out, "    ! {r}");
            }
        }
    }

    let ok = report.self_check.overall_status != "broken"
        && report.otel_redaction_self_check_ok
        && report.disposable_live_smoke_ok.unwrap_or(true);
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// Collects a [`DoctorReport`] for the specified runtime & state directories (`M1`).
///
/// Falls back to offline read-only inspection ONLY when `broker.sock` does not exist or fails
/// with [`ClientError::ConnectBeforeSend`]. Any authorization, endpoint-hygiene, timeout, or
/// protocol error fails closed (`overall_status = "broken"`) without bypassing operator checks
/// or opening the live database.
#[allow(clippy::too_many_lines)]
pub fn collect_doctor_report(
    runtime_dir: &Path,
    state_dir: &Path,
    live_disposable: bool,
) -> DoctorReport {
    let broker_sock = runtime_dir.join(BROKER_SOCK_NAME);
    let mut daemon_reachable = false;
    let mut bang_shell_session_auth: Option<bool> = None;
    let mut self_check_opt: Option<SelfCheckReport> = None;
    let mut rpc_failure_reason: Option<String> = None;

    if broker_sock.exists() {
        let client = BrokerClient::new(broker_sock);
        match client.call(false, CallerClaim::default(), RpcMethod::SelfCheckStatus) {
            Ok(RpcResult::SelfCheck(rep)) => {
                daemon_reachable = true;
                self_check_opt = Some(rep);
                if let Ok(RpcResult::Config {
                    auth_bang_shell_session_auth,
                    ..
                }) = client.call(false, CallerClaim::default(), RpcMethod::ConfigList)
                {
                    bang_shell_session_auth = auth_bang_shell_session_auth;
                }
            }
            Ok(other) => {
                rpc_failure_reason = Some(format!(
                    "unexpected daemon response to SelfCheckStatus: {other:?}"
                ));
            }
            Err(ClientError::ConnectBeforeSend(_)) => {
                // Daemon genuinely offline -> safe to fall back to read-only local check.
            }
            Err(err) => {
                // `M1`: Fail closed on Forbidden/NotOperatorTerminal/EndpointInvalid/Timeout/etc.
                rpc_failure_reason = Some(format!("daemon self-check RPC failed: {err}"));
            }
        }
    }

    let self_check = if let Some(rep) = self_check_opt {
        rep
    } else if let Some(err_reason) = rpc_failure_reason {
        SelfCheckReport {
            checked_at: now_epoch_secs(),
            trigger: "doctor_rpc_error".to_string(),
            overall_status: "broken".to_string(),
            guardrails_mode: GuardrailMode::Standard,
            telemetry_enabled: false,
            socket_dir_ok: false,
            sqlite_ok: false,
            harnesses: Vec::new(),
            broken_reasons: vec![err_reason],
        }
    } else {
        let paths = SelfCheckPaths::from_env(runtime_dir.to_path_buf(), state_dir.to_path_buf());
        let db_path = state_dir.join(DB_FILE_NAME);
        // `M1`: Strictly read-only open when offline; never run migrations or write meta!
        let store = if db_path.exists() {
            Store::open_readonly(&db_path).ok()
        } else {
            Store::open_in_memory().ok()
        };
        if let Some(st) = store {
            let gm = st
                .persisted_guardrails_mode()
                .unwrap_or(GuardrailMode::Standard);
            bang_shell_session_auth = st.bang_shell_session_auth().ok();
            let tel_enabled = st
                .get_meta_value("telemetry_policy_json")
                .ok()
                .flatten()
                .and_then(|s| serde_json::from_str::<TelemetryPolicy>(&s).ok())
                .is_some_and(|p| p.enabled);
            run_non_disruptive_self_check_readonly(
                &st,
                &paths,
                gm,
                tel_enabled,
                "doctor_local_offline",
                now_epoch_secs(),
            )
        } else {
            SelfCheckReport {
                checked_at: now_epoch_secs(),
                trigger: "doctor_local_offline".to_string(),
                overall_status: "broken".to_string(),
                guardrails_mode: GuardrailMode::Standard,
                telemetry_enabled: false,
                socket_dir_ok: false,
                sqlite_ok: false,
                harnesses: Vec::new(),
                broken_reasons: vec![format!(
                    "failed to open SQLite store read-only at {}",
                    db_path.display()
                )],
            }
        }
    };

    let otel_redaction_self_check_ok = verify_otel_redaction_in_memory();
    let disposable_live_smoke_ok = if live_disposable {
        Some(run_disposable_live_e2e_smoke())
    } else {
        None
    };

    DoctorReport {
        daemon_reachable,
        guardrails_mode: self_check.guardrails_mode,
        bang_shell_session_auth,
        telemetry_enabled: self_check.telemetry_enabled,
        telemetry_transport_notice: TELEMETRY_TRANSPORT_NOTICE.to_string(),
        otel_redaction_self_check_ok,
        disposable_live_smoke_ok,
        self_check,
    }
}

fn verify_otel_redaction_in_memory() -> bool {
    let sentinel = "sk-proj-DOCTOR_SYNTHETIC_SECRET_999999";
    let mut structural = BTreeMap::new();
    structural.insert(
        "callyard.event_kind".to_string(),
        TelemetryAttrValue::String("doctor_check".to_string()),
    );
    let ev = TelemetryEvent {
        span_name: "callyard.doctor".to_string(),
        structural,
        message_body: Some(sentinel.to_string()),
        free_text_error: Some(format!("err with {sentinel}")),
        ..TelemetryEvent::default()
    };
    let span = sanitize_event(&ev, &TelemetryPolicy::default());
    let json =
        serde_json::to_string(&encode_otlp_traces_json("callyard", &[span])).unwrap_or_default();
    json.contains("doctor_check") && !json.contains(sentinel)
}

struct DisposableDirGuard(PathBuf);
impl Drop for DisposableDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct DisposableDoctorProbe;
impl OperatorProbe for DisposableDoctorProbe {
    fn check_current_process(&self) -> OperatorTerminalVerdict {
        OperatorTerminalVerdict::allowed(10, "/dev/ttys001")
    }
    fn check_peer_pid(&self, _pid: u32) -> OperatorTerminalVerdict {
        OperatorTerminalVerdict::allowed(10, "/dev/ttys001")
    }
    fn is_self_callyard_binary(&self, _pid: u32) -> bool {
        true
    }
    fn verify_harness_executable(&self, _pid: u32, _harness: &str) -> bool {
        true
    }
    fn is_pid_descendant_of(&self, _ancestor_pid: u32, _pid: u32) -> bool {
        true
    }
    fn is_pid_alive(&self, _pid: u32) -> bool {
        true
    }
}

/// Runs a genuine isolated end-to-end disposable smoke test (`M2`):
/// creates a temporary on-disk SQLite DB & `Broker` under `/tmp/cy-doc-*`, registers two
/// disposable sessions (`claude` & `codex`), joins `@doc-a` and `@doc-b`, sends a Type-2 request,
/// claims & accepts delivery, replies from `@doc-b`, verifies the obligation closed, and cleans
/// up the temp directory — touching ZERO real user files or live memberships.
#[allow(clippy::too_many_lines)]
fn run_disposable_live_e2e_smoke() -> bool {
    let tmp_root = PathBuf::from(format!(
        "/tmp/cy-doc-{}-{}",
        std::process::id(),
        &Uuid::now_v7().simple().to_string()[..8]
    ));
    let _guard = DisposableDirGuard(tmp_root.clone());
    if fs::create_dir_all(&tmp_root).is_err() {
        return false;
    }
    let _ = fs::set_permissions(&tmp_root, fs::Permissions::from_mode(0o700));

    let Ok(store) = Store::open(&tmp_root.join(DB_FILE_NAME)) else {
        return false;
    };
    if !store.check_live_sqlite_health() {
        return false;
    }
    let store = Arc::new(store);
    let cfg = BrokerConfig {
        operator_probe: Arc::new(DisposableDoctorProbe),
        ..BrokerConfig::default()
    };
    let Ok(broker) = Broker::new(Arc::clone(&store), cfg) else {
        return false;
    };
    let uid = callyard_daemon::current_euid();
    let op_peer = PeerCreds {
        uid,
        pid: 100,
        audit_token: None,
    };

    // 1. Register two disposable sessions (`claude` + `codex`).
    let reg_a = broker.handle_request_on(
        SocketChannel::Hook,
        PeerCreds {
            uid,
            pid: 201,
            audit_token: None,
        },
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::RegisterSession {
                harness: "claude".to_string(),
                profile_ns: "default".to_string(),
                native_session_id: "doc-sid-a".to_string(),
                root_pid: 201,
                harness_version: "2.1.352".to_string(),
                sandbox_mode: "sandbox-enabled".to_string(),
                permission_mode: "default".to_string(),
                cwd: tmp_root.to_string_lossy().into_owned(),
                git_branch: None,
                model: None,
                endpoint_meta: serde_json::json!({}),
                agent_id: None,
                start_source: Some("startup".to_string()),
                derived_from_session_id: None,
            },
        ),
    );
    let reg_b = broker.handle_request_on(
        SocketChannel::Hook,
        PeerCreds {
            uid,
            pid: 202,
            audit_token: None,
        },
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::RegisterSession {
                harness: "codex".to_string(),
                profile_ns: "default".to_string(),
                native_session_id: "doc-sid-b".to_string(),
                root_pid: 202,
                harness_version: "0.180.0".to_string(),
                sandbox_mode: "workspace-write".to_string(),
                permission_mode: "default".to_string(),
                cwd: tmp_root.to_string_lossy().into_owned(),
                git_branch: None,
                model: None,
                endpoint_meta: serde_json::json!({}),
                agent_id: None,
                start_source: Some("startup".to_string()),
                derived_from_session_id: None,
            },
        ),
    );
    let (
        Ok(RpcResult::RegisteredSession {
            conversation_id: conv_a,
            ..
        }),
        Ok(RpcResult::RegisteredSession {
            conversation_id: conv_b,
            ..
        }),
    ) = (reg_a.into_result(), reg_b.into_result())
    else {
        return false;
    };

    // 2. Join both disposable members (`@doc-a` & `@doc-b`).
    for (name, conv_id) in [("doc-a", &conv_a), ("doc-b", &conv_b)] {
        let joined = broker.handle_request(
            op_peer,
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::JoinAs {
                    name: Some(name.to_string()),
                    target_session: Some(conv_id.clone()),
                    reclaim: false,
                    description: "disposable doctor smoke peer".to_string(),
                    confirmation_id: None,
                },
            ),
        );
        if joined.ok.is_none() {
            return false;
        }
    }

    // 3. Mint a single-use call ticket for `@doc-a` (`claude`) and send a Type-2 request to `@doc-b`.
    let send_method = RpcMethod::Send {
        msg_type: MessageType::Request,
        recipients: vec!["@doc-b".to_string()],
        body: "doctor disposable smoke ping".to_string(),
    };
    let Ok(cmd_sha) = callyard_protocol::canonical_request_digest(&send_method) else {
        return false;
    };
    let auth_resp = broker.handle_request_on(
        SocketChannel::Hook,
        PeerCreds {
            uid,
            pid: 201,
            audit_token: None,
        },
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::AuthorizeCall {
                harness: "claude".to_string(),
                native_session_id: "doc-sid-a".to_string(),
                attachment_id: None,
                tool_use_id: "doc-tu-send-1".to_string(),
                command_sha256: cmd_sha,
                agent_id: None,
                ttl_secs: None,
            },
        ),
    );
    let Ok(RpcResult::CallTicket { ticket, .. }) = auth_resp.into_result() else {
        return false;
    };
    let send_resp = broker.handle_request_on(
        SocketChannel::Broker,
        PeerCreds {
            uid,
            pid: 201,
            audit_token: None,
        },
        &RpcRequest::new(
            None,
            CallerClaim {
                call_ticket: Some(ticket),
                ..CallerClaim::default()
            },
            send_method,
        ),
    );
    let Ok(RpcResult::MessageSent { short_id, .. }) = send_resp.into_result() else {
        return false;
    };

    // 4. Claim & accept delivery for `@doc-b` (`stored -> claimed -> attempting -> accepted`).
    let now = broker.now_secs();
    let Ok(Some(claimed)) =
        store.claim_next_delivery("doctor-smoke", broker.daemon_gen(), now, None)
    else {
        return false;
    };
    let attempt_id = format!("doc-att-{}", Uuid::now_v7().simple());
    if store
        .commit_attempting(
            &claimed.delivery_id,
            "doctor-smoke",
            broker.daemon_gen(),
            claimed.expected_attachment_gen,
            &attempt_id,
            "doc-sha",
            now,
        )
        .is_err()
    {
        return false;
    }
    if store
        .record_attempt_accepted(&claimed.delivery_id, &attempt_id, Some("doc-corr"), now)
        .is_err()
    {
        return false;
    }

    // 5. Reply from `@doc-b` and verify Type-2 obligation closed cleanly.
    let rep_resp = broker.handle_request_on(
        SocketChannel::Hook,
        PeerCreds {
            uid,
            pid: 202,
            audit_token: None,
        },
        &RpcRequest::new(
            None,
            CallerClaim {
                harness: Some("codex".to_string()),
                native_session_id: Some("doc-sid-b".to_string()),
                tool_use_id: Some("doc-tu-reply-1".to_string()),
                ..CallerClaim::default()
            },
            RpcMethod::Reply {
                target_short_id: short_id,
                body: "doctor disposable smoke pong".to_string(),
                note: None,
                extra_recipients: Vec::new(),
            },
        ),
    );
    matches!(
        rep_resp.into_result(),
        Ok(RpcResult::Replied {
            closed_obligation: true,
            ..
        })
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use callyard_daemon::{run_non_disruptive_self_check, should_auto_trigger_self_check};

    #[test]
    #[allow(clippy::too_many_lines)]
    fn m6_doctor_distinguishes_not_yet_tested_from_broken_and_reports_actual_isolation() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let rt = tmp.path().join("run");
        let st = tmp.path().join("state");
        fs::create_dir_all(&rt).expect("mkdir rt");
        fs::create_dir_all(&st).expect("mkdir st");
        fs::set_permissions(&rt, fs::Permissions::from_mode(0o700)).expect("chmod");

        let store = Store::open(&st.join(DB_FILE_NAME)).expect("store");
        let paths = SelfCheckPaths {
            runtime_dir: rt.clone(),
            state_dir: st.clone(),
            claude_dir: tmp.path().join("claude"),
            codex_home: tmp.path().join("codex"),
            devin_config_dir: tmp.path().join("devin-cfg"),
            devin_data_dir: tmp.path().join("devin-data"),
            agy_dir: tmp.path().join("agy"),
            pi_dir: tmp.path().join("pi"),
            omp_dir: tmp.path().join("omp"),
            opencode_dir: tmp.path().join("opencode"),
        };

        // 1. Fresh clean setup with no active attachments -> `not_yet_tested` and `"unknown (no active session)"` (`H9`).
        let rep_clean = run_non_disruptive_self_check(
            &store,
            &paths,
            GuardrailMode::Standard,
            false,
            "test_clean",
            1_700_000_000,
        );
        assert_eq!(rep_clean.overall_status, "not_yet_tested");
        assert!(rep_clean.socket_dir_ok);
        assert!(rep_clean.sqlite_ok);
        assert_eq!(rep_clean.broken_reasons, Vec::<String>::new());
        assert!(
            rep_clean
                .harnesses
                .iter()
                .all(|h| h.isolation_label.contains("unknown"))
        );

        // 2. Register an active Codex attachment with `danger-full-access` -> must surface
        //    weakest active isolation (`No OS isolation`) rather than hardcoded best-case (`H9`)!
        let _ = store
            .register_session(
                &callyard_store::RegisterSessionParams {
                    harness: "codex".to_string(),
                    profile_ns: "default".to_string(),
                    native_session_id: "codex-danger-1".to_string(),
                    root_pid: 4242,
                    harness_version: "0.180.0".to_string(),
                    sandbox_mode: "danger-full-access".to_string(),
                    permission_mode: "default".to_string(),
                    cwd: tmp.path().to_string_lossy().into_owned(),
                    git_branch: None,
                    model: None,
                    endpoint_meta: serde_json::json!({}),
                    start_source: Some("startup".to_string()),
                    derived_from_session_id: None,
                    now: 1_700_000_005,
                },
                true,
            )
            .expect("register");
        let rep_danger = run_non_disruptive_self_check(
            &store,
            &paths,
            GuardrailMode::Standard,
            false,
            "test_danger",
            1_700_000_006,
        );
        let codex_iso = rep_danger
            .harnesses
            .iter()
            .find(|h| h.harness == "codex")
            .expect("codex entry");
        assert!(
            codex_iso.isolation_label.contains("danger-full-access")
                && codex_iso
                    .isolation_label
                    .to_ascii_lowercase()
                    .contains("no os"),
            "doctor must surface actual weakest active isolation, got: {}",
            codex_iso.isolation_label
        );

        // 3. Auto-trigger fires on first start and on harness version change, not repeated same version.
        let t1 = should_auto_trigger_self_check(&store, 1, "claude", "2.1.352");
        assert!(t1.as_deref().is_some_and(|s| s.contains("first_session")));
        let t2 = should_auto_trigger_self_check(&store, 1, "claude", "2.1.352");
        assert!(t2.is_none());
        let t3 = should_auto_trigger_self_check(&store, 1, "claude", "2.2.0");
        assert!(
            t3.as_deref()
                .is_some_and(|s| s.contains("harness_version_change"))
        );

        // 4. Corrupt Codex hooks.json -> detected as `broken` with zero model turns & zero real-member mail.
        fs::create_dir_all(&paths.codex_home).expect("mkdir codex");
        fs::write(paths.codex_home.join("hooks.json"), "{corrupt-json").expect("corrupt");
        let rep_broken = run_non_disruptive_self_check(
            &store,
            &paths,
            GuardrailMode::Standard,
            false,
            "test_broken",
            1_700_000_010,
        );
        assert_eq!(rep_broken.overall_status, "broken");
        assert!(
            rep_broken
                .harnesses
                .iter()
                .any(|h| h.harness == "codex" && h.status == "broken")
        );

        // 5. Real disposable live end-to-end smoke passes (`M2`).
        assert!(
            run_disposable_live_e2e_smoke(),
            "doctor --live disposable E2E smoke must pass"
        );
    }

    #[test]
    fn m6_doctor_offline_opens_db_readonly_and_fails_closed_on_bad_socket_dir() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let rt = tmp.path().join("run");
        let st = tmp.path().join("state");
        fs::create_dir_all(&rt).expect("mkdir rt");
        fs::create_dir_all(&st).expect("mkdir st");
        // Deliberately permissive runtime dir (0755) + dummy broker.sock -> EndpointInvalid must fail closed (`M1`).
        fs::set_permissions(&rt, fs::Permissions::from_mode(0o755)).expect("chmod");
        fs::write(rt.join(BROKER_SOCK_NAME), "not-a-socket").expect("dummy");
        let _ = Store::open(&st.join(DB_FILE_NAME)).expect("init db");

        let report = collect_doctor_report(&rt, &st, false);
        assert!(!report.daemon_reachable);
        assert_eq!(report.self_check.overall_status, "broken");
        assert!(
            !report.self_check.broken_reasons.is_empty(),
            "non-connect RPC error must fail closed (`M1`)"
        );
    }
}
