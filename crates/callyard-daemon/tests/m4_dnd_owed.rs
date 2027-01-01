//! Milestone `M4` deterministic test suite:
//! - `m4_dnd_*`: orthogonal `HoldFlags { paused, dnd }` 4-way matrix, `resume --drop-held` vs
//!   `--include-dnd`, TTL expiry, sleep extension, `DispatchBarrier` race, and ACLs (`M4-03`).
//! - `m4_owed_*`: `request_obligations` independent tracking (`A -> B, C`), free-standing Type-3
//!   non-closure, per-principal ACLs, single sleep-aware reminder, approval-pending/`unknown`
//!   suppression, and reply-vs-reminder race & crash between schedule and submit (`M4-04`).
//! - `m4_alert_*` & `m4_watch_*`: alert routing (`cmux2` host-first vs `rex` fallback vs urgent
//!   Swift-first), quiet hours silencing, mute, 10s coalescing, 3/min urgent cap, OOB-confirmed
//!   urgent ACLs, pause/DND bypass, stale-surface-safe click-to-focus refusing reused/offline
//!   surfaces (`Codex #9`), and operator-only `callyard watch` ACLs (`M4-02`, `M4-05`).

#![allow(clippy::too_many_lines, clippy::items_after_statements)]

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use callyard_daemon::{
    Broker, BrokerConfig, Clock, DeliveryWorker, OperatorProbe, OperatorTerminalVerdict, PeerCreds,
    RestartEngine, SocketChannel, StepOutcome, WorkerStepHooks, current_euid,
};
use callyard_harnesses::{DeliveryAttemptOutcome, DeliveryDispatch, HarnessDeliverer};
use callyard_hosts::{CmdOutput, CommandRunner, HostError};
use callyard_notify::{
    AlertSoundPolicy, AlertUrgency, BasicAlert, ConfirmationNotice, ConfirmationOutcome,
    NoopNotifier, NotifierBackend, NotifyDispatchOutcome, RichAlert,
};
use callyard_protocol::{
    CallerClaim, DeliveryStatus, ErrorCode, GuardrailMode, HoldFlags, MessageType,
    OwedObligationState, RpcMethod, RpcRequest, RpcResult, canonical_request_digest,
};
use callyard_store::{ClaimedDelivery, CreateMessageParams, DeliveryLane, Store};

// ---------------------------------------------------------------------------
// Deterministic Test Harnesses
// ---------------------------------------------------------------------------

struct ControllableClock {
    wall: AtomicI64,
    awake: AtomicI64,
    boot_epoch: AtomicI64,
    boot_id: Mutex<String>,
}

impl ControllableClock {
    fn new(wall: i64, awake: i64) -> Self {
        Self {
            wall: AtomicI64::new(wall),
            awake: AtomicI64::new(awake),
            boot_epoch: AtomicI64::new(wall - awake),
            boot_id: Mutex::new("m4-boot-uuid-1".to_string()),
        }
    }

    fn advance_awake(&self, secs: i64) {
        self.wall.fetch_add(secs, Ordering::SeqCst);
        self.awake.fetch_add(secs, Ordering::SeqCst);
    }

    fn simulate_sleep(&self, sleep_secs: i64, tiny_awake_secs: i64) {
        self.wall
            .fetch_add(sleep_secs + tiny_awake_secs, Ordering::SeqCst);
        self.awake.fetch_add(tiny_awake_secs, Ordering::SeqCst);
    }
}

impl Clock for ControllableClock {
    fn now_secs(&self) -> i64 {
        self.wall.load(Ordering::SeqCst)
    }

    fn awake_secs(&self) -> i64 {
        self.awake.load(Ordering::SeqCst)
    }

    fn boot_id(&self) -> String {
        self.boot_id.lock().expect("boot_id").clone()
    }

    fn boot_epoch_secs(&self) -> i64 {
        self.boot_epoch.load(Ordering::SeqCst)
    }
}

struct MockProbe {
    operator_pids: HashSet<u32>,
    notifier_callback_pids: HashSet<u32>,
    dead_pids: Arc<Mutex<HashSet<u32>>>,
    pid_starts: Arc<Mutex<HashMap<u32, i64>>>,
}

impl MockProbe {
    fn new(operator_pids: &[u32]) -> Self {
        Self {
            operator_pids: operator_pids.iter().copied().collect(),
            notifier_callback_pids: HashSet::new(),
            dead_pids: Arc::new(Mutex::new(HashSet::new())),
            pid_starts: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn with_notifier_callbacks(mut self, pids: &[u32]) -> Self {
        self.notifier_callback_pids = pids.iter().copied().collect();
        self
    }
}

impl OperatorProbe for MockProbe {
    fn check_current_process(&self) -> OperatorTerminalVerdict {
        OperatorTerminalVerdict::allowed(100, "/dev/ttys001")
    }

    fn check_peer_pid(&self, pid: u32) -> OperatorTerminalVerdict {
        if self.operator_pids.contains(&pid) {
            OperatorTerminalVerdict::allowed(100, "/dev/ttys001")
        } else {
            OperatorTerminalVerdict::denied(pid, "not an operator terminal")
        }
    }

    fn is_pid_descendant_of(&self, ancestor_pid: u32, descendant_pid: u32) -> bool {
        ancestor_pid == descendant_pid
    }

    fn verify_harness_executable(&self, _pid: u32, _harness: &str) -> bool {
        true
    }

    fn is_self_callyard_binary(&self, _pid: u32) -> bool {
        true
    }

    fn is_pid_alive(&self, pid: u32) -> bool {
        !self.dead_pids.lock().expect("dead_pids").contains(&pid)
    }

    fn pid_start_time(&self, pid: u32) -> Option<i64> {
        self.pid_starts
            .lock()
            .expect("pid_starts")
            .get(&pid)
            .copied()
    }

    fn is_notifier_callback(&self, pid: u32) -> bool {
        self.notifier_callback_pids.contains(&pid)
    }
}

#[allow(clippy::struct_field_names)]
#[derive(Default)]
struct RecordingRichNotifier {
    rich_alerts: Mutex<Vec<RichAlert>>,
    basic_alerts: Mutex<Vec<BasicAlert>>,
    os_fallback_alerts: Mutex<Vec<BasicAlert>>,
}

impl NotifierBackend for RecordingRichNotifier {
    fn send_alert(&self, alert: &BasicAlert) -> NotifyDispatchOutcome {
        self.basic_alerts.lock().expect("basic").push(alert.clone());
        NotifyDispatchOutcome::Submitted {
            route: "swift_notifier:normal".to_string(),
            detail: None,
        }
    }

    fn send_rich_alert(&self, alert: &RichAlert) -> NotifyDispatchOutcome {
        self.rich_alerts.lock().expect("rich").push(alert.clone());
        NotifyDispatchOutcome::Submitted {
            route: "swift_notifier:urgent".to_string(),
            detail: None,
        }
    }

    fn send_os_normal_fallback(&self, alert: &BasicAlert) -> NotifyDispatchOutcome {
        self.os_fallback_alerts
            .lock()
            .expect("os_fb")
            .push(alert.clone());
        NotifyDispatchOutcome::Submitted {
            route: if alert.sound == AlertSoundPolicy::Silent {
                "os_fallback:osascript_silent".to_string()
            } else {
                "os_fallback:osascript".to_string()
            },
            detail: None,
        }
    }

    fn prompt_confirmation(&self, _notice: &ConfirmationNotice) -> ConfirmationOutcome {
        // Leave pending so operator tests can explicitly confirm via `Confirm` RPC.
        ConfirmationOutcome::Unavailable("test waits for explicit Confirm RPC".to_string())
    }
}

#[derive(Default)]
struct ScriptedDeliverer {
    delivered_msg_ids: Mutex<Vec<String>>,
    delivered_bodies: Mutex<Vec<String>>,
    uncertain_next: AtomicBool,
}

impl HarnessDeliverer for ScriptedDeliverer {
    fn deliver(&self, dispatch: &DeliveryDispatch) -> DeliveryAttemptOutcome {
        if self.uncertain_next.swap(false, Ordering::SeqCst) {
            return DeliveryAttemptOutcome::Uncertain {
                reason: "simulated post-write uncertain delivery".to_string(),
            };
        }
        self.delivered_msg_ids
            .lock()
            .expect("msg_ids")
            .push(dispatch.msg_id.clone());
        self.delivered_bodies
            .lock()
            .expect("bodies")
            .push(dispatch.rendered_text.clone());
        DeliveryAttemptOutcome::Accepted {
            native_corr_id: Some(format!("corr-{}", dispatch.attempt_id)),
            guidance_delivered: true,
        }
    }
}

struct MockHostRunner {
    live_cmux_surfaces: Mutex<HashSet<String>>,
    cmux_notify_calls: Mutex<Vec<Vec<String>>>,
    cmux_focus_calls: Mutex<Vec<Vec<String>>>,
}

impl MockHostRunner {
    fn new(surfaces: &[&str]) -> Self {
        Self {
            live_cmux_surfaces: Mutex::new(surfaces.iter().map(|s| (*s).to_string()).collect()),
            cmux_notify_calls: Mutex::new(Vec::new()),
            cmux_focus_calls: Mutex::new(Vec::new()),
        }
    }
}

impl CommandRunner for MockHostRunner {
    fn run(
        &self,
        program: &Path,
        args: &[String],
        _env_overrides: &[(&str, &str)],
        _timeout: Duration,
    ) -> Result<CmdOutput, HostError> {
        let bin = program
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        if bin == "cmux" {
            if args.iter().any(|a| a == "notify") {
                self.cmux_notify_calls
                    .lock()
                    .expect("notify")
                    .push(args.to_vec());
                return Ok(CmdOutput {
                    exit_code: 0,
                    stdout: r#"{"ok":true}"#.to_string(),
                    stderr: String::new(),
                });
            }
            if args.iter().any(|a| a == "focus") {
                self.cmux_focus_calls
                    .lock()
                    .expect("focus")
                    .push(args.to_vec());
                return Ok(CmdOutput {
                    exit_code: 0,
                    stdout: r#"{"ok":true}"#.to_string(),
                    stderr: String::new(),
                });
            }
            if args
                .windows(2)
                .any(|w| w[0] == "terminal" && w[1] == "list")
            {
                let list: Vec<serde_json::Value> = self
                    .live_cmux_surfaces
                    .lock()
                    .expect("surfaces")
                    .iter()
                    .map(|id| {
                        serde_json::json!({
                            "id": id,
                            "running": true,
                            "lifecycle": "running",
                            "tab_id": format!("tab-{id}"),
                            "title": "mock-term"
                        })
                    })
                    .collect();
                return Ok(CmdOutput {
                    exit_code: 0,
                    stdout: serde_json::Value::Array(list).to_string(),
                    stderr: String::new(),
                });
            }
        }
        Ok(CmdOutput {
            exit_code: 1,
            stdout: String::new(),
            stderr: format!("unsupported mock command {bin} {args:?}"),
        })
    }

    fn is_pid_alive(&self, _pid: u32) -> bool {
        true
    }

    fn validate_socket_owner(&self, _path: &Path) -> bool {
        true
    }
}

fn op_peer(pid: u32) -> PeerCreds {
    PeerCreds::new(current_euid(), pid)
}

fn call_ok(broker: &Broker, channel: SocketChannel, pid: u32, req: &RpcRequest) -> RpcResult {
    let resp = broker.handle_request_on(channel, op_peer(pid), req);
    assert!(
        resp.ok.is_some(),
        "expected Ok for {:?}, got error: {:?}",
        req.method,
        resp.error
    );
    resp.ok.expect("result present")
}

fn call_err(
    broker: &Broker,
    channel: SocketChannel,
    pid: u32,
    req: &RpcRequest,
) -> callyard_protocol::RpcError {
    let resp = broker.handle_request_on(channel, op_peer(pid), req);
    assert!(
        resp.ok.is_none(),
        "expected Err for {:?}, got Ok: {:?}",
        req.method,
        resp.ok
    );
    resp.error.expect("error present")
}

fn register_and_join(
    broker: &Broker,
    op_pid: u32,
    root_pid: u32,
    harness: &str,
    sid: &str,
    name: &str,
    host: Option<(&str, &str, &str)>,
) -> (String, String) {
    let reg = call_ok(
        broker,
        SocketChannel::Hook,
        root_pid,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::RegisterSession {
                harness: harness.to_string(),
                profile_ns: "default".to_string(),
                native_session_id: sid.to_string(),
                root_pid,
                harness_version: "2.1.352".to_string(),
                sandbox_mode: "sandboxed".to_string(),
                permission_mode: "default".to_string(),
                cwd: "/tmp/m4-work".to_string(),
                git_branch: None,
                model: None,
                endpoint_meta: serde_json::json!({}),
                agent_id: None,
                start_source: Some("startup".to_string()),
                derived_from_session_id: None,
            },
        ),
    );
    let (conv_id, att_id) = match reg {
        RpcResult::RegisteredSession {
            conversation_id,
            attachment_id,
            ..
        } => (conversation_id, attachment_id),
        other => panic!("unexpected register result: {other:?}"),
    };

    if let Some((hk, hi, hs)) = host {
        broker
            .store()
            .update_attachment_host_surface(
                &att_id,
                hk,
                hi,
                hs,
                &serde_json::json!({}),
                &serde_json::Map::new(),
                None,
                broker.now_secs(),
            )
            .expect("set host surface");
    }

    let _ = call_ok(
        broker,
        SocketChannel::Broker,
        op_pid,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::JoinAs {
                name: Some(name.to_string()),
                target_session: Some(conv_id.clone()),
                reclaim: false,
                description: format!("{name} worker"),
                confirmation_id: None,
            },
        ),
    );
    (conv_id, att_id)
}

fn agent_call_with_ticket(
    broker: &Broker,
    root_pid: u32,
    harness: &str,
    sid: &str,
    method: RpcMethod,
    op_id: Option<&str>,
) -> callyard_protocol::RpcResponse {
    let digest = canonical_request_digest(&method).expect("digest");
    let tu_id = format!("tu-{}-{}", root_pid, uuid::Uuid::now_v7().simple());
    let auth = call_ok(
        broker,
        SocketChannel::Hook,
        root_pid,
        &RpcRequest::new(
            None,
            CallerClaim {
                harness: Some(harness.to_string()),
                native_session_id: Some(sid.to_string()),
                ..CallerClaim::default()
            },
            RpcMethod::AuthorizeCall {
                harness: harness.to_string(),
                native_session_id: sid.to_string(),
                attachment_id: None,
                tool_use_id: tu_id,
                command_sha256: digest,
                agent_id: None,
                ttl_secs: Some(60),
            },
        ),
    );
    let ticket = match auth {
        RpcResult::CallTicket { ticket, .. } => ticket,
        other => panic!("unexpected ticket: {other:?}"),
    };
    broker.handle_request_on(
        SocketChannel::Broker,
        op_peer(root_pid),
        &RpcRequest::new(
            op_id.map(ToString::to_string),
            CallerClaim {
                call_ticket: Some(ticket),
                ..CallerClaim::default()
            },
            method,
        ),
    )
}

// ---------------------------------------------------------------------------
// M4-03: Per-Member Do Not Disturb & Complete 4-Way (paused, dnd) Hold Matrix
// ---------------------------------------------------------------------------

#[test]
fn m4_dnd_four_way_hold_matrix_resume_drop_held_and_include_dnd() {
    let store = Arc::new(Store::open_in_memory().expect("in-memory store"));
    let clock = Arc::new(ControllableClock::new(1_700_000_000, 100));
    let probe = Arc::new(MockProbe::new(&[1000]));
    let broker = Broker::new(
        Arc::clone(&store),
        BrokerConfig {
            dangerously_skip_guardrails: false,
            operator_probe: probe.clone(),
            clock: clock.clone(),
        },
    )
    .expect("broker");

    let (_c_sender, _) =
        register_and_join(&broker, 1000, 2001, "claude", "s-sender", "sender", None);
    let (_c_target, _) =
        register_and_join(&broker, 1000, 2002, "claude", "s-target", "target", None);
    let (_c_other, _) = register_and_join(&broker, 1000, 2003, "claude", "s-other", "other", None);

    let deliverer = Arc::new(ScriptedDeliverer::default());
    let worker = DeliveryWorker::new(
        Arc::clone(&store),
        Arc::clone(broker.barrier()),
        deliverer.clone(),
        "w-m4-dnd",
        broker.daemon_gen(),
    )
    .with_clock(clock.clone())
    .with_probe(probe);

    // State (paused=false, dnd=false): immediate delivery works.
    let resp0 = agent_call_with_ticket(
        &broker,
        2001,
        "claude",
        "s-sender",
        RpcMethod::Send {
            msg_type: MessageType::Fyi,
            recipients: vec!["@target".to_string()],
            body: "m0 normal".to_string(),
        },
        None,
    );
    assert!(resp0.ok.is_some());
    assert!(matches!(
        worker.step_once(clock.now_secs()).expect("step"),
        StepOutcome::Dispatched {
            final_status: DeliveryStatus::Accepted,
            ..
        }
    ));

    // State (paused=false, dnd=true): enable indefinite DND for @target.
    let dnd_on = call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::SetDnd {
                for_member: Some("@target".to_string()),
                duration_secs: None,
                indefinite: true,
                off: false,
            },
        ),
    );
    assert!(matches!(dnd_on, RpcResult::DndStatus { active: true, .. }));

    // Send M1 to @target (held_paused=false, held_dnd=true) and M_other to @other (unheld).
    let r_m1 = agent_call_with_ticket(
        &broker,
        2001,
        "claude",
        "s-sender",
        RpcMethod::Send {
            msg_type: MessageType::Fyi,
            recipients: vec!["@target".to_string()],
            body: "m1 dnd-only".to_string(),
        },
        None,
    );
    assert!(r_m1.ok.is_some());
    let r_other = agent_call_with_ticket(
        &broker,
        2001,
        "claude",
        "s-sender",
        RpcMethod::Send {
            msg_type: MessageType::Fyi,
            recipients: vec!["@other".to_string()],
            body: "m-other unaffected".to_string(),
        },
        None,
    );
    assert!(r_other.ok.is_some());

    // Worker delivers @other's mail, then stays strictly Idle for @target!
    assert!(matches!(
        worker.step_once(clock.now_secs()).expect("step other"),
        StepOutcome::Dispatched { .. }
    ));
    assert_eq!(
        worker
            .step_once(clock.now_secs())
            .expect("target held by dnd"),
        StepOutcome::Idle
    );

    // State (paused=true, dnd=true): pause yard, send M2 to @target (paused+dnd) and M3 to @other (paused-only).
    let _ = call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::Pause {
                reason: Some("matrix check".to_string()),
                confirmation_id: None,
            },
        ),
    );
    let r_m2 = agent_call_with_ticket(
        &broker,
        2001,
        "claude",
        "s-sender",
        RpcMethod::Send {
            msg_type: MessageType::Fyi,
            recipients: vec!["@target".to_string()],
            body: "m2 paused+dnd".to_string(),
        },
        None,
    );
    assert!(r_m2.ok.is_some());
    let r_m3 = agent_call_with_ticket(
        &broker,
        2001,
        "claude",
        "s-sender",
        RpcMethod::Send {
            msg_type: MessageType::Fyi,
            recipients: vec!["@other".to_string()],
            body: "m3 paused-only".to_string(),
        },
        None,
    );
    assert!(r_m3.ok.is_some());
    assert_eq!(
        worker.step_once(clock.now_secs()).expect("paused"),
        StepOutcome::Idle
    );

    // 1. Normal `callyard resume`: releases M3 (@other), clears `held_paused` on M2 while
    //    STRICTLY preserving `held_dnd = true` on M1 & M2!
    let res_norm = call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::Resume {
                drop_held: false,
                include_dnd: false,
                confirmation_id: None,
            },
        ),
    );
    match res_norm {
        RpcResult::Resumed {
            released_count,
            dnd_preserved_count,
            ..
        } => {
            assert_eq!(released_count, 1, "only @other M3 should release");
            assert!(
                dnd_preserved_count >= 1,
                "M2 (paused+dnd) must remain held by DND: {dnd_preserved_count}"
            );
        }
        other => panic!("unexpected resume: {other:?}"),
    }

    // Worker delivers ONLY M3 (@other), NEVER transiently exposing M1 or M2 (@target)!
    assert!(matches!(
        worker.step_once(clock.now_secs()).expect("m3"),
        StepOutcome::Dispatched { .. }
    ));
    assert_eq!(
        worker
            .step_once(clock.now_secs())
            .expect("target still held by DND after resume"),
        StepOutcome::Idle
    );

    // 2. Re-pause + send M4 (@other, paused-only) & M5 (@target, paused+dnd), then
    //    `resume --drop-held` (WITHOUT `--include-dnd`): drops M4, PRESERVES M1/M2/M5!
    let _ = call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::Pause {
                reason: Some("drop-held check".to_string()),
                confirmation_id: None,
            },
        ),
    );
    assert!(
        agent_call_with_ticket(
            &broker,
            2001,
            "claude",
            "s-sender",
            RpcMethod::Send {
                msg_type: MessageType::Fyi,
                recipients: vec!["@other".to_string()],
                body: "m4 drop-me".to_string(),
            },
            None,
        )
        .ok
        .is_some()
    );
    assert!(
        agent_call_with_ticket(
            &broker,
            2001,
            "claude",
            "s-sender",
            RpcMethod::Send {
                msg_type: MessageType::Fyi,
                recipients: vec!["@target".to_string()],
                body: "m5 preserve-me-for-dnd".to_string(),
            },
            None,
        )
        .ok
        .is_some()
    );
    let res_drop = call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::Resume {
                drop_held: true,
                include_dnd: false,
                confirmation_id: None,
            },
        ),
    );
    match res_drop {
        RpcResult::Resumed {
            dropped_count,
            dnd_preserved_count,
            ..
        } => {
            assert_eq!(dropped_count, 1, "only paused && !dnd (M4) dropped");
            assert!(
                dnd_preserved_count >= 1,
                "dnd rows must be preserved without --include-dnd"
            );
        }
        other => panic!("unexpected resume --drop-held: {other:?}"),
    }
    assert_eq!(
        worker
            .step_once(clock.now_secs())
            .expect("m4 dropped, m1/m2/m5 held"),
        StepOutcome::Idle
    );

    // 3. `dnd off` now releases M1, M2, M5 in strict order!
    let dnd_off = call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::SetDnd {
                for_member: Some("@target".to_string()),
                duration_secs: None,
                indefinite: false,
                off: true,
            },
        ),
    );
    match dnd_off {
        RpcResult::DndStatus {
            active,
            released_count,
            ..
        } => {
            assert!(!active);
            assert_eq!(released_count, 3, "M1, M2, M5 released");
        }
        other => panic!("unexpected dnd off: {other:?}"),
    }
    for _ in 0..3 {
        assert!(matches!(
            worker
                .step_once(clock.now_secs())
                .expect("deliver released"),
            StepOutcome::Dispatched { .. }
        ));
    }
    assert_eq!(
        worker.step_once(clock.now_secs()).expect("all clear"),
        StepOutcome::Idle
    );

    // 4. `resume --drop-held --include-dnd`: drops BOTH paused-only AND DND-held mail!
    let _ = call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::SetDnd {
                for_member: Some("@target".to_string()),
                duration_secs: None,
                indefinite: true,
                off: false,
            },
        ),
    );
    let _ = call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::Pause {
                reason: Some("drop-all".to_string()),
                confirmation_id: None,
            },
        ),
    );
    assert!(
        agent_call_with_ticket(
            &broker,
            2001,
            "claude",
            "s-sender",
            RpcMethod::Send {
                msg_type: MessageType::Fyi,
                recipients: vec!["@target".to_string()],
                body: "m6 drop-with-include-dnd".to_string(),
            },
            None,
        )
        .ok
        .is_some()
    );
    assert!(
        agent_call_with_ticket(
            &broker,
            2001,
            "claude",
            "s-sender",
            RpcMethod::Send {
                msg_type: MessageType::Fyi,
                recipients: vec!["@other".to_string()],
                body: "m7 drop-with-include-dnd".to_string(),
            },
            None,
        )
        .ok
        .is_some()
    );
    let res_drop_all = call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::Resume {
                drop_held: true,
                include_dnd: true,
                confirmation_id: None,
            },
        ),
    );
    match res_drop_all {
        RpcResult::Resumed {
            dropped_count,
            dnd_preserved_count,
            ..
        } => {
            assert_eq!(
                dropped_count, 2,
                "both M6 and M7 dropped with --include-dnd"
            );
            assert_eq!(dnd_preserved_count, 0);
        }
        other => panic!("unexpected resume --drop-held --include-dnd: {other:?}"),
    }
}

#[test]
fn m4_dnd_ttl_expiry_sleep_extension_barrier_race_and_type5_bypass() {
    let store = Arc::new(Store::open_in_memory().expect("store"));
    let clock = Arc::new(ControllableClock::new(1_700_100_000, 100));
    let probe = Arc::new(MockProbe::new(&[1000]));
    let engine = Arc::new(RestartEngine::new(clock.now_secs(), clock.awake_secs()));
    let broker = Arc::new(
        Broker::new(
            Arc::clone(&store),
            BrokerConfig {
                dangerously_skip_guardrails: false,
                operator_probe: probe.clone(),
                clock: clock.clone(),
            },
        )
        .expect("broker")
        .with_restart_engine(Arc::clone(&engine)),
    );
    let _ = engine.on_daemon_start_fast(&broker);

    let (_c_a, _) = register_and_join(&broker, 1000, 2101, "claude", "s-a", "alpha", None);
    let (_c_b, _) = register_and_join(&broker, 1000, 2102, "claude", "s-b", "beta", None);

    // Enable 600s timed DND on @beta.
    let dnd_set = call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::SetDnd {
                for_member: Some("@beta".to_string()),
                duration_secs: Some(600),
                indefinite: false,
                off: false,
            },
        ),
    );
    let orig_until = match dnd_set {
        RpcResult::DndStatus {
            active: true,
            dnd_until: Some(u),
            ..
        } => u,
        other => panic!("unexpected timed dnd: {other:?}"),
    };

    // Send peer mail while on DND (direct FYI defaults to 30-day TTL = 2_592_000s; capture exact ID!).
    let held_sleep_dlv_id = match agent_call_with_ticket(
        &broker,
        2101,
        "claude",
        "s-a",
        RpcMethod::Send {
            msg_type: MessageType::Fyi,
            recipients: vec!["@beta".to_string()],
            body: "held during sleep".to_string(),
        },
        None,
    )
    .ok
    .expect("held during sleep send")
    {
        RpcResult::MessageSent { delivery_ids, .. } => delivery_ids[0].clone(),
        other => panic!("unexpected send: {other:?}"),
    };

    // Type-5 operator `brb` notice MUST bypass DND immediately!
    let _ = call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::BrbStart {
                reason: "bypass dnd check".to_string(),
                wait_secs: Some(120),
                then_cmd: None,
                client_id: None,
                confirmation_id: None,
            },
        ),
    );
    let deliverer = Arc::new(ScriptedDeliverer::default());
    let prio_worker = DeliveryWorker::new(
        Arc::clone(&store),
        Arc::clone(broker.barrier()),
        deliverer.clone(),
        "w-prio",
        broker.daemon_gen(),
    )
    .with_lane_filter(Some(DeliveryLane::OperatorPriority))
    .with_clock(clock.clone())
    .with_probe(probe.clone());
    // Both @alpha and @beta receive the Type-5 brb notice even though @beta is on DND!
    assert!(matches!(
        prio_worker.step_once(clock.now_secs()).expect("prio 1"),
        StepOutcome::Dispatched { .. }
    ));
    assert!(matches!(
        prio_worker.step_once(clock.now_secs()).expect("prio 2"),
        StepOutcome::Dispatched { .. }
    ));
    let _ = call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::BrbCancel { run_id: None },
        ),
    );

    // Simulate 1000s laptop sleep -> RestartEngine extends `dnd_until` & message `expires_at`!
    clock.simulate_sleep(1000, 10);
    let summary = engine.tick(&broker);
    assert_eq!(summary.sleep_gap_secs, 1000);

    // Right after wake (wall > orig_until, awake = +10s), DND MUST STILL BE ACTIVE!
    let st_after_wake = call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::SetDnd {
                for_member: Some("@beta".to_string()),
                duration_secs: None,
                indefinite: false,
                off: false,
            },
        ),
    );
    match st_after_wake {
        RpcResult::DndStatus {
            active,
            dnd_until: Some(u),
            ..
        } => {
            assert!(active, "sleep-aware DND must remain active across sleep!");
            assert_eq!(u, orig_until + 1000);
        }
        other => panic!("unexpected post-wake dnd: {other:?}"),
    }

    // Advance awake time past BOTH 30-day direct TTL (2_592_000s) and DND expiry (600s) while
    // yard is paused: message genuinely expires with cleared hold bits, and DND expires cleanly (`M3`)!
    let _ = call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::Pause {
                reason: Some("expiry check".to_string()),
                confirmation_id: None,
            },
        ),
    );
    clock.advance_awake(31 * 24 * 3600);
    let _ = engine.tick(&broker);

    let st_expired = call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::SetDnd {
                for_member: Some("@beta".to_string()),
                duration_secs: None,
                indefinite: false,
                off: false,
            },
        ),
    );
    assert!(matches!(
        st_expired,
        RpcResult::DndStatus { active: false, .. }
    ));
    let _ = call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::Resume {
                drop_held: false,
                include_dnd: false,
                confirmation_id: None,
            },
        ),
    );
    let dlv_after_ttl = store
        .get_delivery(&held_sleep_dlv_id)
        .expect("get_delivery")
        .expect("held_sleep_dlv");
    assert_eq!(
        dlv_after_ttl.status,
        DeliveryStatus::Expired,
        "direct FYI must genuinely expire after advancing past 30-day TTL (`M3`)"
    );
    assert!(
        !dlv_after_ttl.holds.paused && !dlv_after_ttl.holds.dnd,
        "terminal expired delivery must have cleared hold bits (`M3`): {:?}",
        dlv_after_ttl.holds
    );

    // DispatchBarrier race: worker claims a fresh delivery, pauses in `after_claim`,
    // while `SetDnd` runs concurrently -> worker must observe `held_dnd = 1` and fence out!
    struct PauseInClaimHook {
        state: Arc<(Mutex<(bool, bool)>, Condvar)>,
    }
    impl WorkerStepHooks for PauseInClaimHook {
        fn after_claim(&self, _claimed: &ClaimedDelivery) -> bool {
            let (lock, cv) = &*self.state;
            let mut st = lock.lock().expect("lock");
            st.0 = true;
            cv.notify_all();
            while !st.1 {
                st = cv.wait(st).expect("wait");
            }
            true
        }
    }

    assert!(
        agent_call_with_ticket(
            &broker,
            2101,
            "claude",
            "s-a",
            RpcMethod::Send {
                msg_type: MessageType::Fyi,
                recipients: vec!["@beta".to_string()],
                body: "race against dnd".to_string(),
            },
            None,
        )
        .ok
        .is_some()
    );

    let sync_state = Arc::new((Mutex::new((false, false)), Condvar::new()));
    let hook = Arc::new(PauseInClaimHook {
        state: Arc::clone(&sync_state),
    });
    let race_worker = DeliveryWorker::new(
        Arc::clone(&store),
        Arc::clone(broker.barrier()),
        deliverer.clone(),
        "w-race",
        broker.daemon_gen(),
    )
    .with_lane_filter(Some(DeliveryLane::Peer))
    .with_hooks(hook)
    .with_clock(clock.clone())
    .with_probe(probe);

    let now_for_worker = clock.now_secs();
    let handle = thread::spawn(move || race_worker.step_once(now_for_worker));

    // Wait until worker has committed `claimed` and paused BEFORE acquiring DispatchBarrier.
    {
        let (lock, cv) = &*sync_state;
        let mut st = lock.lock().expect("lock");
        while !st.0 {
            st = cv.wait(st).expect("wait");
        }
    }
    // Now turn on DND for @beta (sets `held_dnd = 1` on the `claimed` row under DispatchBarrier!).
    let _ = call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::SetDnd {
                for_member: Some("@beta".to_string()),
                duration_secs: None,
                indefinite: true,
                off: false,
            },
        ),
    );
    // Unblock worker -> MUST fence out cleanly before attempting!
    {
        let (lock, cv) = &*sync_state;
        let mut st = lock.lock().expect("lock");
        st.1 = true;
        cv.notify_all();
    }
    let race_outcome = handle.join().expect("join").expect("step_once");
    assert!(
        matches!(race_outcome, StepOutcome::FencedOutBeforeAttempting { .. }),
        "worker must fence out when DND wins before commit_attempting, got {race_outcome:?}"
    );
}

#[test]
fn m4_dnd_acl_standard_vs_bounded_yolo() {
    let store = Arc::new(Store::open_in_memory().expect("store"));
    let clock = Arc::new(ControllableClock::new(1_700_200_000, 100));
    let probe = Arc::new(MockProbe::new(&[1000]));
    let broker = Broker::new(
        Arc::clone(&store),
        BrokerConfig {
            dangerously_skip_guardrails: false,
            operator_probe: probe.clone(),
            clock: clock.clone(),
        },
    )
    .expect("broker");

    let (_c1, _) = register_and_join(&broker, 1000, 2201, "claude", "s-1", "one", None);
    let (_c2, _) = register_and_join(&broker, 1000, 2202, "claude", "s-2", "two", None);

    // In `standard` mode, agent cannot toggle its own DND.
    let denied_std = agent_call_with_ticket(
        &broker,
        2201,
        "claude",
        "s-1",
        RpcMethod::SetDnd {
            for_member: None,
            duration_secs: Some(300),
            indefinite: false,
            off: false,
        },
        None,
    );
    assert!(denied_std.ok.is_none());
    assert_eq!(
        denied_std.error.expect("err").code,
        ErrorCode::GuardrailsDenied
    );

    // Switch broker to bounded `yolo` via cold-start override.
    let broker_yolo = Broker::new(
        Arc::clone(&store),
        BrokerConfig {
            dangerously_skip_guardrails: true,
            operator_probe: probe,
            clock,
        },
    )
    .expect("yolo broker");

    // In `yolo`, agent CAN set its own DND...
    let allowed_self = agent_call_with_ticket(
        &broker_yolo,
        2201,
        "claude",
        "s-1",
        RpcMethod::SetDnd {
            for_member: None,
            duration_secs: Some(300),
            indefinite: false,
            off: false,
        },
        None,
    );
    assert!(
        allowed_self.ok.is_some(),
        "yolo own dnd failed: {:?}",
        allowed_self.error
    );

    // ...but NEVER another member's DND (`--for @two`)!
    let denied_other = agent_call_with_ticket(
        &broker_yolo,
        2201,
        "claude",
        "s-1",
        RpcMethod::SetDnd {
            for_member: Some("@two".to_string()),
            duration_secs: Some(300),
            indefinite: false,
            off: false,
        },
        None,
    );
    assert!(denied_other.ok.is_none());
    assert_eq!(denied_other.error.expect("err").code, ErrorCode::Forbidden);
}

// ---------------------------------------------------------------------------
// M4-04: `request_obligations`, `callyard owed`, & Single Sleep-Aware Reminder
// ---------------------------------------------------------------------------

#[test]
fn m4_owed_fanout_independent_close_freestanding_type3_and_per_principal_acl() {
    let store = Arc::new(Store::open_in_memory().expect("store"));
    let clock = Arc::new(ControllableClock::new(1_700_300_000, 100));
    let probe = Arc::new(MockProbe::new(&[1000]));
    let broker = Broker::new(
        Arc::clone(&store),
        BrokerConfig {
            dangerously_skip_guardrails: false,
            operator_probe: probe,
            clock,
        },
    )
    .expect("broker");

    let (_ca, _) = register_and_join(&broker, 1000, 2301, "claude", "s-a", "alice", None);
    let (_cb, _) = register_and_join(&broker, 1000, 2302, "claude", "s-b", "bob", None);
    let (_cc, _) = register_and_join(&broker, 1000, 2303, "claude", "s-c", "carol", None);
    let (_cd, _) = register_and_join(&broker, 1000, 2304, "claude", "s-d", "dave", None);

    // Unjoined session for ACL test.
    let _ = call_ok(
        &broker,
        SocketChannel::Hook,
        2305,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::RegisterSession {
                harness: "claude".to_string(),
                profile_ns: "default".to_string(),
                native_session_id: "s-unjoined".to_string(),
                root_pid: 2305,
                harness_version: "2.1.352".to_string(),
                sandbox_mode: "sandboxed".to_string(),
                permission_mode: "default".to_string(),
                cwd: "/tmp/m4-work".to_string(),
                git_branch: None,
                model: None,
                endpoint_meta: serde_json::json!({}),
                agent_id: None,
                start_source: Some("startup".to_string()),
                derived_from_session_id: None,
            },
        ),
    );

    // A -> B, C Type-2 request.
    let sent = agent_call_with_ticket(
        &broker,
        2301,
        "claude",
        "s-a",
        RpcMethod::Send {
            msg_type: MessageType::Request,
            recipients: vec!["@bob".to_string(), "@carol".to_string()],
            body: "please review schema".to_string(),
        },
        None,
    );
    assert!(sent.ok.is_some());
    let req_short_id = match sent.ok.expect("sent") {
        RpcResult::MessageSent { short_id, .. } => short_id,
        other => panic!("unexpected sent: {other:?}"),
    };

    // Per-principal ACL checks (`ADR-0004`):
    // - @alice sees both (bob & carol)
    // - @bob sees ONLY bob
    // - @carol sees ONLY carol
    // - @dave sees 0
    // - unjoined sees NotJoined
    // - operator sees both
    let owed_for = |pid: u32, sid: &str| match agent_call_with_ticket(
        &broker,
        pid,
        "claude",
        sid,
        RpcMethod::ListOwed {
            include_closed: false,
        },
        None,
    )
    .ok
    .expect("owed")
    {
        RpcResult::OwedList { items, .. } => items,
        other => panic!("unexpected owed: {other:?}"),
    };

    assert_eq!(owed_for(2301, "s-a").len(), 2);
    let bob_owed = owed_for(2302, "s-b");
    assert_eq!(bob_owed.len(), 1);
    assert_eq!(bob_owed[0].recipient_name, "bob");
    let carol_owed = owed_for(2303, "s-c");
    assert_eq!(carol_owed.len(), 1);
    assert_eq!(carol_owed[0].recipient_name, "carol");
    assert_eq!(owed_for(2304, "s-d").len(), 0);

    let unjoined_resp = agent_call_with_ticket(
        &broker,
        2305,
        "claude",
        "s-unjoined",
        RpcMethod::ListOwed {
            include_closed: false,
        },
        None,
    );
    assert!(unjoined_resp.ok.is_none());
    assert_eq!(unjoined_resp.error.expect("err").code, ErrorCode::NotJoined);

    // Free-standing `send --type 3` from @bob MUST NOT close @bob's obligation (`ADR-0004`)!
    let free_t3 = agent_call_with_ticket(
        &broker,
        2302,
        "claude",
        "s-b",
        RpcMethod::Send {
            msg_type: MessageType::Reply,
            recipients: vec!["@alice".to_string()],
            body: "free-standing type 3 does not close request".to_string(),
        },
        None,
    );
    assert!(free_t3.ok.is_some());
    assert_eq!(
        owed_for(2302, "s-b").len(),
        1,
        "free-standing Type-3 must NEVER close obligation"
    );

    // Explicit `callyard reply <short_id>` from @bob closes ONLY @bob; @carol stays OPEN!
    let bob_reply = agent_call_with_ticket(
        &broker,
        2302,
        "claude",
        "s-b",
        RpcMethod::Reply {
            target_short_id: req_short_id.clone(),
            body: "looks good from bob".to_string(),
            note: None,
            extra_recipients: vec![],
        },
        None,
    );
    assert!(bob_reply.ok.is_some());
    let bob_reply_short = match bob_reply.ok.expect("reply") {
        RpcResult::Replied {
            closed_obligation,
            short_id,
            ..
        } => {
            assert!(closed_obligation);
            short_id
        }
        other => panic!("unexpected reply: {other:?}"),
    };

    assert!(
        owed_for(2302, "s-b").is_empty(),
        "bob's open obligation closed"
    );
    assert_eq!(
        owed_for(2303, "s-c").len(),
        1,
        "carol's obligation MUST remain open after bob replies"
    );

    // Operator `--all` retains historical `replied` record for bob with reply_short_id!
    let all_op = match call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::ListOwed {
                include_closed: true,
            },
        ),
    ) {
        RpcResult::OwedList { items, .. } => items,
        other => panic!("unexpected owed all: {other:?}"),
    };
    let bob_hist = all_op
        .iter()
        .find(|o| o.recipient_name == "bob")
        .expect("bob historical row");
    assert_eq!(bob_hist.state, OwedObligationState::Replied);
    assert_eq!(
        bob_hist.reply_short_id.as_deref(),
        Some(bob_reply_short.as_str())
    );
    let carol_open = all_op
        .iter()
        .find(|o| o.recipient_name == "carol")
        .expect("carol open row");
    assert_eq!(carol_open.state, OwedObligationState::Open);
}

#[test]
fn m4_owed_single_sleep_aware_reminder_approval_pending_unknown_and_suppression() {
    let store = Arc::new(Store::open_in_memory().expect("store"));
    let clock = Arc::new(ControllableClock::new(1_700_400_000, 100));
    let probe = Arc::new(MockProbe::new(&[1000]));
    let engine = Arc::new(RestartEngine::new(clock.now_secs(), clock.awake_secs()));
    let broker = Broker::new(
        Arc::clone(&store),
        BrokerConfig {
            dangerously_skip_guardrails: false,
            operator_probe: probe.clone(),
            clock: clock.clone(),
        },
    )
    .expect("broker")
    .with_restart_engine(Arc::clone(&engine));
    let _ = engine.on_daemon_start_fast(&broker);

    // Set reminder delay to 600 awake seconds.
    let _ = call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::SetAlertConfig {
                urgent_sound: None,
                paired_audio_fallback: None,
                owed_reminder_secs: Some(600),
            },
        ),
    );

    let (_ca, _) = register_and_join(&broker, 1000, 2401, "claude", "s-a", "alice", None);
    let (_cb, att_b) = register_and_join(&broker, 1000, 2402, "claude", "s-b", "bob", None);
    let (_cc, att_c) = register_and_join(&broker, 1000, 2403, "claude", "s-c", "carol", None);
    let (_cd, _) = register_and_join(&broker, 1000, 2404, "claude", "s-d", "dave", None);
    let (_ce, _) = register_and_join(&broker, 1000, 2405, "claude", "s-e", "erin", None);

    // Mark @carol as `waiting_approval` BEFORE delivery!
    assert!(
        store
            .set_attachment_state(&att_c, "waiting_approval", clock.now_secs())
            .expect("set waiting_approval")
    );

    // Send Type-2 request to bob (normal), carol (waiting_approval), dave (will become unknown),
    // and erin (will leave before reply).
    assert!(
        agent_call_with_ticket(
            &broker,
            2401,
            "claude",
            "s-a",
            RpcMethod::Send {
                msg_type: MessageType::Request,
                recipients: vec![
                    "@bob".to_string(),
                    "@carol".to_string(),
                    "@dave".to_string(),
                    "@erin".to_string(),
                ],
                body: "need signoff".to_string(),
            },
            None,
        )
        .ok
        .is_some()
    );

    // 1. Unsubmitted (`stored`): advancing 1000s fires ZERO reminders!
    clock.advance_awake(1000);
    assert_eq!(
        store
            .fire_due_owed_reminders(clock.now_secs())
            .expect("fire")
            .len(),
        0,
        "unsubmitted deliveries must never fire reminders"
    );

    // Deliver bob (accepted), carol (accepted while waiting_approval!), dave (uncertain -> unknown),
    // erin (accepted then leaves!).
    let deliverer = Arc::new(ScriptedDeliverer::default());
    let worker = DeliveryWorker::new(
        Arc::clone(&store),
        Arc::clone(broker.barrier()),
        deliverer.clone(),
        "w-owed",
        broker.daemon_gen(),
    )
    .with_clock(clock.clone())
    .with_probe(probe);

    // Step 1: bob -> accepted (starts reminder clock!)
    assert!(matches!(
        worker.step_once(clock.now_secs()).expect("bob"),
        StepOutcome::Dispatched {
            final_status: DeliveryStatus::Accepted,
            ..
        }
    ));
    // Step 2: carol -> accepted while `waiting_approval` (MUST NOT start reminder clock!)
    assert!(matches!(
        worker.step_once(clock.now_secs()).expect("carol"),
        StepOutcome::Dispatched {
            final_status: DeliveryStatus::Accepted,
            ..
        }
    ));
    // Step 3: dave -> uncertain (`unknown`, MUST suppress reminder!)
    deliverer.uncertain_next.store(true, Ordering::SeqCst);
    assert!(matches!(
        worker.step_once(clock.now_secs()).expect("dave"),
        StepOutcome::Dispatched {
            final_status: DeliveryStatus::Unknown,
            ..
        }
    ));
    // Step 4: erin -> accepted, then erin leaves the yard (`closed_unreplied` with `member_left`).
    assert!(matches!(
        worker.step_once(clock.now_secs()).expect("erin"),
        StepOutcome::Dispatched {
            final_status: DeliveryStatus::Accepted,
            ..
        }
    ));
    let _ = call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::Leave {
                for_member: Some("@erin".to_string()),
                confirmation_id: None,
            },
        ),
    );
    // Keep @bob idle/working (non-approval-pending).
    assert!(
        store
            .set_attachment_state(&att_b, "idle", clock.now_secs())
            .expect("bob idle")
    );

    // 2. Simulate 900s laptop sleep -> sleep-aware `reminder_due_at` for bob is extended +900s!
    clock.simulate_sleep(900, 10);
    let wake_sum = engine.tick(&broker);
    assert_eq!(wake_sum.sleep_gap_secs, 900);
    assert_eq!(
        store
            .fire_due_owed_reminders(clock.now_secs())
            .expect("after wake")
            .len(),
        0,
        "sleep must extend reminder_due_at so reminder does NOT fire immediately on wake"
    );

    // 3. Advance awake +650s (now past bob's extended due time), but PAUSE yard first (`SPEC.md` L111)!
    let _ = call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::Pause {
                reason: Some("no reminders while paused".to_string()),
                confirmation_id: None,
            },
        ),
    );
    clock.advance_awake(650);
    assert_eq!(
        store
            .fire_due_owed_reminders(clock.now_secs())
            .expect("paused")
            .len(),
        0,
        "callyard pause must suppress reminders immediately"
    );

    // 4. Resume yard -> ONLY @bob fires EXACTLY ONE reminder (carol/dave/erin all suppressed)!
    let _ = call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::Resume {
                drop_held: false,
                include_dnd: false,
                confirmation_id: None,
            },
        ),
    );
    let fired = match call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(None, CallerClaim::default(), RpcMethod::FireOwedReminders),
    ) {
        RpcResult::OwedRemindersFired {
            fired_count,
            reminder_msg_ids,
        } => (fired_count, reminder_msg_ids),
        other => panic!("unexpected fire result: {other:?}"),
    };
    assert_eq!(fired.0, 1, "only @bob is eligible for a reminder");
    assert_eq!(fired.1.len(), 1);

    // 5. Re-running FireOwedReminders later MUST fire 0 (strict at-most-once reminder!).
    clock.advance_awake(3600);
    let fired2 = store
        .fire_due_owed_reminders(clock.now_secs())
        .expect("second fire");
    assert!(fired2.is_empty(), "single reminder invariant violated!");

    // 6. Verify erin's historical `closed_unreplied` record preserves `closed_reason = "member_left"`.
    let all_items = match call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::ListOwed {
                include_closed: true,
            },
        ),
    ) {
        RpcResult::OwedList { items, .. } => items,
        other => panic!("unexpected owed: {other:?}"),
    };
    let erin_row = all_items
        .iter()
        .find(|o| o.recipient_name == "erin")
        .expect("erin historical row");
    assert_eq!(erin_row.state, OwedObligationState::ClosedUnreplied);
    assert_eq!(erin_row.closed_reason.as_deref(), Some("member_left"));
}

#[test]
fn m4_owed_observe_prompt_before_ack_starts_reminder_clock_while_unknown_suppresses() {
    let store = Arc::new(Store::open_in_memory().expect("store"));
    let clock = Arc::new(ControllableClock::new(1_700_450_000, 100));
    let probe = Arc::new(MockProbe::new(&[1000]));
    let broker = Broker::new(
        Arc::clone(&store),
        BrokerConfig {
            dangerously_skip_guardrails: false,
            operator_probe: probe.clone(),
            clock: clock.clone(),
        },
    )
    .expect("broker");

    let _ = call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::SetAlertConfig {
                urgent_sound: None,
                paired_audio_fallback: None,
                owed_reminder_secs: Some(300),
            },
        ),
    );

    let (_ca, _) = register_and_join(&broker, 1000, 2451, "claude", "s-a", "alice", None);
    let (_cb, _) = register_and_join(&broker, 1000, 2452, "claude", "s-b", "bob", None);
    let (_cc, _) = register_and_join(&broker, 1000, 2453, "claude", "s-c", "carol", None);

    let sent = agent_call_with_ticket(
        &broker,
        2451,
        "claude",
        "s-a",
        RpcMethod::Send {
            msg_type: MessageType::Request,
            recipients: vec!["@bob".to_string(), "@carol".to_string()],
            body: "observe-before-ack regression".to_string(),
        },
        None,
    );
    let short_id = match sent.ok.expect("sent") {
        RpcResult::MessageSent { short_id, .. } => short_id,
        other => panic!("unexpected: {other:?}"),
    };

    // Deliverer that invokes `ObservePrompt` BEFORE returning `Accepted` (simulating live Claude
    // `UserPromptSubmit` firing faster than the plugin HTTP `/ack` round-trip!).
    struct ObserveBeforeAckDeliverer {
        store: Arc<Store>,
        clock: Arc<ControllableClock>,
        uncertain_recipient: String,
    }
    impl HarnessDeliverer for ObserveBeforeAckDeliverer {
        fn deliver(&self, dispatch: &DeliveryDispatch) -> DeliveryAttemptOutcome {
            if dispatch.recipient_name == self.uncertain_recipient {
                return DeliveryAttemptOutcome::Uncertain {
                    reason: "simulated uncertain delivery".to_string(),
                };
            }
            let _ = self.store.observe_delivery_attempt(
                &dispatch.delivery_id,
                &dispatch.attempt_id,
                &dispatch.conversation_id,
                dispatch.recipient_epoch,
                "prompt-hook-1",
                &dispatch.rendered_envelope_sha256,
                self.clock.now_secs(),
            );
            DeliveryAttemptOutcome::Accepted {
                native_corr_id: Some("plugin-ack-1".to_string()),
                guidance_delivered: true,
            }
        }
    }

    let worker = DeliveryWorker::new(
        Arc::clone(&store),
        Arc::clone(broker.barrier()),
        Arc::new(ObserveBeforeAckDeliverer {
            store: Arc::clone(&store),
            clock: Arc::clone(&clock),
            uncertain_recipient: "carol".to_string(),
        }),
        "w-obs-race",
        broker.daemon_gen(),
    )
    .with_clock(clock.clone())
    .with_probe(probe);

    // Bob: `ObservePrompt` transitions `Attempting -> Accepted` BEFORE `record_attempt_accepted`.
    assert!(matches!(
        worker.step_once(clock.now_secs()).expect("bob"),
        StepOutcome::Dispatched {
            final_status: DeliveryStatus::Accepted,
            ..
        }
    ));
    // Carol: `Attempting -> Unknown`, then later observed (`Unknown -> Accepted`).
    let carol_dlv_id = match worker.step_once(clock.now_secs()).expect("carol") {
        StepOutcome::Dispatched {
            delivery_id,
            final_status: DeliveryStatus::Unknown,
            ..
        } => delivery_id,
        other => panic!("expected Unknown for carol, got {other:?}"),
    };
    let carol_dlv = store
        .get_delivery(&carol_dlv_id)
        .expect("get")
        .expect("present");
    let _ = store
        .observe_delivery_attempt(
            &carol_dlv.delivery_id,
            carol_dlv
                .uncertain_attempt_id
                .as_deref()
                .expect("uncertain attempt"),
            &carol_dlv.recipient_conv_id,
            carol_dlv.recipient_epoch,
            "late-obs-carol",
            carol_dlv.rendered_envelope_sha256.as_deref().expect("sha"),
            clock.now_secs(),
        )
        .expect("late observe carol");

    // Advance past `owed_reminder_secs`: Bob MUST fire 1 reminder; Carol (was Unknown!) MUST fire 0!
    clock.advance_awake(350);
    let fired = store
        .fire_due_owed_reminders(clock.now_secs())
        .expect("fire");
    assert_eq!(fired.len(), 1, "expected exactly 1 reminder (for bob only)");
    assert_eq!(fired[0].recipient_name, "bob");
    assert_eq!(fired[0].parent_short_id, short_id);
}

#[test]
fn m4_owed_race_reply_beats_scheduled_reminder_and_crash_between_schedule_and_submit() {
    let store = Arc::new(Store::open_in_memory().expect("store"));
    let clock = Arc::new(ControllableClock::new(1_700_500_000, 100));
    let probe = Arc::new(MockProbe::new(&[1000]));
    let broker = Broker::new(
        Arc::clone(&store),
        BrokerConfig {
            dangerously_skip_guardrails: false,
            operator_probe: probe.clone(),
            clock: clock.clone(),
        },
    )
    .expect("broker");

    let _ = call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::SetAlertConfig {
                urgent_sound: None,
                paired_audio_fallback: None,
                owed_reminder_secs: Some(300),
            },
        ),
    );

    let (_ca, _) = register_and_join(&broker, 1000, 2501, "claude", "s-a", "alice", None);
    let (_cc, _) = register_and_join(&broker, 1000, 2502, "claude", "s-c", "carol", None);

    let deliverer = Arc::new(ScriptedDeliverer::default());
    let worker = DeliveryWorker::new(
        Arc::clone(&store),
        Arc::clone(broker.barrier()),
        deliverer.clone(),
        "w-owed-crash",
        broker.daemon_gen(),
    )
    .with_clock(clock.clone())
    .with_probe(probe.clone());

    // --- Scenario A: Crash between scheduling reminder & worker submission ---
    let sent1 = agent_call_with_ticket(
        &broker,
        2501,
        "claude",
        "s-a",
        RpcMethod::Send {
            msg_type: MessageType::Request,
            recipients: vec!["@carol".to_string()],
            body: "request 1 crash-test".to_string(),
        },
        None,
    );
    let short1 = match sent1.ok.expect("sent1") {
        RpcResult::MessageSent { short_id, .. } => short_id,
        other => panic!("unexpected: {other:?}"),
    };
    assert!(matches!(
        worker.step_once(clock.now_secs()).expect("deliver req1"),
        StepOutcome::Dispatched {
            final_status: DeliveryStatus::Accepted,
            ..
        }
    ));

    // Advance past reminder delay and schedule the reminder in SQLite (`status = 'stored'`).
    clock.advance_awake(350);
    let fired1 = store
        .fire_due_owed_reminders(clock.now_secs())
        .expect("schedule rem1");
    assert_eq!(fired1.len(), 1);

    // Simulate daemon crash right after scheduling (before worker dispatches reminder!),
    // restart daemon (bump daemon_gen + startup recovery), and have @carol reply FIRST!
    let new_gen = store.bump_daemon_gen().expect("bump gen");
    let _ = store
        .recover_on_startup(new_gen, clock.now_secs())
        .expect("recover");

    let rep1 = agent_call_with_ticket(
        &broker,
        2502,
        "claude",
        "s-c",
        RpcMethod::Reply {
            target_short_id: short1,
            body: "replied right after restart".to_string(),
            note: None,
            extra_recipients: vec![],
        },
        None,
    );
    assert!(rep1.ok.is_some());

    // Drain worker after restart: stale reminder MUST be dropped BEFORE `commit_attempting`!
    let count_before_rem_check = deliverer
        .delivered_bodies
        .lock()
        .expect("bodies")
        .iter()
        .filter(|b| b.contains("Reminder: request"))
        .count();
    assert_eq!(count_before_rem_check, 0);

    let post_crash_worker = DeliveryWorker::new(
        Arc::clone(&store),
        Arc::clone(broker.barrier()),
        deliverer.clone(),
        "w-owed-post-crash",
        new_gen,
    )
    .with_clock(clock.clone())
    .with_probe(probe.clone());

    let mut saw_fenced_reminder = false;
    for _ in 0..4 {
        match post_crash_worker
            .step_once(clock.now_secs())
            .expect("step post-crash")
        {
            StepOutcome::FencedOutBeforeAttempting { .. } => saw_fenced_reminder = true,
            StepOutcome::Dispatched { .. } => {}
            StepOutcome::Idle => break,
            other => panic!("unexpected outcome: {other:?}"),
        }
    }
    assert!(
        saw_fenced_reminder,
        "stale reminder scheduled before crash must be dropped once reply arrived!"
    );
    let rem_delivered_a = deliverer
        .delivered_bodies
        .lock()
        .expect("bodies")
        .iter()
        .filter(|b| b.contains("Reminder: request"))
        .count();
    assert_eq!(
        rem_delivered_a, 0,
        "ZERO reminder deliveries may reach @carol after reply!"
    );

    // --- Scenario B: Concurrent race — worker claims reminder & pauses in `after_claim` while @carol replies ---
    let sent2 = agent_call_with_ticket(
        &broker,
        2501,
        "claude",
        "s-a",
        RpcMethod::Send {
            msg_type: MessageType::Request,
            recipients: vec!["@carol".to_string()],
            body: "request 2 live-race".to_string(),
        },
        None,
    );
    let short2 = match sent2.ok.expect("sent2") {
        RpcResult::MessageSent { short_id, .. } => short_id,
        other => panic!("unexpected: {other:?}"),
    };
    assert!(matches!(
        post_crash_worker
            .step_once(clock.now_secs())
            .expect("deliver req2"),
        StepOutcome::Dispatched {
            final_status: DeliveryStatus::Accepted,
            ..
        }
    ));
    clock.advance_awake(350);
    let fired2 = store
        .fire_due_owed_reminders(clock.now_secs())
        .expect("schedule rem2");
    assert_eq!(fired2.len(), 1);

    struct ReplyRaceHook {
        broker_reply_done: Arc<(Mutex<(bool, bool)>, Condvar)>,
    }
    impl WorkerStepHooks for ReplyRaceHook {
        fn after_claim(&self, _claimed: &ClaimedDelivery) -> bool {
            let (lock, cv) = &*self.broker_reply_done;
            let mut st = lock.lock().expect("lock");
            st.0 = true;
            cv.notify_all();
            while !st.1 {
                st = cv.wait(st).expect("wait");
            }
            true
        }
    }

    let race_sync = Arc::new((Mutex::new((false, false)), Condvar::new()));
    let race_worker = DeliveryWorker::new(
        Arc::clone(&store),
        Arc::clone(broker.barrier()),
        deliverer.clone(),
        "w-owed-live-race",
        new_gen,
    )
    .with_hooks(Arc::new(ReplyRaceHook {
        broker_reply_done: Arc::clone(&race_sync),
    }))
    .with_clock(clock.clone())
    .with_probe(probe);

    let now_race = clock.now_secs();
    let jh = thread::spawn(move || race_worker.step_once(now_race));

    {
        let (lock, cv) = &*race_sync;
        let mut st = lock.lock().expect("lock");
        while !st.0 {
            st = cv.wait(st).expect("wait");
        }
    }

    // @carol replies while reminder is already `claimed`!
    let rep2 = agent_call_with_ticket(
        &broker,
        2502,
        "claude",
        "s-c",
        RpcMethod::Reply {
            target_short_id: short2,
            body: "carol beats claimed reminder".to_string(),
            note: None,
            extra_recipients: vec![],
        },
        None,
    );
    assert!(rep2.ok.is_some());

    {
        let (lock, cv) = &*race_sync;
        let mut st = lock.lock().expect("lock");
        st.1 = true;
        cv.notify_all();
    }

    let out_b = jh.join().expect("join").expect("race step");
    assert!(
        matches!(out_b, StepOutcome::FencedOutBeforeAttempting { .. }),
        "reply must beat claimed reminder before commit_attempting: got {out_b:?}"
    );
    let rem_delivered_b = deliverer
        .delivered_bodies
        .lock()
        .expect("bodies")
        .iter()
        .filter(|b| b.contains("Reminder: request"))
        .count();
    assert_eq!(rem_delivered_b, 0);
}

// ---------------------------------------------------------------------------
// M4-02 & M4-05: Alerts, Quiet Hours, Coalescing, Rate Cap, Urgent ACL,
// Stale-Surface-Safe Click-to-Focus & Operator-Gated `callyard watch`
// ---------------------------------------------------------------------------

#[test]
fn m4_alert_routing_quiet_hours_mute_coalescing_rate_cap_urgent_acl_and_pause_bypass() {
    let store = Arc::new(Store::open_in_memory().expect("store"));
    // 2023-11-14 14:00:00 UTC (outside 22:00-07:00 quiet hours)
    let clock = Arc::new(ControllableClock::new(1_700_056_800, 100));
    let probe = Arc::new(MockProbe::new(&[1000]));
    let notifier = Arc::new(RecordingRichNotifier::default());
    let host_runner = Arc::new(MockHostRunner::new(&["term_1"]));
    let broker = Broker::new(
        Arc::clone(&store),
        BrokerConfig {
            dangerously_skip_guardrails: false,
            operator_probe: probe.clone(),
            clock: clock.clone(),
        },
    )
    .expect("broker")
    .with_notifier(notifier.clone())
    .with_host_runner(host_runner.clone());

    let (_c1, _) = register_and_join(
        &broker,
        1000,
        2601,
        "claude",
        "s-cmux",
        "worker",
        Some(("cmux2", "cmux-inst-1", "term_1")),
    );
    let (_c2, _) = register_and_join(
        &broker,
        1000,
        2602,
        "claude",
        "s-rex",
        "rexworker",
        Some(("rex", "rex-inst-1", "block:1")),
    );

    // Configure non-Sosumi configurable sound (`Glass.aiff`) + paired audio fallback opt-in.
    let _ = call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::SetAlertConfig {
                urgent_sound: Some("Glass.aiff".to_string()),
                paired_audio_fallback: Some(true),
                owed_reminder_secs: None,
            },
        ),
    );

    // Pause yard AND put @worker on DND — alerts MUST still bypass both!
    let _ = call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::Pause {
                reason: Some("alerts bypass pause".to_string()),
                confirmation_id: None,
            },
        ),
    );
    let _ = call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::SetDnd {
                for_member: Some("@worker".to_string()),
                duration_secs: None,
                indefinite: true,
                off: false,
            },
        ),
    );

    // 1. Normal alert on `cmux2` -> queued synchronously (<5ms hook-safe, `H6`) and delivered
    //    asynchronously via host-first (`host:cmux2`), Swift notifier NOT called!
    let a1 = agent_call_with_ticket(
        &broker,
        2601,
        "claude",
        "s-cmux",
        RpcMethod::SendAlert {
            urgent: false,
            message: "build passed".to_string(),
        },
        None,
    );
    let a1_id = match a1.ok.expect("a1") {
        RpcResult::AlertDispatched {
            alert_id,
            route_taken,
            queued,
            coalesced,
            ..
        } => {
            assert_eq!(route_taken, "queued");
            assert!(queued);
            assert!(!coalesced);
            alert_id
        }
        other => panic!("unexpected a1: {other:?}"),
    };
    broker.flush_alert_dispatches();
    let a1_rec = store.get_alert_by_id(&a1_id).expect("get").expect("a1 rec");
    assert_eq!(a1_rec.route_taken, "host:cmux2");
    assert!(a1_rec.suppressed_reason.is_none());
    assert_eq!(host_runner.cmux_notify_calls.lock().expect("cmux").len(), 1);
    assert!(notifier.rich_alerts.lock().expect("rich").is_empty());

    // 2. 10-second per-conversation coalescing: second normal alert at T+3 is coalesced!
    clock.advance_awake(3);
    let a2 = agent_call_with_ticket(
        &broker,
        2601,
        "claude",
        "s-cmux",
        RpcMethod::SendAlert {
            urgent: false,
            message: "build passed again".to_string(),
        },
        None,
    );
    match a2.ok.expect("a2") {
        RpcResult::AlertDispatched {
            coalesced,
            coalesced_count,
            delivered,
            queued,
            ..
        } => {
            assert!(coalesced);
            assert_eq!(coalesced_count, 2);
            assert!(!delivered);
            assert!(!queued);
        }
        other => panic!("unexpected a2: {other:?}"),
    }

    // 3. Normal alert on `rex` -> falls back cleanly to Focus-respecting `os_fallback:osascript`
    //    (NEVER touching Focus-allowed `dev.callyard.notifier` per `ADR-0011`, `M1`)!
    let a_rex = agent_call_with_ticket(
        &broker,
        2602,
        "claude",
        "s-rex",
        RpcMethod::SendAlert {
            urgent: false,
            message: "rex task ready".to_string(),
        },
        None,
    );
    let a_rex_id = match a_rex.ok.expect("a_rex") {
        RpcResult::AlertDispatched {
            alert_id, queued, ..
        } => {
            assert!(queued);
            alert_id
        }
        other => panic!("unexpected a_rex: {other:?}"),
    };
    broker.flush_alert_dispatches();
    let a_rex_rec = store
        .get_alert_by_id(&a_rex_id)
        .expect("get")
        .expect("a_rex rec");
    assert_eq!(a_rex_rec.route_taken, "os_fallback:osascript");
    assert!(notifier.rich_alerts.lock().expect("rich").is_empty());
    assert_eq!(notifier.os_fallback_alerts.lock().expect("os_fb").len(), 1);

    // 4. Urgent ACL (`ADR-0004`): denied by default; agent denied even in `yolo`;
    //    operator requires OOB confirmation in `standard` mode!
    let u_denied = agent_call_with_ticket(
        &broker,
        2601,
        "claude",
        "s-cmux",
        RpcMethod::SendAlert {
            urgent: true,
            message: "unauthorized urgent".to_string(),
        },
        None,
    );
    assert!(u_denied.ok.is_none());
    assert_eq!(u_denied.error.expect("err").code, ErrorCode::Forbidden);

    // Even in YOLO mode, an agent can NEVER grant urgent ACLs!
    let broker_yolo = Broker::new(
        Arc::clone(&store),
        BrokerConfig {
            dangerously_skip_guardrails: true,
            operator_probe: probe,
            clock: clock.clone(),
        },
    )
    .expect("yolo");
    let agent_grant_denied = agent_call_with_ticket(
        &broker_yolo,
        2601,
        "claude",
        "s-cmux",
        RpcMethod::SetUrgentAllowed {
            member_name: "worker".to_string(),
            allowed: true,
            confirmation_id: None,
        },
        None,
    );
    assert!(agent_grant_denied.ok.is_none());
    assert_eq!(
        agent_grant_denied.error.expect("err").code,
        ErrorCode::NotOperatorTerminal
    );

    // Operator in `standard` mode triggers OOB confirmation -> confirm -> apply atomically.
    let need_oob = call_err(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::SetUrgentAllowed {
                member_name: "worker".to_string(),
                allowed: true,
                confirmation_id: None,
            },
        ),
    );
    assert_eq!(need_oob.code, ErrorCode::ConfirmationRequired);
    let cid = need_oob.confirmation.expect("prompt").confirmation_id;
    let _ = call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::Confirm {
                confirmation_id: cid.clone(),
            },
        ),
    );
    let granted = call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::SetUrgentAllowed {
                member_name: "worker".to_string(),
                allowed: true,
                confirmation_id: Some(cid),
            },
        ),
    );
    assert!(matches!(
        granted,
        RpcResult::UrgentAllowedUpdated {
            urgent_allowed: true,
            ..
        }
    ));

    // 5. Urgent alert from allowlisted @worker -> SKIPS cmux notify, goes straight to Swift
    //    notifier with `Glass.aiff` + `paired_audio_fallback = true`, NOT coalesced by normal!
    let u1 = agent_call_with_ticket(
        &broker,
        2601,
        "claude",
        "s-cmux",
        RpcMethod::SendAlert {
            urgent: true,
            message: "urgent #1".to_string(),
        },
        None,
    );
    let u1_id = match u1.ok.expect("u1") {
        RpcResult::AlertDispatched {
            alert_id,
            queued,
            coalesced,
            ..
        } => {
            assert!(queued);
            assert!(!coalesced);
            alert_id
        }
        other => panic!("unexpected u1: {other:?}"),
    };
    broker.flush_alert_dispatches();
    assert_eq!(
        store
            .get_alert_by_id(&u1_id)
            .expect("get")
            .expect("u1 rec")
            .route_taken,
        "swift_notifier:urgent"
    );
    assert_eq!(
        host_runner.cmux_notify_calls.lock().expect("cmux").len(),
        1,
        "urgent must skip cmux notify"
    );
    {
        let sent_rich = notifier.rich_alerts.lock().expect("rich");
        let last = sent_rich.last().expect("urgent rich alert");
        assert_eq!(last.urgency, AlertUrgency::Urgent);
        assert_eq!(
            last.sound,
            AlertSoundPolicy::Named("Glass.aiff".to_string())
        );
        assert!(last.paired_audio_fallback);
    }

    // 6. Global 3/min urgent rate cap: #2 at +15s, #3 at +30s succeed; #4 at +45s suppressed!
    clock.advance_awake(15);
    let u2 = agent_call_with_ticket(
        &broker,
        2601,
        "claude",
        "s-cmux",
        RpcMethod::SendAlert {
            urgent: true,
            message: "urgent #2".to_string(),
        },
        None,
    );
    assert!(matches!(
        u2.ok.expect("u2"),
        RpcResult::AlertDispatched { queued: true, .. }
    ));
    broker.flush_alert_dispatches();

    clock.advance_awake(15);
    let u3 = agent_call_with_ticket(
        &broker,
        2601,
        "claude",
        "s-cmux",
        RpcMethod::SendAlert {
            urgent: true,
            message: "urgent #3".to_string(),
        },
        None,
    );
    assert!(matches!(
        u3.ok.expect("u3"),
        RpcResult::AlertDispatched { queued: true, .. }
    ));
    broker.flush_alert_dispatches();

    clock.advance_awake(15);
    let u4 = agent_call_with_ticket(
        &broker,
        2601,
        "claude",
        "s-cmux",
        RpcMethod::SendAlert {
            urgent: true,
            message: "urgent #4 over cap".to_string(),
        },
        None,
    );
    match u4.ok.expect("u4") {
        RpcResult::AlertDispatched {
            delivered,
            queued,
            suppressed_reason,
            ..
        } => {
            assert!(!delivered);
            assert!(!queued);
            assert_eq!(suppressed_reason.as_deref(), Some("urgent_rate_limit"));
        }
        other => panic!("unexpected u4: {other:?}"),
    }

    // 7. Global mute suppresses alerts until unmuted.
    clock.advance_awake(70);
    let _ = call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::SetMute {
                muted: Some(true),
                duration_secs: Some(120),
            },
        ),
    );
    let muted_res = agent_call_with_ticket(
        &broker,
        2601,
        "claude",
        "s-cmux",
        RpcMethod::SendAlert {
            urgent: true,
            message: "silenced by mute".to_string(),
        },
        None,
    );
    match muted_res.ok.expect("muted") {
        RpcResult::AlertDispatched {
            delivered,
            queued,
            suppressed_reason,
            ..
        } => {
            assert!(!delivered);
            assert!(!queued);
            assert_eq!(suppressed_reason.as_deref(), Some("muted"));
        }
        other => panic!("unexpected muted: {other:?}"),
    }
    let _ = call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::SetMute {
                muted: Some(false),
                duration_secs: None,
            },
        ),
    );

    // 8. Human quiet hours: set `22:00-07:00` UTC, advance to 23:00 UTC -> urgent downgraded &
    //    routed via silent Focus-respecting `os_fallback:osascript_silent`, ZERO Swift calls (`M1`)!
    let _ = call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::SetQuietHours {
                spec: Some("22:00-07:00".to_string()),
                clear: false,
                tz_offset_mins: Some(0),
            },
        ),
    );
    // Advance 9 hours (14:00 -> 23:00 UTC).
    clock.advance_awake(9 * 3600);
    let rich_count_before_qh = notifier.rich_alerts.lock().expect("rich").len();
    let qh_res = agent_call_with_ticket(
        &broker,
        2601,
        "claude",
        "s-cmux",
        RpcMethod::SendAlert {
            urgent: true,
            message: "late night urgent".to_string(),
        },
        None,
    );
    let qh_id = match qh_res.ok.expect("qh_res") {
        RpcResult::AlertDispatched {
            alert_id,
            quiet_hours_silenced,
            queued,
            ..
        } => {
            assert!(queued);
            assert!(quiet_hours_silenced);
            alert_id
        }
        other => panic!("unexpected qh_res: {other:?}"),
    };
    broker.flush_alert_dispatches();
    assert_eq!(
        store
            .get_alert_by_id(&qh_id)
            .expect("get")
            .expect("qh rec")
            .route_taken,
        "os_fallback:osascript_silent"
    );
    assert_eq!(
        notifier.rich_alerts.lock().expect("rich").len(),
        rich_count_before_qh,
        "quiet hours must NOT dispatch via Focus-allowed Swift notifier (`M1`)"
    );
    let last_qh = notifier
        .os_fallback_alerts
        .lock()
        .expect("os_fb")
        .last()
        .expect("qh os fallback")
        .clone();
    assert_eq!(last_qh.urgency, AlertUrgency::Normal);
    assert_eq!(last_qh.sound, AlertSoundPolicy::Silent);
}

#[test]
fn m4_alert_stale_surface_safe_click_to_focus_refuses_reused_and_offline_surfaces() {
    let store = Arc::new(Store::open_in_memory().expect("store"));
    let clock = Arc::new(ControllableClock::new(1_700_600_000, 100));
    let probe = Arc::new(MockProbe::new(&[1000]).with_notifier_callbacks(&[9999]));
    let notifier = Arc::new(RecordingRichNotifier::default());
    let host_runner = Arc::new(MockHostRunner::new(&["term_1"]));
    let broker = Broker::new(
        Arc::clone(&store),
        BrokerConfig {
            dangerously_skip_guardrails: false,
            operator_probe: probe.clone(),
            clock: clock.clone(),
        },
    )
    .expect("broker")
    .with_notifier(notifier)
    .with_host_runner(host_runner.clone());

    let (_c_alpha, _) = register_and_join(
        &broker,
        1000,
        2701,
        "claude",
        "sess-alpha-111",
        "alpha",
        Some(("cmux2", "cmux-1", "term_1")),
    );

    let alert_resp = agent_call_with_ticket(
        &broker,
        2701,
        "claude",
        "sess-alpha-111",
        RpcMethod::SendAlert {
            urgent: false,
            message: "click me".to_string(),
        },
        None,
    );
    let alert_id = match alert_resp.ok.expect("alert") {
        RpcResult::AlertDispatched { alert_id, .. } => alert_id,
        other => panic!("unexpected: {other:?}"),
    };

    // 1. Agent cannot call `FocusAlert` directly (operator or CallyardNotifier callback only!).
    let agent_focus_err = broker.handle_request_on(
        SocketChannel::Broker,
        op_peer(2701),
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::FocusAlert {
                alert_id: alert_id.clone(),
            },
        ),
    );
    assert!(agent_focus_err.ok.is_none());
    assert_eq!(
        agent_focus_err.error.expect("err").code,
        ErrorCode::NotOperatorTerminal
    );

    // 2. Live click via verified `CallyardNotifier` callback PID (9999) -> focuses `term_1`!
    let live_focus = call_ok(
        &broker,
        SocketChannel::Broker,
        9999,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::FocusAlert {
                alert_id: alert_id.clone(),
            },
        ),
    );
    match live_focus {
        RpcResult::AlertFocused { outcome, .. } => assert_eq!(outcome, "focused"),
        other => panic!("unexpected live focus: {other:?}"),
    }
    assert_eq!(host_runner.cmux_focus_calls.lock().expect("focus").len(), 1);

    // 3. Offline click: @alpha ends its session -> MUST refuse focus and return exact resume_cmd!
    let _ = call_ok(
        &broker,
        SocketChannel::Hook,
        2701,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::SessionEnd {
                harness: "claude".to_string(),
                native_session_id: "sess-alpha-111".to_string(),
                reason: "exit".to_string(),
                root_pid: 2701,
                agent_id: None,
            },
        ),
    );
    let offline_focus = call_ok(
        &broker,
        SocketChannel::Broker,
        9999,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::FocusAlert {
                alert_id: alert_id.clone(),
            },
        ),
    );
    match offline_focus {
        RpcResult::AlertFocused {
            outcome,
            resume_cmd,
            ..
        } => {
            assert_eq!(outcome, "session_offline");
            assert!(
                resume_cmd
                    .as_deref()
                    .is_some_and(|c| c.contains("sess-alpha-111")),
                "missing safe resume_cmd: {resume_cmd:?}"
            );
        }
        other => panic!("unexpected offline focus: {other:?}"),
    }
    assert_eq!(
        host_runner.cmux_focus_calls.lock().expect("focus").len(),
        1,
        "offline click must NOT invoke host focus"
    );

    // 4. Reused-surface click (`Codex #9`): DIFFERENT session `@beta` opens on the EXACT SAME
    //    `cmux2` surface `term_1`! Clicking `@alpha`'s old notification MUST NEVER focus `@beta`!
    let (_c_beta, _) = register_and_join(
        &broker,
        1000,
        2702,
        "claude",
        "sess-beta-222",
        "beta",
        Some(("cmux2", "cmux-1", "term_1")),
    );
    let reused_focus = call_ok(
        &broker,
        SocketChannel::Broker,
        9999,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::FocusAlert { alert_id },
        ),
    );
    match reused_focus {
        RpcResult::AlertFocused {
            outcome,
            detail,
            resume_cmd,
            ..
        } => {
            assert_eq!(outcome, "stale_surface_reused");
            assert!(
                detail.contains("@beta"),
                "detail should name owner: {detail}"
            );
            assert!(
                resume_cmd
                    .as_deref()
                    .is_some_and(|c| c.contains("sess-alpha-111")),
                "reused surface must return original session's resume_cmd: {resume_cmd:?}"
            );
        }
        other => panic!("unexpected reused focus: {other:?}"),
    }
    assert_eq!(
        host_runner.cmux_focus_calls.lock().expect("focus").len(),
        1,
        "reused-surface click MUST NEVER invoke cmux focus on @beta!"
    );
}

#[test]
fn m4_watch_operator_acl_snapshot_and_narrow_dock_rendering() {
    let store = Arc::new(Store::open_in_memory().expect("store"));
    let clock = Arc::new(ControllableClock::new(1_700_700_000, 100));
    let probe = Arc::new(MockProbe::new(&[1000]));
    let broker = Broker::new(
        Arc::clone(&store),
        BrokerConfig {
            dangerously_skip_guardrails: true,
            operator_probe: probe,
            clock,
        },
    )
    .expect("broker");

    let (_c1, _) = register_and_join(&broker, 1000, 2801, "claude", "s-w1", "backend", None);

    // Joined peer MUST BE DENIED `WatchSnapshot` (`ADR-0004`, `M4-05`) — even in YOLO mode!
    let peer_denied = agent_call_with_ticket(
        &broker,
        2801,
        "claude",
        "s-w1",
        RpcMethod::WatchSnapshot,
        None,
    );
    assert!(peer_denied.ok.is_none());
    assert_eq!(
        peer_denied.error.expect("err").code,
        ErrorCode::NotOperatorTerminal
    );

    // Verified outside operator succeeds and receives live `WatchSnapshot` with YOLO mode!
    let snap = match call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(None, CallerClaim::default(), RpcMethod::WatchSnapshot),
    ) {
        RpcResult::WatchSnapshot(s) => *s,
        other => panic!("unexpected watch snapshot: {other:?}"),
    };
    assert_eq!(snap.guardrails_mode, GuardrailMode::Yolo);
    assert!(snap.process_yolo_override);
    assert_eq!(snap.members.len(), 1);
    assert_eq!(snap.members[0].name, "backend");
}

// ===========================================================================
// Round 1 Audit Regression Suite (`H1`–`H7`, `M1`–`M4`)
// ===========================================================================

#[test]
fn m4_dnd_retryable_nack_recomputes_held_dnd_and_m3_four_state_ttl_and_closed_reasons() {
    let store = Arc::new(Store::open_in_memory().expect("store"));
    let clock = Arc::new(ControllableClock::new(1_701_000_000, 100));
    let probe = Arc::new(MockProbe::new(&[1000]));
    let broker = Arc::new(
        Broker::new(
            Arc::clone(&store),
            BrokerConfig {
                dangerously_skip_guardrails: false,
                operator_probe: probe.clone(),
                clock: clock.clone(),
            },
        )
        .expect("broker"),
    );

    let (c_alpha, _) = register_and_join(&broker, 1000, 3101, "claude", "s-h1-a", "alpha", None);
    let (c_beta, _) = register_and_join(&broker, 1000, 3102, "claude", "s-h1-b", "beta", None);
    let (c_carol, _) = register_and_join(&broker, 1000, 3103, "claude", "s-h1-c", "carol", None);
    let (c_dave, _) = register_and_join(&broker, 1000, 3104, "claude", "s-h1-d", "dave", None);
    let (c_erin, _) = register_and_join(&broker, 1000, 3105, "claude", "s-h1-e", "erin", None);

    // -----------------------------------------------------------------------
    // H1: Enable DND for @beta BETWEEN native handoff release and retryable NACK!
    // -----------------------------------------------------------------------
    let dnd_race_dlv_id = match agent_call_with_ticket(
        &broker,
        3101,
        "claude",
        "s-h1-a",
        RpcMethod::Send {
            msg_type: MessageType::Fyi,
            recipients: vec!["@beta".to_string()],
            body: "h1 in-flight retryable vs dnd".to_string(),
        },
        None,
    )
    .ok
    .expect("send h1")
    {
        RpcResult::MessageSent { delivery_ids, .. } => delivery_ids[0].clone(),
        other => panic!("unexpected: {other:?}"),
    };

    struct EnableDndBeforeNackDeliverer {
        broker: Arc<Broker>,
    }
    impl HarnessDeliverer for EnableDndBeforeNackDeliverer {
        fn deliver(&self, _dispatch: &DeliveryDispatch) -> DeliveryAttemptOutcome {
            DeliveryAttemptOutcome::RetryableError {
                reason: "transient busy".to_string(),
                retry_after_secs: 5,
            }
        }
        fn deliver_with_handoff(
            &self,
            _dispatch: &DeliveryDispatch,
            on_handoff_initiated: Box<dyn FnOnce() + Send>,
        ) -> DeliveryAttemptOutcome {
            // Release DispatchBarrier as soon as native handoff starts, then enable DND BEFORE NACK!
            on_handoff_initiated();
            let _ = call_ok(
                &self.broker,
                SocketChannel::Broker,
                1000,
                &RpcRequest::new(
                    None,
                    CallerClaim::default(),
                    RpcMethod::SetDnd {
                        for_member: Some("@beta".to_string()),
                        duration_secs: Some(600),
                        indefinite: false,
                        off: false,
                    },
                ),
            );
            DeliveryAttemptOutcome::RetryableError {
                reason: "transient busy after dnd enabled".to_string(),
                retry_after_secs: 5,
            }
        }
    }

    let nack_worker = DeliveryWorker::new(
        Arc::clone(&store),
        Arc::clone(broker.barrier()),
        Arc::new(EnableDndBeforeNackDeliverer {
            broker: Arc::clone(&broker),
        }),
        "w-h1-nack",
        broker.daemon_gen(),
    )
    .with_clock(clock.clone())
    .with_probe(probe.clone());

    let step = nack_worker
        .step_once(clock.now_secs())
        .expect("step h1 nack");
    assert!(matches!(
        step,
        StepOutcome::Dispatched {
            final_status: DeliveryStatus::FailedRetryable,
            ..
        }
    ));
    let dlv = store
        .get_delivery(&dnd_race_dlv_id)
        .expect("get_delivery")
        .expect("dlv");
    assert_eq!(dlv.status, DeliveryStatus::FailedRetryable);
    assert!(
        dlv.holds.dnd,
        "retryable NACK MUST recompute held_dnd=true from live memberships.dnd_until (`H1`)!"
    );

    // Advance past retry_after_secs (10s) while DND is still active (600s) -> worker MUST stay Idle!
    clock.advance_awake(10);
    assert_eq!(
        nack_worker
            .step_once(clock.now_secs())
            .expect("step while dnd"),
        StepOutcome::Idle,
        "held_dnd retryable delivery must NOT be claimed while DND is active (`H1`)"
    );

    // And `resume --drop-held --include-dnd` must catch & drop it cleanly!
    let _ = call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::Pause {
                reason: Some("h1 drop check".to_string()),
                confirmation_id: None,
            },
        ),
    );
    let drop_res = call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::Resume {
                drop_held: true,
                include_dnd: true,
                confirmation_id: None,
            },
        ),
    );
    assert!(matches!(
        drop_res,
        RpcResult::Resumed { dropped_count, .. } if dropped_count >= 1
    ));
    assert_eq!(
        store
            .get_delivery(&dnd_race_dlv_id)
            .unwrap()
            .unwrap()
            .status,
        DeliveryStatus::Dropped
    );
    // Clear @beta DND for the M3 matrix below.
    let _ = call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::SetDnd {
                for_member: Some("@beta".to_string()),
                duration_secs: None,
                indefinite: false,
                off: true,
            },
        ),
    );

    // -----------------------------------------------------------------------
    // M3 Part A: Explicit short-TTL expiry across ALL 4 HoldFlags states
    //            `(false,false)`, `(true,false)`, `(false,true)`, `(true,true)`!
    // -----------------------------------------------------------------------
    let base_now = clock.now_secs();
    let mut four_state_dlvs = Vec::new();
    for (idx, holds) in [
        HoldFlags {
            paused: false,
            dnd: false,
        },
        HoldFlags {
            paused: true,
            dnd: false,
        },
        HoldFlags {
            paused: false,
            dnd: true,
        },
        HoldFlags {
            paused: true,
            dnd: true,
        },
    ]
    .into_iter()
    .enumerate()
    {
        let created = store
            .execute_idempotent("test-m3-seed", None, "", base_now, 60, |tx| {
                Store::create_message_tx(
                    tx,
                    &CreateMessageParams {
                        sender_conv_id: Some(c_alpha.clone()),
                        sender_epoch: Some(1),
                        sender_name: "alpha".to_string(),
                        msg_type: MessageType::Request,
                        reply_to_msg_id: None,
                        causal_depth: 0,
                        body: format!("m3 short ttl state #{idx}"),
                        recipients: vec![(c_beta.clone(), 1, "beta".to_string())],
                        is_broadcast: false,
                        brb_run_id: None,
                        ttl_secs: Some(60),
                        now: base_now,
                    },
                )
            })
            .expect("seed short-ttl msg")
            .into_inner();
        let did = created.delivery_ids[0].clone();
        store
            .set_delivery_holds(&did, holds, base_now)
            .expect("set holds");
        four_state_dlvs.push((created.msg_id, did, holds));
    }

    // Advance past 60s TTL and run worker claim pass to expire all 4 rows.
    clock.advance_awake(120);
    let plain_worker = DeliveryWorker::new(
        Arc::clone(&store),
        Arc::clone(broker.barrier()),
        Arc::new(ScriptedDeliverer::default()),
        "w-m3-ttl",
        broker.daemon_gen(),
    )
    .with_clock(clock.clone())
    .with_probe(probe);
    assert_eq!(
        plain_worker
            .step_once(clock.now_secs())
            .expect("expire pass"),
        StepOutcome::Idle
    );

    let all_owed_after_ttl = match call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::ListOwed {
                include_closed: true,
            },
        ),
    ) {
        RpcResult::OwedList { items, .. } => items,
        other => panic!("unexpected owed: {other:?}"),
    };
    for (msg_id, did, orig_holds) in &four_state_dlvs {
        let dlv = store.get_delivery(did).unwrap().unwrap();
        assert_eq!(
            dlv.status,
            DeliveryStatus::Expired,
            "hold combo {orig_holds:?} must reach DeliveryStatus::Expired (`M3`)"
        );
        assert!(
            !dlv.holds.paused && !dlv.holds.dnd,
            "terminal expired delivery must clear BOTH hold bits for combo {orig_holds:?} (`M3`), got {:?}",
            dlv.holds
        );
        let obl = all_owed_after_ttl
            .iter()
            .find(|o| o.msg_id == *msg_id)
            .expect("expired obligation present");
        assert_eq!(obl.state, OwedObligationState::ClosedUnreplied);
        assert_eq!(obl.closed_reason.as_deref(), Some("expired"));
    }

    // -----------------------------------------------------------------------
    // M3 Part B: Independently prove `dropped`, `member_left`, AND `member_gone`!
    // -----------------------------------------------------------------------
    // 1. `dropped` via `pause` + `resume --drop-held` on @carol:
    let _ = call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::Pause {
                reason: Some("m3 drop reason".to_string()),
                confirmation_id: None,
            },
        ),
    );
    let dropped_msg_id = match agent_call_with_ticket(
        &broker,
        3101,
        "claude",
        "s-h1-a",
        RpcMethod::Send {
            msg_type: MessageType::Request,
            recipients: vec!["@carol".to_string()],
            body: "m3 dropped obligation".to_string(),
        },
        None,
    )
    .ok
    .expect("send dropped")
    {
        RpcResult::MessageSent { msg_id, .. } => msg_id,
        other => panic!("unexpected: {other:?}"),
    };
    let _ = call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::Resume {
                drop_held: true,
                include_dnd: false,
                confirmation_id: None,
            },
        ),
    );

    // 2. `member_left` via @dave leaving while holding an open Type-2 obligation:
    let left_msg_id = match agent_call_with_ticket(
        &broker,
        3101,
        "claude",
        "s-h1-a",
        RpcMethod::Send {
            msg_type: MessageType::Request,
            recipients: vec!["@dave".to_string()],
            body: "m3 member_left obligation".to_string(),
        },
        None,
    )
    .ok
    .expect("send left")
    {
        RpcResult::MessageSent { msg_id, .. } => msg_id,
        other => panic!("unexpected: {other:?}"),
    };
    // Deliver to @dave so `leave` doesn't turn the delivery into `dropped` first — it closes
    // directly due to membership leaving (`member_left`)!
    let _ = plain_worker
        .step_once(clock.now_secs())
        .expect("deliver dave");
    let _ = call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::Leave {
                for_member: Some("@dave".to_string()),
                confirmation_id: None,
            },
        ),
    );

    // 3. `member_gone` via @erin going offline > 30 days + `SweepGoneMembers` while a Type-2
    //    obligation (sent after going offline so its 30-day TTL hasn't elapsed yet) is open:
    let _ = call_ok(
        &broker,
        SocketChannel::Hook,
        3105,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::SessionEnd {
                harness: "claude".to_string(),
                native_session_id: "s-h1-e".to_string(),
                reason: "exit".to_string(),
                root_pid: 3105,
                agent_id: None,
            },
        ),
    );
    clock.advance_awake(5 * 24 * 3600);
    let gone_msg_id = match agent_call_with_ticket(
        &broker,
        3101,
        "claude",
        "s-h1-a",
        RpcMethod::Send {
            msg_type: MessageType::Request,
            recipients: vec!["@erin".to_string()],
            body: "m3 member_gone obligation".to_string(),
        },
        None,
    )
    .ok
    .expect("send gone")
    {
        RpcResult::MessageSent { msg_id, .. } => msg_id,
        other => panic!("unexpected: {other:?}"),
    };
    // Advance another 26 days (31 days since @erin went offline -> past 30-day gone threshold,
    // while `gone_msg_id` is only 26 days old so TTL has NOT elapsed!) & sweep gone.
    clock.advance_awake(26 * 24 * 3600);
    let sweep = call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(None, CallerClaim::default(), RpcMethod::SweepGoneMembers),
    );
    assert!(matches!(
        sweep,
        RpcResult::GoneSweepSummary { marked_gone } if marked_gone >= 1
    ));

    let final_owed = match call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::ListOwed {
                include_closed: true,
            },
        ),
    ) {
        RpcResult::OwedList { items, .. } => items,
        other => panic!("unexpected final_owed: {other:?}"),
    };
    let find_reason = |mid: &str| {
        final_owed
            .iter()
            .find(|o| o.msg_id == mid)
            .and_then(|o| o.closed_reason.clone())
    };
    assert_eq!(find_reason(&dropped_msg_id).as_deref(), Some("dropped"));
    assert_eq!(find_reason(&left_msg_id).as_deref(), Some("member_left"));
    assert_eq!(find_reason(&gone_msg_id).as_deref(), Some("member_gone"));
    let _ = (c_carol, c_dave, c_erin);
}

#[test]
fn m4_owed_atomic_commit_vs_reply_and_inbox_stale_reminder_suppression() {
    let store = Arc::new(Store::open_in_memory().expect("store"));
    let clock = Arc::new(ControllableClock::new(1_701_100_000, 100));
    let probe = Arc::new(MockProbe::new(&[1000]));
    let broker = Arc::new(
        Broker::new(
            Arc::clone(&store),
            BrokerConfig {
                dangerously_skip_guardrails: false,
                operator_probe: probe.clone(),
                clock: clock.clone(),
            },
        )
        .expect("broker"),
    );

    let _ = call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::SetAlertConfig {
                urgent_sound: None,
                paired_audio_fallback: None,
                owed_reminder_secs: Some(60),
            },
        ),
    );
    let (_c_a, _) = register_and_join(&broker, 1000, 3201, "claude", "s-h2-a", "alice", None);
    let (_c_b, _) = register_and_join(&broker, 1000, 3202, "claude", "s-h2-b", "bob", None);
    let deliverer = Arc::new(ScriptedDeliverer::default());
    let worker = DeliveryWorker::new(
        Arc::clone(&store),
        Arc::clone(broker.barrier()),
        deliverer.clone(),
        "w-h2",
        broker.daemon_gen(),
    )
    .with_clock(clock.clone())
    .with_probe(probe);

    // Part A: Claim reminder -> reply commits BEFORE `commit_attempting` -> `commit_attempting`
    // atomically drops the stale reminder INSIDE its immediate transaction with ZERO native writes!
    let req1_short = match agent_call_with_ticket(
        &broker,
        3201,
        "claude",
        "s-h2-a",
        RpcMethod::Send {
            msg_type: MessageType::Request,
            recipients: vec!["@bob".to_string()],
            body: "h2 commit race req".to_string(),
        },
        None,
    )
    .ok
    .expect("req1")
    {
        RpcResult::MessageSent { short_id, .. } => short_id,
        other => panic!("unexpected: {other:?}"),
    };
    assert!(matches!(
        worker.step_once(clock.now_secs()).expect("deliver req1"),
        StepOutcome::Dispatched {
            final_status: DeliveryStatus::Accepted,
            ..
        }
    ));
    clock.advance_awake(65);
    let fired1 = store
        .fire_due_owed_reminders(clock.now_secs())
        .expect("fire rem1");
    assert_eq!(fired1.len(), 1);

    let claimed = store
        .claim_next_delivery(
            "manual-claim",
            broker.daemon_gen(),
            clock.now_secs(),
            Some(DeliveryLane::Peer),
        )
        .expect("claim")
        .expect("claimed reminder");
    assert_eq!(claimed.msg_id, fired1[0].reminder_msg_id);

    // Reply arrives AFTER claim, BEFORE `commit_attempting`!
    assert!(
        agent_call_with_ticket(
            &broker,
            3202,
            "claude",
            "s-h2-b",
            RpcMethod::Reply {
                target_short_id: req1_short,
                body: "answered right before commit_attempting".to_string(),
                note: None,
                extra_recipients: Vec::new(),
            },
            None,
        )
        .ok
        .is_some()
    );

    let committed = store
        .commit_attempting(
            &claimed.delivery_id,
            "manual-claim",
            broker.daemon_gen(),
            claimed.expected_attachment_gen,
            "atm-h2-race",
            "sha-h2",
            clock.now_secs(),
        )
        .expect("commit_attempting");
    assert!(
        !committed,
        "commit_attempting MUST atomically fence out & drop stale reminder after concurrent reply (`H2`)!"
    );
    let rem1_dlv = store
        .get_delivery(&claimed.delivery_id)
        .expect("get")
        .expect("rem1_dlv");
    assert_eq!(rem1_dlv.status, DeliveryStatus::Dropped);
    assert!(!rem1_dlv.holds.paused && !rem1_dlv.holds.dnd);

    // Part B: Reminder is `stored`, recipient replies, then calls `callyard inbox` ->
    // `fetch_inbox` MUST auto-drop the stale reminder so it NEVER leaks into inbox (`H2`)!
    let req2_short = match agent_call_with_ticket(
        &broker,
        3201,
        "claude",
        "s-h2-a",
        RpcMethod::Send {
            msg_type: MessageType::Request,
            recipients: vec!["@bob".to_string()],
            body: "h2 inbox stale reminder req".to_string(),
        },
        None,
    )
    .ok
    .expect("req2")
    {
        RpcResult::MessageSent { short_id, .. } => short_id,
        other => panic!("unexpected: {other:?}"),
    };
    // Drain reply to alice + deliver req2 to bob.
    let _ = worker.step_once(clock.now_secs()).expect("step 1");
    let _ = worker.step_once(clock.now_secs()).expect("step 2");
    clock.advance_awake(65);
    let fired2 = store
        .fire_due_owed_reminders(clock.now_secs())
        .expect("fire rem2");
    assert_eq!(fired2.len(), 1);
    let reminder2_short = fired2[0].reminder_short_id.clone();

    // @bob answers req2 BEFORE calling `callyard inbox`.
    assert!(
        agent_call_with_ticket(
            &broker,
            3202,
            "claude",
            "s-h2-b",
            RpcMethod::Reply {
                target_short_id: req2_short,
                body: "answered before inbox poll".to_string(),
                note: None,
                extra_recipients: Vec::new(),
            },
            None,
        )
        .ok
        .is_some()
    );
    let inbox_res = agent_call_with_ticket(
        &broker,
        3202,
        "claude",
        "s-h2-b",
        RpcMethod::Inbox { cursor: None },
        None,
    );
    let items = match inbox_res.ok.expect("inbox") {
        RpcResult::Inbox { items, .. } => items,
        other => panic!("unexpected inbox: {other:?}"),
    };
    assert!(
        items.iter().all(|it| it.short_id != reminder2_short),
        "stale reminder #{reminder2_short} MUST be auto-dropped and absent from `callyard inbox` (`H2`)!"
    );
}

#[test]
fn m4_owed_production_approval_hook_arms_after_clear_and_keeps_unknown_excluded() {
    let store = Arc::new(Store::open_in_memory().expect("store"));
    let clock = Arc::new(ControllableClock::new(1_701_200_000, 100));
    let probe = Arc::new(MockProbe::new(&[1000]));
    let broker = Arc::new(
        Broker::new(
            Arc::clone(&store),
            BrokerConfig {
                dangerously_skip_guardrails: false,
                operator_probe: probe.clone(),
                clock: clock.clone(),
            },
        )
        .expect("broker"),
    );

    let _ = call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::SetAlertConfig {
                urgent_sound: None,
                paired_audio_fallback: None,
                owed_reminder_secs: Some(90),
            },
        ),
    );
    let (_c_a, _) = register_and_join(&broker, 1000, 3301, "claude", "s-h3-a", "alice", None);
    let (c_b, att_b) = register_and_join(&broker, 1000, 3302, "claude", "s-h3-b", "bob", None);

    // 1. Production hook RPC (`PermissionRequest` -> `ReportAttachmentState { waiting_approval }`)
    //    must ONLY succeed on `hook.sock` and reject subagents!
    let subagent_denied = call_err(
        &broker,
        SocketChannel::Hook,
        3302,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::ReportAttachmentState {
                harness: "claude".to_string(),
                native_session_id: "s-h3-b".to_string(),
                attachment_id: None,
                state: "waiting_approval".to_string(),
                agent_id: Some("subagent-1".to_string()),
            },
        ),
    );
    assert_eq!(subagent_denied.code, ErrorCode::SubagentDenied);

    let waiting_res = call_ok(
        &broker,
        SocketChannel::Hook,
        3302,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::ReportAttachmentState {
                harness: "claude".to_string(),
                native_session_id: "s-h3-b".to_string(),
                attachment_id: None,
                state: "waiting_approval".to_string(),
                agent_id: None,
            },
        ),
    );
    assert!(matches!(
        waiting_res,
        RpcResult::AttachmentStateUpdated {
            ref state,
            armed_owed_reminders: 0,
            ..
        } if state == "waiting_approval"
    ));

    // 2. Send TWO Type-2 requests to @bob while `waiting_approval`:
    //    - req_clean reaches `Accepted` cleanly while waiting for approval.
    //    - req_unknown enters `Unknown` then is observed `Accepted` (`uncertain_attempt_id != None`).
    let req_clean_id = match agent_call_with_ticket(
        &broker,
        3301,
        "claude",
        "s-h3-a",
        RpcMethod::Send {
            msg_type: MessageType::Request,
            recipients: vec!["@bob".to_string()],
            body: "h3 clean request during approval".to_string(),
        },
        None,
    )
    .ok
    .expect("req_clean")
    {
        RpcResult::MessageSent { msg_id, .. } => msg_id,
        other => panic!("unexpected: {other:?}"),
    };
    let req_unk_id = match agent_call_with_ticket(
        &broker,
        3301,
        "claude",
        "s-h3-a",
        RpcMethod::Send {
            msg_type: MessageType::Request,
            recipients: vec!["@bob".to_string()],
            body: "h3 uncertain request during approval".to_string(),
        },
        None,
    )
    .ok
    .expect("req_unk")
    {
        RpcResult::MessageSent { msg_id, .. } => msg_id,
        other => panic!("unexpected: {other:?}"),
    };

    let deliverer = Arc::new(ScriptedDeliverer::default());
    let worker = DeliveryWorker::new(
        Arc::clone(&store),
        Arc::clone(broker.barrier()),
        deliverer.clone(),
        "w-h3",
        broker.daemon_gen(),
    )
    .with_clock(clock.clone())
    .with_probe(probe);

    assert!(matches!(
        worker.step_once(clock.now_secs()).expect("step clean"),
        StepOutcome::Dispatched {
            final_status: DeliveryStatus::Accepted,
            ..
        }
    ));
    deliverer.uncertain_next.store(true, Ordering::SeqCst);
    let (unk_dlv_id, unk_attempt_id) = match worker.step_once(clock.now_secs()).expect("step unk") {
        StepOutcome::Dispatched {
            delivery_id,
            attempt_id,
            final_status: DeliveryStatus::Unknown,
        } => (delivery_id, attempt_id),
        other => panic!("expected Unknown, got {other:?}"),
    };
    // Observe the `Unknown` delivery -> transitions to `Accepted` while preserving `uncertain_attempt_id`.
    let unk_dlv_rec = store.get_delivery(&unk_dlv_id).unwrap().unwrap();
    let _ = store
        .observe_delivery_attempt(
            &unk_dlv_id,
            &unk_attempt_id,
            &c_b,
            1,
            "corr-h3-unk",
            unk_dlv_rec
                .rendered_envelope_sha256
                .as_deref()
                .expect("sha"),
            clock.now_secs(),
        )
        .expect("observe unknown");

    // While STILL in `waiting_approval`, NEITHER request may have `reminder_due_at` set!
    clock.advance_awake(200);
    assert!(
        store
            .fire_due_owed_reminders(clock.now_secs())
            .expect("fire while waiting")
            .is_empty(),
        "no reminder may fire while waiting_approval (`H3`)"
    );

    // 3. Approval resolves via production hook (`PostToolUse` -> `ReportAttachmentState { working }`)!
    //    MUST arm `req_clean` ONLY (`armed_owed_reminders == 1`), while keeping `req_unk`
    //    (`uncertain_attempt_id != None`) permanently excluded (`H3`)!
    let clear_now = clock.now_secs();
    let cleared_res = call_ok(
        &broker,
        SocketChannel::Hook,
        3302,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::ReportAttachmentState {
                harness: "claude".to_string(),
                native_session_id: "s-h3-b".to_string(),
                attachment_id: Some(att_b.clone()),
                state: "working".to_string(),
                agent_id: None,
            },
        ),
    );
    assert!(matches!(
        cleared_res,
        RpcResult::AttachmentStateUpdated {
            ref state,
            armed_owed_reminders: 1,
            ..
        } if state == "working"
    ));

    // Repeated PostToolUse (`working` -> `working`, 0 new reminders armed) MUST NOT spam event_log!
    let (_, seq_before_noop, _) = store.poll_event_log(0, 1).expect("seq before noop");
    let noop_res = call_ok(
        &broker,
        SocketChannel::Hook,
        3302,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::ReportAttachmentState {
                harness: "claude".to_string(),
                native_session_id: "s-h3-b".to_string(),
                attachment_id: Some(att_b),
                state: "working".to_string(),
                agent_id: None,
            },
        ),
    );
    assert!(matches!(
        noop_res,
        RpcResult::AttachmentStateUpdated {
            ref state,
            armed_owed_reminders: 0,
            ..
        } if state == "working"
    ));
    let (_, seq_after_noop, _) = store.poll_event_log(0, 1).expect("seq after noop");
    assert_eq!(
        seq_after_noop, seq_before_noop,
        "unchanged attachment state with 0 newly armed reminders must not spam event_log"
    );

    let owed_after_clear = match call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::ListOwed {
                include_closed: false,
            },
        ),
    ) {
        RpcResult::OwedList { items, .. } => items,
        other => panic!("unexpected: {other:?}"),
    };
    let clean_obl = owed_after_clear
        .iter()
        .find(|o| o.msg_id == req_clean_id)
        .expect("clean obl");
    let unk_obl = owed_after_clear
        .iter()
        .find(|o| o.msg_id == req_unk_id)
        .expect("unk obl");
    assert_eq!(clean_obl.reminder_due_at, Some(clear_now + 90));
    assert_eq!(
        unk_obl.reminder_due_at, None,
        "previously Unknown delivery MUST stay permanently excluded even after approval clears (`H3`)"
    );

    // Advance past 90s -> ONLY `req_clean` fires!
    clock.advance_awake(95);
    let fired = store
        .fire_due_owed_reminders(clock.now_secs())
        .expect("fire after clear");
    assert_eq!(fired.len(), 1);
    assert_eq!(fired[0].parent_msg_id, req_clean_id);
}

#[test]
fn m4_dnd_worker_first_wake_reconciliation_and_single_sleep_offset() {
    let store = Arc::new(Store::open_in_memory().expect("store"));
    let clock = Arc::new(ControllableClock::new(1_701_300_000, 100));
    let probe = Arc::new(MockProbe::new(&[1000]));
    let engine = Arc::new(RestartEngine::new(clock.now_secs(), clock.awake_secs()));
    let broker = Arc::new(
        Broker::new(
            Arc::clone(&store),
            BrokerConfig {
                dangerously_skip_guardrails: false,
                operator_probe: probe.clone(),
                clock: clock.clone(),
            },
        )
        .expect("broker")
        .with_restart_engine(Arc::clone(&engine)),
    );
    let _ = engine.on_daemon_start_fast(&broker);

    let (c_a, _) = register_and_join(&broker, 1000, 3401, "claude", "s-h4-a", "alpha", None);
    let (c_b, _) = register_and_join(&broker, 1000, 3402, "claude", "s-h4-b", "beta", None);
    let t0 = clock.now_secs();

    // Seed a short-TTL Type-2 request expiring at `t0 + 900`, plus timed DND (`t0 + 600`) and
    // timed alert mute (`t0 + 600`).
    let short_req = store
        .execute_idempotent("test-h4-seed", None, "", t0, 60, |tx| {
            Store::create_message_tx(
                tx,
                &CreateMessageParams {
                    sender_conv_id: Some(c_a.clone()),
                    sender_epoch: Some(1),
                    sender_name: "alpha".to_string(),
                    msg_type: MessageType::Request,
                    reply_to_msg_id: None,
                    causal_depth: 0,
                    body: "h4 wake-before-watchdog short ttl".to_string(),
                    recipients: vec![(c_b.clone(), 1, "beta".to_string())],
                    is_broadcast: false,
                    brb_run_id: None,
                    ttl_secs: Some(900),
                    now: t0,
                },
            )
        })
        .expect("seed short req")
        .into_inner();
    let req_dlv_id = short_req.delivery_ids[0].clone();

    let dnd_orig_until = match call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::SetDnd {
                for_member: Some("@alpha".to_string()),
                duration_secs: Some(600),
                indefinite: false,
                off: false,
            },
        ),
    ) {
        RpcResult::DndStatus {
            dnd_until: Some(u), ..
        } => u,
        other => panic!("unexpected dnd: {other:?}"),
    };
    let mute_orig_until = match call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::SetMute {
                muted: Some(true),
                duration_secs: Some(600),
            },
        ),
    ) {
        RpcResult::MuteStatus {
            muted: true,
            muted_until: Some(u),
        } => u,
        other => panic!("unexpected mute: {other:?}"),
    };

    // Simulate 1,000s laptop sleep (`wall += 1010, awake += 10`): wall clock is now `t0 + 1010`,
    // which is PAST `t0 + 900` (message TTL) and `t0 + 600` (DND & mute)!
    clock.simulate_sleep(1000, 10);

    // WORKER RUNS FIRST — BEFORE `RestartEngine::tick()` has ever fired (`H4`)!
    let broker_for_worker = Arc::clone(&broker);
    let worker = DeliveryWorker::new(
        Arc::clone(&store),
        Arc::clone(broker.barrier()),
        Arc::new(ScriptedDeliverer::default()),
        "w-h4-wake",
        broker.daemon_gen(),
    )
    .with_clock(clock.clone())
    .with_probe(probe)
    .with_sleep_reconciler(Arc::new(move || {
        broker_for_worker.ensure_sleep_reconciled().map(|_| ())
    }));

    let step = worker
        .step_once(clock.now_secs())
        .expect("worker wake step");
    assert!(
        matches!(
            step,
            StepOutcome::Dispatched {
                final_status: DeliveryStatus::Accepted,
                ..
            }
        ),
        "worker-first wake reconciliation MUST extend message TTL before claim so delivery succeeds instead of expiring (`H4`), got {step:?}"
    );
    assert_eq!(
        store.get_delivery(&req_dlv_id).unwrap().unwrap().status,
        DeliveryStatus::Accepted
    );

    // Concurrent `tick()` + `probe_now()` AFTER worker reconciliation MUST NOT double-apply
    // the 1,000s sleep offset (`M2`)!
    let b1 = Arc::clone(&broker);
    let e1 = Arc::clone(&engine);
    let t1 = thread::spawn(move || e1.tick(&b1));
    let b2 = Arc::clone(&broker);
    let e2 = Arc::clone(&engine);
    let t2 = thread::spawn(move || e2.probe_now(&b2));
    let _ = t1.join().expect("t1");
    let _ = t2.join().expect("t2");

    assert_eq!(
        store
            .get_meta("total_sleep_offset_secs")
            .unwrap()
            .as_deref(),
        Some("1000"),
        "sleep offset must be applied EXACTLY ONCE across worker + concurrent tick/probe_now (`M2`)"
    );

    // Timed DND and timed mute must BOTH still be active with exact `+1000` extension!
    let dnd_after = call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::SetDnd {
                for_member: Some("@alpha".to_string()),
                duration_secs: None,
                indefinite: false,
                off: false,
            },
        ),
    );
    assert!(matches!(
        dnd_after,
        RpcResult::DndStatus {
            active: true,
            dnd_until: Some(u),
            ..
        } if u == dnd_orig_until + 1000
    ));
    let mute_after = call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::SetMute {
                muted: None,
                duration_secs: None,
            },
        ),
    );
    assert!(matches!(
        mute_after,
        RpcResult::MuteStatus {
            muted: true,
            muted_until: Some(u),
        } if u == mute_orig_until + 1000
    ));
}

#[test]
fn m4_alert_async_hook_budget_honest_failure_and_focus_barrier_race() {
    // -----------------------------------------------------------------------
    // Part A (`H6`): Slow notifier (250ms) NEVER blocks `SendAlert` RPC (< 50ms,
    //                within 120ms Codex hook ceiling!) and `op_id` commits atomically!
    // -----------------------------------------------------------------------
    struct SlowRichNotifier {
        delay: Duration,
        calls: AtomicUsize,
    }
    impl NotifierBackend for SlowRichNotifier {
        fn send_alert(&self, _alert: &BasicAlert) -> NotifyDispatchOutcome {
            thread::sleep(self.delay);
            self.calls.fetch_add(1, Ordering::SeqCst);
            NotifyDispatchOutcome::Submitted {
                route: "swift_notifier:urgent".to_string(),
                detail: None,
            }
        }
        fn send_rich_alert(&self, _alert: &RichAlert) -> NotifyDispatchOutcome {
            thread::sleep(self.delay);
            self.calls.fetch_add(1, Ordering::SeqCst);
            NotifyDispatchOutcome::Submitted {
                route: "swift_notifier:urgent".to_string(),
                detail: None,
            }
        }
        fn prompt_confirmation(&self, _notice: &ConfirmationNotice) -> ConfirmationOutcome {
            ConfirmationOutcome::Denied
        }
    }

    let store_a = Arc::new(Store::open_in_memory().expect("store"));
    let clock_a = Arc::new(ControllableClock::new(1_701_400_000, 100));
    let probe_a = Arc::new(MockProbe::new(&[1000]));
    let slow_notifier = Arc::new(SlowRichNotifier {
        delay: Duration::from_millis(250),
        calls: AtomicUsize::new(0),
    });
    let broker_a = Broker::new(
        Arc::clone(&store_a),
        BrokerConfig {
            dangerously_skip_guardrails: false,
            operator_probe: probe_a,
            clock: clock_a,
        },
    )
    .expect("broker_a")
    .with_notifier(slow_notifier.clone());

    let t0 = Instant::now();
    let r_first = call_ok(
        &broker_a,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            Some("op-h6-alert-1".to_string()),
            CallerClaim::default(),
            RpcMethod::SendAlert {
                urgent: true,
                message: "async fast return".to_string(),
            },
        ),
    );
    let rpc_elapsed = t0.elapsed();
    assert!(
        rpc_elapsed < Duration::from_millis(100),
        "SendAlert must return well within 120ms Codex hook budget even when notifier takes 250ms (`H6`), elapsed={rpc_elapsed:?}"
    );
    let aid_first = match r_first {
        RpcResult::AlertDispatched {
            alert_id,
            queued: true,
            ..
        } => alert_id,
        other => panic!("expected queued AlertDispatched, got {other:?}"),
    };

    // Immediate retry with same `op_id` returns exact cached result with ZERO duplicate dispatch!
    let r_replay = call_ok(
        &broker_a,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            Some("op-h6-alert-1".to_string()),
            CallerClaim::default(),
            RpcMethod::SendAlert {
                urgent: true,
                message: "async fast return".to_string(),
            },
        ),
    );
    assert!(matches!(
        r_replay,
        RpcResult::AlertDispatched { ref alert_id, queued: true, .. } if alert_id == &aid_first
    ));
    broker_a.flush_alert_dispatches();
    assert_eq!(
        slow_notifier.calls.load(Ordering::SeqCst),
        1,
        "idempotent replay MUST execute notifier AT MOST ONCE (`H6`)"
    );
    assert_eq!(
        store_a
            .get_alert_by_id(&aid_first)
            .unwrap()
            .unwrap()
            .route_taken,
        "swift_notifier:urgent"
    );

    // -----------------------------------------------------------------------
    // Part B (`H5`): `NoopNotifier` honestly marks `notifier_unavailable` and
    //                NEVER burns 10s coalesce or 3/min urgent rate-cap capacity!
    // -----------------------------------------------------------------------
    let store_b = Arc::new(Store::open_in_memory().expect("store_b"));
    let clock_b = Arc::new(ControllableClock::new(1_701_500_000, 100));
    let probe_b = Arc::new(MockProbe::new(&[1000]));
    let broker_b = Broker::new(
        Arc::clone(&store_b),
        BrokerConfig {
            dangerously_skip_guardrails: false,
            operator_probe: probe_b,
            clock: clock_b,
        },
    )
    .expect("broker_b")
    .with_notifier(Arc::new(NoopNotifier));

    for i in 1..=4 {
        let resp = call_ok(
            &broker_b,
            SocketChannel::Broker,
            1000,
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::SendAlert {
                    urgent: true,
                    message: format!("unavailable urgent attempt #{i}"),
                },
            ),
        );
        let aid = match resp {
            RpcResult::AlertDispatched {
                alert_id,
                coalesced,
                suppressed_reason,
                queued,
                ..
            } => {
                assert!(
                    queued && !coalesced && suppressed_reason.is_none(),
                    "failed previous unavailable alerts must NOT trigger coalesce or urgent cap on attempt #{i} (`H5`)"
                );
                alert_id
            }
            other => panic!("unexpected attempt #{i}: {other:?}"),
        };
        broker_b.flush_alert_dispatches();
        let rec = store_b.get_alert_by_id(&aid).unwrap().unwrap();
        assert_eq!(rec.route_taken, "notifier_unavailable");
        assert_eq!(
            rec.suppressed_reason.as_deref(),
            Some("notifier_unavailable")
        );
    }

    // -----------------------------------------------------------------------
    // Part C (`H7`): Mid-validate surface hijack by a different session is
    //                caught by Check #4 right before `host.focus(...)`!
    // -----------------------------------------------------------------------
    struct SwapOwnerDuringValidateRunner {
        broker: Mutex<Option<Arc<Broker>>>,
        swapped: AtomicBool,
        focus_calls: AtomicUsize,
    }
    impl CommandRunner for SwapOwnerDuringValidateRunner {
        fn run(
            &self,
            _program: &Path,
            args: &[String],
            _env: &[(&str, &str)],
            _timeout: Duration,
        ) -> Result<CmdOutput, HostError> {
            if args
                .windows(2)
                .any(|w| w[0] == "terminal" && w[1] == "list")
            {
                if !self.swapped.swap(true, Ordering::SeqCst)
                    && let Some(ref b) = *self.broker.lock().expect("b lock")
                {
                    // Simulate another session taking over `term_swap` DURING `host.validate`!
                    let _ = register_and_join(
                        b,
                        1000,
                        3502,
                        "claude",
                        "sess-intruder",
                        "intruder",
                        Some(("cmux2", "cmux-swap", "term_swap")),
                    );
                }
                return Ok(CmdOutput {
                    exit_code: 0,
                    stdout: r#"[{"id":"term_swap","running":true,"lifecycle":"running","tab_id":"tab-swap","title":"swap-term"}]"#.to_string(),
                    stderr: String::new(),
                });
            }
            if args.iter().any(|a| a == "focus") {
                self.focus_calls.fetch_add(1, Ordering::SeqCst);
            }
            Ok(CmdOutput {
                exit_code: 0,
                stdout: r#"{"ok":true}"#.to_string(),
                stderr: String::new(),
            })
        }
        fn is_pid_alive(&self, _pid: u32) -> bool {
            true
        }
        fn validate_socket_owner(&self, _path: &Path) -> bool {
            true
        }
    }

    let store_c = Arc::new(Store::open_in_memory().expect("store_c"));
    let clock_c = Arc::new(ControllableClock::new(1_701_600_000, 100));
    let probe_c = Arc::new(MockProbe::new(&[1000]).with_notifier_callbacks(&[9999]));
    let swap_runner = Arc::new(SwapOwnerDuringValidateRunner {
        broker: Mutex::new(None),
        swapped: AtomicBool::new(false),
        focus_calls: AtomicUsize::new(0),
    });
    let broker_c = Arc::new(
        Broker::new(
            Arc::clone(&store_c),
            BrokerConfig {
                dangerously_skip_guardrails: false,
                operator_probe: probe_c,
                clock: clock_c,
            },
        )
        .expect("broker_c")
        .with_notifier(Arc::new(RecordingRichNotifier::default()))
        .with_host_runner(swap_runner.clone()),
    );
    *swap_runner.broker.lock().expect("set broker") = Some(Arc::clone(&broker_c));

    let _ = register_and_join(
        &broker_c,
        1000,
        3501,
        "claude",
        "sess-orig-swap",
        "orig",
        Some(("cmux2", "cmux-swap", "term_swap")),
    );
    let swap_alert_id = match agent_call_with_ticket(
        &broker_c,
        3501,
        "claude",
        "sess-orig-swap",
        RpcMethod::SendAlert {
            urgent: false,
            message: "focus race test".to_string(),
        },
        None,
    )
    .ok
    .expect("swap alert")
    {
        RpcResult::AlertDispatched { alert_id, .. } => alert_id,
        other => panic!("unexpected: {other:?}"),
    };
    broker_c.flush_alert_dispatches();

    let focus_res = call_ok(
        &broker_c,
        SocketChannel::Broker,
        9999,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::FocusAlert {
                alert_id: swap_alert_id,
            },
        ),
    );
    match focus_res {
        RpcResult::AlertFocused {
            outcome,
            detail,
            resume_cmd,
            ..
        } => {
            assert_eq!(
                outcome, "stale_surface_reused",
                "mid-validate surface ownership takeover MUST be caught before focus (`H7`)!"
            );
            assert!(detail.contains("@intruder"));
            assert!(
                resume_cmd
                    .as_deref()
                    .is_some_and(|c| c.contains("sess-orig-swap"))
            );
        }
        other => panic!("unexpected focus_res: {other:?}"),
    }
    assert_eq!(
        swap_runner.focus_calls.load(Ordering::SeqCst),
        0,
        "mid-validate surface hijack MUST invoke ZERO host focus commands (`H7`)!"
    );
    *swap_runner.broker.lock().expect("clear broker ref") = None;
}

// =========================================================================
// Round 2 Audit Regression Tests (`H2`, `H3`, `H5`, `H6`, `M1`, `M4`,
// `Add-H1`..`Add-H3`, `Add-M1`..`Add-M3`, `Add-L1`)
// =========================================================================

#[test]
fn m4_dnd_expired_dnd_normalized_on_resume_drop_held() {
    // Reproduces Round 2 `Add-H1`: timed DND expires BEFORE `resume --drop-held` is called,
    // without waiting for the periodic watchdog. `resume_yard_tx` MUST normalize expired DND
    // inside its transaction first so the mail is dropped (NOT falsely preserved as active DND)!
    let store = Arc::new(Store::open_in_memory().expect("store"));
    let clock = Arc::new(ControllableClock::new(1_701_500_000, 100));
    let probe = Arc::new(MockProbe::new(&[1000]));
    let broker = Broker::new(
        Arc::clone(&store),
        BrokerConfig {
            dangerously_skip_guardrails: false,
            operator_probe: probe,
            clock: clock.clone(),
        },
    )
    .expect("broker");

    let (_c_a, _) = register_and_join(&broker, 1000, 4101, "claude", "s-r2-a", "alpha", None);
    let (_c_b, _) = register_and_join(&broker, 1000, 4102, "claude", "s-r2-b", "beta", None);

    // Enable 30s timed DND on `@beta` AND pause yard.
    let _ = call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::SetDnd {
                for_member: Some("beta".to_string()),
                duration_secs: Some(30),
                indefinite: false,
                off: false,
            },
        ),
    );
    let _ = call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::Pause {
                reason: Some("r2 expired dnd test".to_string()),
                confirmation_id: None,
            },
        ),
    );

    // Send a message while BOTH `paused` and `dnd` are active -> held_paused=1, held_dnd=1.
    let send_resp = agent_call_with_ticket(
        &broker,
        4101,
        "claude",
        "s-r2-a",
        RpcMethod::Send {
            msg_type: MessageType::Fyi,
            recipients: vec!["@beta".to_string()],
            body: "sent while paused and timed dnd".to_string(),
        },
        None,
    );
    assert!(send_resp.ok.is_some(), "send failed: {:?}", send_resp.error);

    // Advance 60s (past `@beta`'s 30s DND deadline) WITHOUT calling `expire_dnd_members`!
    clock.advance_awake(60);

    // `resume --drop-held` MUST normalize expired DND inside its tx and drop the delivery!
    let res = call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::Resume {
                drop_held: true,
                include_dnd: false,
                confirmation_id: None,
            },
        ),
    );
    match res {
        RpcResult::Resumed {
            dropped_count,
            dnd_preserved_count,
            ..
        } => {
            assert_eq!(dropped_count, 1, "expired DND mail must be dropped");
            assert_eq!(
                dnd_preserved_count, 0,
                "expired DND MUST NOT preserve mail during resume --drop-held (`Add-H1`)"
            );
        }
        other => panic!("unexpected resume result: {other:?}"),
    }

    // Also verify Round 3 SQL finding: when an expired-DND held delivery's message TTL ALSO
    // elapsed, `resume` MUST report `expired_count == 1` (not swallow DND normalization expiries)!
    let _ = call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::SetDnd {
                for_member: Some("beta".to_string()),
                duration_secs: Some(30),
                indefinite: false,
                off: false,
            },
        ),
    );
    let _ = call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::Pause {
                reason: Some("r3 expired ttl+dnd test".to_string()),
                confirmation_id: None,
            },
        ),
    );
    let t_seed = clock.now_secs();
    let beta_conv = store
        .resolve_live_member_conv_id("beta")
        .expect("resolve beta")
        .expect("beta conv");
    let _ = store
        .execute_idempotent("r3-exp-seed", None, "", t_seed, 60, |tx| {
            Store::create_message_tx(
                tx,
                &CreateMessageParams {
                    sender_conv_id: None,
                    sender_epoch: None,
                    sender_name: "operator".to_string(),
                    msg_type: MessageType::Fyi,
                    reply_to_msg_id: None,
                    causal_depth: 0,
                    body: "short ttl held under paused+dnd".to_string(),
                    recipients: vec![(beta_conv.clone(), 1, "beta".to_string())],
                    is_broadcast: false,
                    brb_run_id: None,
                    ttl_secs: Some(30),
                    now: t_seed,
                },
            )
        })
        .expect("seed short ttl");
    clock.advance_awake(60);
    let res_exp = call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::Resume {
                drop_held: false,
                include_dnd: false,
                confirmation_id: None,
            },
        ),
    );
    match res_exp {
        RpcResult::Resumed { expired_count, .. } => {
            assert_eq!(
                expired_count, 1,
                "resume must preserve expired_count from expired-DND normalization"
            );
        }
        other => panic!("unexpected resume result: {other:?}"),
    }
}

#[test]
fn m4_owed_claimed_stale_reminder_dropped_in_inbox_late_unknown_disarms_and_held_preview_hidden() {
    // Verifies Round 2 `H2` (claimed reminder dropped in `fetch_inbox`), `H3` (late
    // `record_attempt_unknown` after `ObservePrompt` disarms & drops unsubmitted reminder),
    // `Add-M1` (recipient held preview hidden while sender/operator keep preview), and
    // `Add-M3` (bounded wire budget on `ListOwed`).
    let store = Arc::new(Store::open_in_memory().expect("store"));
    let clock = Arc::new(ControllableClock::new(1_701_600_000, 100));
    let probe = Arc::new(MockProbe::new(&[1000]));
    let broker = Broker::new(
        Arc::clone(&store),
        BrokerConfig {
            dangerously_skip_guardrails: false,
            operator_probe: probe,
            clock: clock.clone(),
        },
    )
    .expect("broker");

    let (_c_a, _) = register_and_join(&broker, 1000, 4201, "claude", "s-r2o-a", "alpha", None);
    let (c_b, _) = register_and_join(&broker, 1000, 4202, "claude", "s-r2o-b", "beta", None);
    store
        .set_alert_config(None, None, Some(10))
        .expect("fast 10s reminder");

    // 1. `Add-M1`: Put `@beta` on DND and send a Type-2 request -> `@beta` sees `[held ...]`
    //    preview while `@alpha` (sender) and operator still see the real preview!
    let _ = call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::SetDnd {
                for_member: Some("beta".to_string()),
                duration_secs: None,
                indefinite: true,
                off: false,
            },
        ),
    );
    let held_req = agent_call_with_ticket(
        &broker,
        4201,
        "claude",
        "s-r2o-a",
        RpcMethod::Send {
            msg_type: MessageType::Request,
            recipients: vec!["@beta".to_string()],
            body: "TOP-SECRET-HELD-PREVIEW-TOKEN".to_string(),
        },
        None,
    )
    .ok
    .expect("held req");
    let held_short = match held_req {
        RpcResult::MessageSent { short_id, .. } => short_id,
        other => panic!("unexpected: {other:?}"),
    };
    let recip_owed = match agent_call_with_ticket(
        &broker,
        4202,
        "claude",
        "s-r2o-b",
        RpcMethod::ListOwed {
            include_closed: false,
        },
        None,
    )
    .ok
    .expect("recip owed")
    {
        RpcResult::OwedList { items, .. } => items,
        other => panic!("unexpected: {other:?}"),
    };
    let recip_entry = recip_owed
        .iter()
        .find(|o| o.short_id == held_short)
        .expect("recip sees obligation");
    assert!(
        !recip_entry
            .body_preview
            .contains("TOP-SECRET-HELD-PREVIEW-TOKEN"),
        "held incoming Type-2 request MUST NOT leak body preview to recipient (`Add-M1`): {}",
        recip_entry.body_preview
    );
    assert!(recip_entry.body_preview.contains("[held"));

    let sender_owed = match agent_call_with_ticket(
        &broker,
        4201,
        "claude",
        "s-r2o-a",
        RpcMethod::ListOwed {
            include_closed: false,
        },
        None,
    )
    .ok
    .expect("sender owed")
    {
        RpcResult::OwedList { items, .. } => items,
        other => panic!("unexpected: {other:?}"),
    };
    assert!(
        sender_owed.iter().any(|o| o.short_id == held_short
            && o.body_preview.contains("TOP-SECRET-HELD-PREVIEW-TOKEN")),
        "sender MUST keep visibility of its own sent request preview (`Add-M1`)"
    );

    // Clear DND so `@beta` can receive deliveries normally.
    let _ = call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::SetDnd {
                for_member: Some("beta".to_string()),
                duration_secs: None,
                indefinite: false,
                off: true,
            },
        ),
    );
    let c0 = store
        .claim_next_delivery("w", broker.daemon_gen(), clock.now_secs(), None)
        .expect("claim0")
        .expect("d0");
    store
        .commit_attempting(
            &c0.delivery_id,
            "w",
            broker.daemon_gen(),
            c0.expected_attachment_gen,
            "att-0",
            "sha-0",
            clock.now_secs(),
        )
        .expect("attempt0");
    store
        .record_attempt_accepted(&c0.delivery_id, "att-0", None, clock.now_secs())
        .expect("accept0");

    // 2. `H2`: Deliver Type-2 request, fire its reminder, CLAIM the reminder, reply to parent,
    //    then call `fetch_inbox` -> claimed stale reminder MUST be dropped and NOT returned!
    let (req1_short, req1_deliv) = match agent_call_with_ticket(
        &broker,
        4201,
        "claude",
        "s-r2o-a",
        RpcMethod::Send {
            msg_type: MessageType::Request,
            recipients: vec!["@beta".to_string()],
            body: "h2 claimed reminder inbox race".to_string(),
        },
        None,
    )
    .ok
    .expect("req1")
    {
        RpcResult::MessageSent {
            short_id,
            delivery_ids,
            ..
        } => (short_id, delivery_ids[0].clone()),
        other => panic!("unexpected: {other:?}"),
    };
    let c1 = store
        .claim_next_delivery("w", broker.daemon_gen(), clock.now_secs(), None)
        .expect("claim")
        .expect("req1");
    assert_eq!(c1.delivery_id, req1_deliv);
    store
        .commit_attempting(
            &c1.delivery_id,
            "w",
            broker.daemon_gen(),
            c1.expected_attachment_gen,
            "att-r2-1",
            "sha-1",
            clock.now_secs(),
        )
        .expect("attempting");
    store
        .record_attempt_accepted(&c1.delivery_id, "att-r2-1", None, clock.now_secs())
        .expect("accepted");

    clock.advance_awake(15);
    let fired = store
        .fire_due_owed_reminders(clock.now_secs())
        .expect("fire");
    let rem_for_req1 = fired
        .iter()
        .find(|f| f.parent_short_id == req1_short)
        .expect("reminder for req1");
    let rem_claimed = loop {
        let next = store
            .claim_next_delivery("w-rem", broker.daemon_gen(), clock.now_secs(), None)
            .expect("claim rem")
            .expect("rem row");
        if next.msg_id == rem_for_req1.reminder_msg_id {
            break next;
        }
        store
            .commit_attempting(
                &next.delivery_id,
                "w-rem",
                broker.daemon_gen(),
                next.expected_attachment_gen,
                "att-other",
                "sha-other",
                clock.now_secs(),
            )
            .expect("attempt other");
        store
            .record_attempt_accepted(&next.delivery_id, "att-other", None, clock.now_secs())
            .expect("accept other");
    };

    // Recipient replies BEFORE worker commits attempting on the claimed reminder!
    let reply_resp = agent_call_with_ticket(
        &broker,
        4202,
        "claude",
        "s-r2o-b",
        RpcMethod::Reply {
            target_short_id: req1_short,
            body: "done before reminder submitted".to_string(),
            note: None,
            extra_recipients: vec![],
        },
        None,
    );
    assert!(
        reply_resp.ok.is_some(),
        "reply failed: {:?}",
        reply_resp.error
    );

    let inbox_after_reply = store
        .fetch_inbox(&c_b, 1, None, clock.now_secs())
        .expect("fetch_inbox");
    assert!(
        !inbox_after_reply
            .items
            .iter()
            .any(|it| it.msg_id == rem_for_req1.reminder_msg_id),
        "claimed stale reminder MUST NOT be returned by fetch_inbox (`H2`)"
    );
    let rem_row = store
        .get_delivery(&rem_claimed.delivery_id)
        .expect("get rem")
        .expect("exists");
    assert_eq!(rem_row.status, DeliveryStatus::Dropped);

    // 3. `H3`: Deliver Type-2 request, `ObservePrompt` marks `Accepted` and arms reminder,
    //    then LATE `record_attempt_unknown` fires -> MUST disarm `reminder_due_at` and drop any
    //    unsubmitted reminder!
    let (req2_msg_id, req2_deliv) = match agent_call_with_ticket(
        &broker,
        4201,
        "claude",
        "s-r2o-a",
        RpcMethod::Send {
            msg_type: MessageType::Request,
            recipients: vec!["@beta".to_string()],
            body: "h3 observe then late unknown".to_string(),
        },
        None,
    )
    .ok
    .expect("req2")
    {
        RpcResult::MessageSent {
            msg_id,
            delivery_ids,
            ..
        } => (msg_id, delivery_ids[0].clone()),
        other => panic!("unexpected: {other:?}"),
    };
    let c2 = loop {
        let next = store
            .claim_next_delivery("w", broker.daemon_gen(), clock.now_secs(), None)
            .expect("claim2")
            .expect("req2");
        if next.delivery_id == req2_deliv {
            break next;
        }
        store
            .commit_attempting(
                &next.delivery_id,
                "w",
                broker.daemon_gen(),
                next.expected_attachment_gen,
                "att-drain-reply",
                "sha-drain-reply",
                clock.now_secs(),
            )
            .expect("attempt drain");
        store
            .record_attempt_accepted(&next.delivery_id, "att-drain-reply", None, clock.now_secs())
            .expect("accept drain");
    };
    store
        .commit_attempting(
            &c2.delivery_id,
            "w",
            broker.daemon_gen(),
            c2.expected_attachment_gen,
            "att-r2-2",
            "sha-2",
            clock.now_secs(),
        )
        .expect("attempting2");
    // ObservePrompt marks Accepted cleanly and arms `reminder_due_at`.
    let (obs_st, _) = store
        .observe_delivery_attempt(
            &c2.delivery_id,
            "att-r2-2",
            &c_b,
            1,
            "corr-2",
            "sha-2",
            clock.now_secs(),
        )
        .expect("observe");
    assert_eq!(obs_st, DeliveryStatus::Accepted);
    // Fire reminder BEFORE late unknown arrives so we test BOTH disarm AND dropping queued reminder!
    clock.advance_awake(15);
    let fired2 = store
        .fire_due_owed_reminders(clock.now_secs())
        .expect("fire2");
    assert_eq!(fired2.len(), 1);
    assert_eq!(fired2[0].parent_msg_id, req2_msg_id);
    // Now late `record_attempt_unknown` arrives for the parent attempt!
    let st_after = store
        .record_attempt_unknown(
            &c2.delivery_id,
            "att-r2-2",
            "late transport timeout",
            clock.now_secs(),
        )
        .expect("record unknown");
    assert_eq!(st_after, DeliveryStatus::Accepted);
    // Unsubmitted reminder MUST now be dropped and NOT deliverable via inbox or worker!
    let inbox2 = store
        .fetch_inbox(&c_b, 1, None, clock.now_secs())
        .expect("inbox2");
    assert!(
        !inbox2
            .items
            .iter()
            .any(|it| it.msg_id == fired2[0].reminder_msg_id),
        "late unknown on parent MUST cancel unsubmitted reminder (`H3`)"
    );
}

#[test]
fn m4_alert_durable_recovery_live_recheck_idempotent_config_and_watch_snapshot_fixes() {
    // Verifies Round 2 `Add-H2` (crash recovery of `'dispatching' -> 'dispatch_uncertain'` vs
    // never-started `'queued'`), `Add-H3` (live mute recheck immediately before dispatch),
    // `Add-M2` (idempotent `SetAlertConfig`), `Add-L1` (`paused_reason` in `WatchSnapshot`),
    // `M1` (neutral `"default"` urgent sound), and `H5` (unproven non-zero exit stays `Uncertain`).
    let store = Arc::new(Store::open_in_memory().expect("store"));
    let clock = Arc::new(ControllableClock::new(1_701_700_000, 100));
    let probe = Arc::new(MockProbe::new(&[1000]));

    // 1. Default urgent sound MUST be neutral `"default"` (no hardcoded Sosumi coupling, `M1`).
    let default_ac = store
        .get_alert_config(clock.now_secs())
        .expect("default ac");
    assert_eq!(default_ac.urgent_sound, "default");

    // 2. Durable crash recovery (`Add-H2`): seed one `'dispatching'` alert (crashed mid-I/O) and
    //    one `'queued'` alert (never started).
    let plan_inflight = store
        .plan_and_record_alert(&callyard_store::PlanAlertParams {
            sender_conv_id: None,
            sender_epoch: None,
            sender_name: "operator".to_string(),
            is_operator: true,
            urgent: false,
            message: "crashed mid-dispatch".to_string(),
            quiet_hours_active: false,
            now: clock.now_secs(),
        })
        .expect("plan1");
    let _claimed_crashed = store
        .claim_next_queued_alert(clock.now_secs())
        .expect("claim1")
        .expect("must claim plan1");
    let plan_never_started = store
        .plan_and_record_alert(&callyard_store::PlanAlertParams {
            sender_conv_id: None,
            sender_epoch: None,
            sender_name: "operator".to_string(),
            is_operator: true,
            urgent: false,
            message: "never started before crash".to_string(),
            quiet_hours_active: false,
            now: clock.now_secs() + 15,
        })
        .expect("plan2");

    // Simulate daemon restart (`Broker::new` invokes `recover_on_startup`, which recovers alerts too!).
    let mock_notifier = Arc::new(RecordingRichNotifier::default());
    let broker = Broker::new(
        Arc::clone(&store),
        BrokerConfig {
            dangerously_skip_guardrails: false,
            operator_probe: probe,
            clock: clock.clone(),
        },
    )
    .expect("broker restart")
    .with_notifier(mock_notifier.clone());

    let crashed_row = store
        .get_alert_by_id(&plan_inflight.alert_id)
        .expect("get1")
        .expect("exists1");
    assert_eq!(
        crashed_row.route_taken, "dispatch_uncertain",
        "crashed 'dispatching' alert MUST recover to 'dispatch_uncertain' without replay (`Add-H2`)"
    );

    // 3. `Add-H3`: Mute the yard BEFORE starting the dispatcher -> the recovered never-started
    //    `'queued'` alert MUST recheck live mute right before dispatch and be suppressed with 0 sends!
    let _ = call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::SetMute {
                muted: Some(true),
                duration_secs: None,
            },
        ),
    );
    broker.start_alert_dispatcher();
    broker.flush_alert_dispatches();

    let queued_row = store
        .get_alert_by_id(&plan_never_started.alert_id)
        .expect("get2")
        .expect("exists2");
    assert_eq!(queued_row.route_taken, "suppressed");
    assert_eq!(queued_row.suppressed_reason.as_deref(), Some("muted"));
    assert_eq!(
        mock_notifier.os_fallback_alerts.lock().expect("os").len(),
        0,
        "live mute recheck before dispatch MUST skip OS/notifier I/O (`Add-H3`)"
    );

    // 4. `Add-M2`: `SetAlertConfig` with identical `op_id` is idempotent and emits ONLY 1 event!
    let cfg_req = RpcRequest::new(
        Some("op-set-alert-cfg-1".to_string()),
        CallerClaim::default(),
        RpcMethod::SetAlertConfig {
            urgent_sound: Some("Glass.aiff".to_string()),
            paired_audio_fallback: Some(true),
            owed_reminder_secs: Some(120),
        },
    );
    let _ = call_ok(&broker, SocketChannel::Broker, 1000, &cfg_req);
    let _ = call_ok(&broker, SocketChannel::Broker, 1000, &cfg_req);
    let (evs, _, _) = store.poll_event_log(0, 100).expect("events");
    let cfg_events = evs
        .iter()
        .filter(|e| e.event_kind == "alert_config_changed")
        .count();
    assert_eq!(
        cfg_events, 1,
        "idempotent SetAlertConfig replay MUST emit exactly 1 alert_config_changed event (`Add-M2`)"
    );

    // 5. `Add-L1` + `M4`: `WatchSnapshot` returns `paused_reason` cleanly from the shared key!
    let _ = call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::Pause {
                reason: Some("maintenance window".to_string()),
                confirmation_id: None,
            },
        ),
    );
    let snap = match call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(None, CallerClaim::default(), RpcMethod::WatchSnapshot),
    ) {
        RpcResult::WatchSnapshot(s) => *s,
        other => panic!("unexpected watch snapshot: {other:?}"),
    };
    assert!(snap.paused);
    assert_eq!(
        snap.paused_reason.as_deref(),
        Some("maintenance window"),
        "WatchSnapshot must read `paused_reason` from the canonical meta key (`Add-L1`)"
    );

    // 6. Round 3 SQL finding: crashed `'dispatching'` urgent alerts recovered to
    //    `'dispatch_uncertain'` MUST CONTINUE counting toward the 3/min global urgent rate cap!
    let store_u = Arc::new(Store::open_in_memory().expect("store_u"));
    let t_u = 1_701_800_000i64;
    for i in 0..3 {
        let _ = store_u
            .plan_and_record_alert(&callyard_store::PlanAlertParams {
                sender_conv_id: None,
                sender_epoch: None,
                sender_name: format!("sender{i}"),
                is_operator: true,
                urgent: true,
                message: format!("urgent {i}"),
                quiet_hours_active: false,
                now: t_u + i,
            })
            .expect("plan urgent");
        let _ = store_u
            .claim_next_queued_alert(t_u + i)
            .expect("claim urgent")
            .expect("claimed");
    }
    let rec_u = store_u.recover_alerts_on_startup(t_u + 5).expect("recover");
    assert_eq!(rec_u.marked_uncertain, 3);
    let fourth = store_u
        .plan_and_record_alert(&callyard_store::PlanAlertParams {
            sender_conv_id: None,
            sender_epoch: None,
            sender_name: "sender3".to_string(),
            is_operator: true,
            urgent: true,
            message: "urgent 4 after crash recovery".to_string(),
            quiet_hours_active: false,
            now: t_u + 10,
        })
        .expect("plan 4th");
    assert!(!fourth.should_deliver);
    assert_eq!(
        fourth.suppressed_reason.as_deref(),
        Some("urgent_rate_limit"),
        "crashed 'dispatch_uncertain' urgent alerts MUST still count toward 3/min cap!"
    );

    // 7. Round 3 SQL finding: `read_watch_snapshot_data` MUST be 100% pure read-only (never
    //    mutating an expired active `brb_runs` row on read)!
    let _ = call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::BrbStart {
                reason: "readonly watch check".to_string(),
                wait_secs: Some(30),
                then_cmd: None,
                client_id: None,
                confirmation_id: None,
            },
        ),
    );
    clock.advance_awake(60);
    let snap_ro = store
        .read_watch_snapshot_data(20, 10, clock.now_secs())
        .expect("pure readonly watch snapshot");
    let brb_in_snap = snap_ro.active_brb.expect("active brb visible");
    assert_eq!(
        brb_in_snap.status,
        callyard_protocol::BrbRunStatus::Active,
        "read_watch_snapshot_data must not mutate brb_runs state on read"
    );
}

#[test]
#[allow(clippy::similar_names)]
fn m4_owed_operator_nag_and_dismiss_end_to_end() {
    let clock = Arc::new(ControllableClock::new(1_702_000_000, 10_000));
    let store = Arc::new(Store::open_in_memory().expect("store"));
    let broker = Broker::new(
        Arc::clone(&store),
        BrokerConfig {
            dangerously_skip_guardrails: false,
            operator_probe: Arc::new(MockProbe::new(&[1000])),
            clock: clock.clone(),
        },
    )
    .expect("broker");

    // 1. Companion RPC allowlist permits `NagOwed` and `DismissOwed`.
    assert!(callyard_daemon::auth::companion_rpc_allowed(
        &RpcMethod::NagOwed {
            short_id: "abc".to_string(),
            recipient: None,
        }
    ));
    assert!(callyard_daemon::auth::companion_rpc_allowed(
        &RpcMethod::DismissOwed {
            short_id: "abc".to_string(),
            recipient: None,
        }
    ));

    let (_alpha_conv, _alpha_att) =
        register_and_join(&broker, 1000, 5101, "claude", "s-nag-a", "alpha", None);
    let (beta_conv, _beta_att) =
        register_and_join(&broker, 1000, 5102, "codex", "s-nag-b", "beta", None);
    let (gamma_conv, gamma_att) =
        register_and_join(&broker, 1000, 5103, "codex", "s-nag-c", "gamma", None);

    // 2. Operator sends a multi-recipient Type-2 request to `@beta` and `@gamma`.
    let (req_short, req_delivs) = match call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::Send {
                msg_type: MessageType::Request,
                recipients: vec!["@beta".to_string(), "@gamma".to_string()],
                body: "please report status".to_string(),
            },
        ),
    ) {
        RpcResult::MessageSent {
            short_id,
            delivery_ids,
            ..
        } => (short_id, delivery_ids),
        other => panic!("unexpected: {other:?}"),
    };
    assert_eq!(req_delivs.len(), 2);

    // 3. Agent caller is strictly refused on BOTH `NagOwed` and `DismissOwed` (`NotOperatorTerminal`).
    let agent_nag_err = agent_call_with_ticket(
        &broker,
        5101,
        "claude",
        "s-nag-a",
        RpcMethod::NagOwed {
            short_id: req_short.clone(),
            recipient: Some("@beta".to_string()),
        },
        None,
    )
    .error
    .expect("agent nag must fail");
    assert_eq!(agent_nag_err.code, ErrorCode::NotOperatorTerminal);

    let agent_dis_err = agent_call_with_ticket(
        &broker,
        5101,
        "claude",
        "s-nag-a",
        RpcMethod::DismissOwed {
            short_id: req_short.clone(),
            recipient: Some("@beta".to_string()),
        },
        None,
    )
    .error
    .expect("agent dismiss must fail");
    assert_eq!(agent_dis_err.code, ErrorCode::NotOperatorTerminal);

    // 4. Before delivery is accepted, `NagOwed` refuses (original request not yet accepted),
    //    AND omitting recipient on a multi-recipient request refuses with disambiguation guidance.
    let ambig_err = call_err(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::NagOwed {
                short_id: req_short.clone(),
                recipient: None,
            },
        ),
    );
    assert_eq!(ambig_err.code, ErrorCode::BadRequest);
    assert!(
        ambig_err.message.contains("multiple open recipients"),
        "expected disambiguation message, got: {}",
        ambig_err.message
    );

    let unaccepted_err = call_err(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::NagOwed {
                short_id: format!("#{req_short}"),
                recipient: Some("@beta".to_string()),
            },
        ),
    );
    assert_eq!(unaccepted_err.code, ErrorCode::BadRequest);
    assert!(
        unaccepted_err.message.contains("not been accepted yet"),
        "got: {}",
        unaccepted_err.message
    );

    // 5. Accept both original deliveries (clock does NOT advance to 1800s).
    for i in 0..2 {
        let c = store
            .claim_next_delivery("w", broker.daemon_gen(), clock.now_secs(), None)
            .expect("claim")
            .expect("delivery");
        let aid = format!("att-orig-{i}");
        store
            .commit_attempting(
                &c.delivery_id,
                "w",
                broker.daemon_gen(),
                c.expected_attachment_gen,
                &aid,
                "sha-orig",
                clock.now_secs(),
            )
            .expect("attempting");
        store
            .record_attempt_accepted(&c.delivery_id, &aid, None, clock.now_secs())
            .expect("accepted");
    }

    // 6. Operator immediately nags `@beta` (by conversation ID, as Companion does) BEFORE
    //    `owed_reminder_secs` elapses, AND replaying the same `op_id` is idempotent!
    let nag1_req = RpcRequest::new(
        Some("op-nag-1".to_string()),
        CallerClaim::default(),
        RpcMethod::NagOwed {
            short_id: req_short.clone(),
            recipient: Some(beta_conv.clone()),
        },
    );
    let nag1_res = call_ok(&broker, SocketChannel::Broker, 1000, &nag1_req);
    let nag1_replay = call_ok(&broker, SocketChannel::Broker, 1000, &nag1_req);
    assert_eq!(nag1_res, nag1_replay, "op_id replay of NagOwed must be idempotent");
    let (rem1_short, rem1_msg_id) = match nag1_res {
        RpcResult::OwedNagged {
            parent_short_id,
            reminder_short_id,
            reminder_msg_id,
            recipient_name,
            held,
        } => {
            assert_eq!(parent_short_id, req_short);
            assert_eq!(recipient_name, "beta");
            assert!(!held);
            (reminder_short_id, reminder_msg_id)
        }
        other => panic!("unexpected: {other:?}"),
    };

    // 7. Duplicate nag while reminder is still queued is refused!
    let dup_err = call_err(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::NagOwed {
                short_id: req_short.clone(),
                recipient: Some("@beta".to_string()),
            },
        ),
    );
    assert_eq!(dup_err.code, ErrorCode::BadRequest);
    assert!(
        dup_err.message.contains(&rem1_short) && dup_err.message.contains("already queued"),
        "got: {}",
        dup_err.message
    );

    // 8. Deliver & accept the first nag reminder (`callyard operator`, NOT `@operator`),
    //    then re-nagging `@beta` while `@beta` is in DND succeeds with `held = true`!
    let rem_claim = store
        .claim_next_delivery("w", broker.daemon_gen(), clock.now_secs(), None)
        .expect("claim rem1")
        .expect("rem1 queued");
    assert_eq!(rem_claim.msg_id, rem1_msg_id);
    assert!(
        rem_claim.body.contains("callyard operator") && !rem_claim.body.contains("@operator"),
        "operator reminder body should say `callyard operator`, got: {}",
        rem_claim.body
    );
    store
        .commit_attempting(
            &rem_claim.delivery_id,
            "w",
            broker.daemon_gen(),
            rem_claim.expected_attachment_gen,
            "att-rem1",
            "sha-rem1",
            clock.now_secs(),
        )
        .expect("attempt rem1");
    store
        .record_attempt_accepted(&rem_claim.delivery_id, "att-rem1", None, clock.now_secs())
        .expect("accept rem1");

    let _ = call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::SetDnd {
                for_member: Some("beta".to_string()),
                duration_secs: Some(600),
                indefinite: false,
                off: false,
            },
        ),
    );
    let rem2_short = match call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::NagOwed {
                short_id: req_short.clone(),
                recipient: Some("@beta".to_string()),
            },
        ),
    ) {
        RpcResult::OwedNagged {
            reminder_short_id,
            held,
            ..
        } => {
            assert!(held, "nag during DND must be held");
            reminder_short_id
        }
        other => panic!("unexpected: {other:?}"),
    };

    // 9. Dismiss `@beta`'s obligation ONLY -> drops the queued held reminder `rem2_short`,
    //    closes `@beta` as `closed_unreplied` (`dismissed_by_operator`), while `@gamma` remains open,
    //    and replaying the same `op_id` is idempotent!
    let dis_beta_req = RpcRequest::new(
        Some("op-dis-beta".to_string()),
        CallerClaim::default(),
        RpcMethod::DismissOwed {
            short_id: req_short.clone(),
            recipient: Some(beta_conv.clone()),
        },
    );
    let dis_beta_res = call_ok(&broker, SocketChannel::Broker, 1000, &dis_beta_req);
    let dis_beta_replay = call_ok(&broker, SocketChannel::Broker, 1000, &dis_beta_req);
    assert_eq!(
        dis_beta_res, dis_beta_replay,
        "op_id replay of DismissOwed must be idempotent"
    );
    match dis_beta_res {
        RpcResult::OwedDismissed {
            short_id,
            dismissed_count,
            in_flight_reminders,
        } => {
            assert_eq!(short_id, req_short);
            assert_eq!(dismissed_count, 1);
            assert_eq!(in_flight_reminders, 0);
        }
        other => panic!("unexpected: {other:?}"),
    }

    // Verify `rem2_short` was dropped when `@beta`'s obligation was dismissed.
    match call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::Show {
                short_id: rem2_short,
            },
        ),
    ) {
        RpcResult::ShownMessage { deliveries, .. } => {
            let deliveries = deliveries.expect("operator show includes deliveries");
            assert_eq!(deliveries.len(), 1);
            assert_eq!(deliveries[0].status, DeliveryStatus::Dropped);
        }
        other => panic!("unexpected: {other:?}"),
    }

    // Repeat dismiss on `@beta` is idempotent (`dismissed_count == 0`).
    match call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::DismissOwed {
                short_id: req_short.clone(),
                recipient: Some("@beta".to_string()),
            },
        ),
    ) {
        RpcResult::OwedDismissed {
            dismissed_count, ..
        } => assert_eq!(dismissed_count, 0),
        other => panic!("unexpected: {other:?}"),
    }

    // Open list now has ONLY `@gamma`; `--all` shows `@beta` as `closed_unreplied` (`dismissed_by_operator`).
    let open_after_beta = match call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::ListOwed {
                include_closed: false,
            },
        ),
    ) {
        RpcResult::OwedList { items, .. } => items,
        other => panic!("unexpected: {other:?}"),
    };
    assert_eq!(open_after_beta.len(), 1);
    assert_eq!(open_after_beta[0].recipient_conv_id, gamma_conv);

    let all_after_beta = match call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::ListOwed {
                include_closed: true,
            },
        ),
    ) {
        RpcResult::OwedList { items, .. } => items,
        other => panic!("unexpected: {other:?}"),
    };
    let beta_row = all_after_beta
        .iter()
        .find(|o| o.recipient_conv_id == beta_conv)
        .expect("beta in --all");
    assert_eq!(beta_row.state, OwedObligationState::ClosedUnreplied);
    assert_eq!(
        beta_row.closed_reason.as_deref(),
        Some("dismissed_by_operator")
    );

    // 10. Dismiss remaining obligation with `recipient: None` clears `open_owed` completely!
    match call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::DismissOwed {
                short_id: format!("#{req_short}"),
                recipient: None,
            },
        ),
    ) {
        RpcResult::OwedDismissed {
            dismissed_count, ..
        } => assert_eq!(dismissed_count, 1),
        other => panic!("unexpected: {other:?}"),
    }

    let snap = match call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(None, CallerClaim::default(), RpcMethod::WatchSnapshot),
    ) {
        RpcResult::WatchSnapshot(s) => s,
        other => panic!("unexpected: {other:?}"),
    };
    assert!(
        snap.open_owed.is_empty(),
        "WatchSnapshot.open_owed must be empty after dismissing all obligations"
    );

    // 11. Cover edge cases identified in cross-vendor review:
    //     (a) Nag read via `callyard inbox` (`M1`) does NOT block re-nagging!
    //     (b) Reply arriving while a nag is queued drops the nag (`H2`).
    //     (c) Dismiss while a reminder is `attempting` reports `in_flight_reminders == 1` (`L1`)
    //         and a subsequent retryable failure is NOT redelivered (`drop_if_stale_owed_reminder_tx`).
    //     (d) Nag refusal for `waiting_approval`, `unknown`/uncertain, offline, and paused yard (`held = true`).
    let req2_short = match call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::Send {
                msg_type: MessageType::Request,
                recipients: vec!["@gamma".to_string()],
                body: "edge cases request".to_string(),
            },
        ),
    ) {
        RpcResult::MessageSent { short_id, .. } => short_id,
        other => panic!("unexpected: {other:?}"),
    };
    let c2 = store
        .claim_next_delivery("w", broker.daemon_gen(), clock.now_secs(), None)
        .expect("claim req2")
        .expect("req2");
    store
        .commit_attempting(
            &c2.delivery_id,
            "w",
            broker.daemon_gen(),
            c2.expected_attachment_gen,
            "att-req2",
            "sha-req2",
            clock.now_secs(),
        )
        .expect("attempt req2");
    store
        .record_attempt_accepted(&c2.delivery_id, "att-req2", None, clock.now_secs())
        .expect("accept req2");

    // (a) Nag `@gamma`, then `@gamma` reads the reminder via `callyard inbox` -> re-nag MUST succeed!
    let _ = call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::NagOwed {
                short_id: req2_short.clone(),
                recipient: Some("@gamma".to_string()),
            },
        ),
    );
    let _ = agent_call_with_ticket(
        &broker,
        5103,
        "codex",
        "s-nag-c",
        RpcMethod::Inbox { cursor: None },
        None,
    )
    .ok
    .expect("gamma inbox fetch");
    let renag_after_inbox = call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::NagOwed {
                short_id: req2_short.clone(),
                recipient: Some("@gamma".to_string()),
            },
        ),
    );
    let renag_short = match renag_after_inbox {
        RpcResult::OwedNagged {
            reminder_short_id,
            held,
            ..
        } => {
            assert!(!held);
            reminder_short_id
        }
        other => panic!("unexpected: {other:?}"),
    };

    // (b) `@gamma` replies to `req2_short` -> queued `renag_short` is dropped by `commit_attempting`
    //     and further nagging is refused (`no open obligation`)!
    let _ = agent_call_with_ticket(
        &broker,
        5103,
        "codex",
        "s-nag-c",
        RpcMethod::Reply {
            target_short_id: req2_short.clone(),
            body: "replied!".to_string(),
            note: None,
            extra_recipients: Vec::new(),
        },
        None,
    )
    .ok
    .expect("gamma reply");
    let stale_claim = store
        .claim_next_delivery("w", broker.daemon_gen(), clock.now_secs(), None)
        .expect("claim stale")
        .expect("renag claimed");
    let committed = store
        .commit_attempting(
            &stale_claim.delivery_id,
            "w",
            broker.daemon_gen(),
            stale_claim.expected_attachment_gen,
            "att-stale-renag",
            "sha-stale",
            clock.now_secs(),
        )
        .expect("commit stale");
    assert!(
        !committed,
        "reply arriving after nag MUST cause commit_attempting to drop the stale nag"
    );
    let _ = renag_short;
    let nag_replied_err = call_err(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::NagOwed {
                short_id: req2_short,
                recipient: Some("@gamma".to_string()),
            },
        ),
    );
    assert_eq!(nag_replied_err.code, ErrorCode::BadRequest);

    // (c) Dismiss while reminder is `attempting` reports `in_flight_reminders == 1`, and a
    //     retryable failure on that reminder is NOT redelivered!
    let req3_short = match call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::Send {
                msg_type: MessageType::Request,
                recipients: vec!["@gamma".to_string()],
                body: "in-flight dismiss check".to_string(),
            },
        ),
    ) {
        RpcResult::MessageSent { short_id, .. } => short_id,
        other => panic!("unexpected: {other:?}"),
    };
    let c3 = store
        .claim_next_delivery("w", broker.daemon_gen(), clock.now_secs(), None)
        .expect("claim req3")
        .expect("req3");
    store
        .commit_attempting(
            &c3.delivery_id,
            "w",
            broker.daemon_gen(),
            c3.expected_attachment_gen,
            "att-req3",
            "sha-req3",
            clock.now_secs(),
        )
        .expect("attempt req3");
    store
        .record_attempt_accepted(&c3.delivery_id, "att-req3", None, clock.now_secs())
        .expect("accept req3");
    let _ = call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::NagOwed {
                short_id: req3_short.clone(),
                recipient: Some("@gamma".to_string()),
            },
        ),
    );
    let rem3_claim = store
        .claim_next_delivery("w", broker.daemon_gen(), clock.now_secs(), None)
        .expect("claim rem3")
        .expect("rem3");
    assert!(
        store
            .commit_attempting(
                &rem3_claim.delivery_id,
                "w",
                broker.daemon_gen(),
                rem3_claim.expected_attachment_gen,
                "att-rem3",
                "sha-rem3",
                clock.now_secs(),
            )
            .expect("commit rem3")
    );
    match call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::DismissOwed {
                short_id: req3_short,
                recipient: Some("@gamma".to_string()),
            },
        ),
    ) {
        RpcResult::OwedDismissed {
            dismissed_count,
            in_flight_reminders,
            ..
        } => {
            assert_eq!(dismissed_count, 1);
            assert_eq!(
                in_flight_reminders, 1,
                "dismiss while reminder is attempting must report in_flight_reminders == 1"
            );
        }
        other => panic!("unexpected: {other:?}"),
    }
    store
        .record_attempt_retryable(
            &rem3_claim.delivery_id,
            "att-rem3",
            "transient error",
            clock.now_secs(),
            clock.now_secs(),
        )
        .expect("retryable failure");
    let rem3_retry = store
        .claim_next_delivery("w", broker.daemon_gen(), clock.now_secs() + 1, None)
        .expect("claim retry")
        .expect("retry claimed");
    assert!(
        !store
            .commit_attempting(
                &rem3_retry.delivery_id,
                "w",
                broker.daemon_gen(),
                rem3_retry.expected_attachment_gen,
                "att-rem3-2",
                "sha-rem3-2",
                clock.now_secs() + 1,
            )
            .expect("retry commit"),
        "retry of in-flight reminder after dismiss MUST be dropped and never redelivered!"
    );

    // (d) Refusal for `waiting_approval`, `unknown`, paused yard (`held = true`), and offline recipient.
    let req4_short = match call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::Send {
                msg_type: MessageType::Request,
                recipients: vec!["@gamma".to_string()],
                body: "waiting approval + pause + offline".to_string(),
            },
        ),
    ) {
        RpcResult::MessageSent { short_id, .. } => short_id,
        other => panic!("unexpected: {other:?}"),
    };
    let c4 = store
        .claim_next_delivery("w", broker.daemon_gen(), clock.now_secs() + 2, None)
        .expect("claim req4")
        .expect("req4");
    store
        .commit_attempting(
            &c4.delivery_id,
            "w",
            broker.daemon_gen(),
            c4.expected_attachment_gen,
            "att-req4",
            "sha-req4",
            clock.now_secs() + 2,
        )
        .expect("attempt req4");
    store
        .record_attempt_accepted(&c4.delivery_id, "att-req4", None, clock.now_secs() + 2)
        .expect("accept req4");
    // Set gamma attachment to `waiting_approval` -> Nag refused!
    store
        .update_attachment_state_and_arm_reminders(&gamma_att, "waiting_approval", clock.now_secs() + 2)
        .expect("set waiting_approval");
    let wa_err = call_err(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::NagOwed {
                short_id: req4_short.clone(),
                recipient: Some("@gamma".to_string()),
            },
        ),
    );
    assert!(
        wa_err.message.contains("waiting for tool approval"),
        "got: {}",
        wa_err.message
    );
    store
        .update_attachment_state_and_arm_reminders(&gamma_att, "idle", clock.now_secs() + 3)
        .expect("clear waiting_approval");

    // Pause yard -> Nag succeeds with `held = true`!
    let _ = call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::Pause {
                reason: Some("test pause".to_string()),
                confirmation_id: None,
            },
        ),
    );
    match call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::NagOwed {
                short_id: req4_short.clone(),
                recipient: Some("@gamma".to_string()),
            },
        ),
    ) {
        RpcResult::OwedNagged { held, .. } => assert!(held, "nag during yard pause must be held"),
        other => panic!("unexpected: {other:?}"),
    }
    let _ = call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::Resume {
                drop_held: true,
                include_dnd: false,
                confirmation_id: None,
            },
        ),
    );

    // Offline recipient -> Nag refused!
    let _ = call_ok(
        &broker,
        SocketChannel::Hook,
        5103,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::SessionEnd {
                harness: "codex".to_string(),
                native_session_id: "s-nag-c".to_string(),
                reason: "exit".to_string(),
                root_pid: 5103,
                agent_id: None,
            },
        ),
    );
    let off_err = call_err(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::NagOwed {
                short_id: req4_short,
                recipient: Some("@gamma".to_string()),
            },
        ),
    );
    assert!(
        off_err.message.contains("offline"),
        "expected offline refusal, got: {}",
        off_err.message
    );

    // `unknown` / uncertain original delivery -> Nag refused (`H3`)!
    let req5_short = match call_ok(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::Send {
                msg_type: MessageType::Request,
                recipients: vec!["@alpha".to_string()],
                body: "unknown original delivery check".to_string(),
            },
        ),
    ) {
        RpcResult::MessageSent { short_id, .. } => short_id,
        other => panic!("unexpected: {other:?}"),
    };
    let c5 = store
        .claim_next_delivery("w", broker.daemon_gen(), clock.now_secs() + 4, None)
        .expect("claim req5")
        .expect("req5");
    store
        .commit_attempting(
            &c5.delivery_id,
            "w",
            broker.daemon_gen(),
            c5.expected_attachment_gen,
            "att-req5",
            "sha-req5",
            clock.now_secs() + 4,
        )
        .expect("attempt req5");
    store
        .record_attempt_unknown(
            &c5.delivery_id,
            "att-req5",
            "crash mid-handoff",
            clock.now_secs() + 4,
        )
        .expect("unknown req5");
    let unk_err = call_err(
        &broker,
        SocketChannel::Broker,
        1000,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::NagOwed {
                short_id: req5_short,
                recipient: Some("@alpha".to_string()),
            },
        ),
    );
    assert!(
        unk_err.message.contains("unknown"),
        "expected unknown refusal, got: {}",
        unk_err.message
    );
}
