//! Milestone `M5-05`: End-to-end 6-harness (`claude`, `codex`, `agy`, `pi`, `omp`, `opencode`)
//! integration tests exercising `plugin.sock`, `hook.sock`, `broker.sock`, subagent blocking,
//! speaking-session ACLs, `/new` clear reclaim & two-window liveness, post-compaction guidance
//! ordering, `agy` sidecar + honest fallback visibility, and positive/negative permission tests
//! across `standard`, `relaxed`, and `yolo` modes (`ADR-0004`..`ADR-0010`).

#![allow(clippy::too_many_lines)]

use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use callyard_daemon::{
    BrokerConfig, DaemonServer, OperatorProbe, OperatorTerminalVerdict, PeerCreds, ServerConfig,
    SocketChannel, current_euid,
};
use callyard_protocol::{
    CallerClaim, DeliveryStatus, ErrorCode, MessageType, PluginAckRequest, PluginCmdRequest,
    PluginCmdResponse, PluginHelloRequest, PluginHelloResponse, PluginOutboundEvent, RpcMethod,
    RpcRequest, RpcResult,
};

struct M5MockProbe {
    operator_pids: HashSet<u32>,
    ancestry: HashMap<u32, u32>,
    invalid_harness_pids: HashSet<u32>,
    dead_pids: std::sync::Mutex<HashSet<u32>>,
}

impl M5MockProbe {
    fn new(op_pid: u32) -> Self {
        let mut operator_pids = HashSet::new();
        operator_pids.insert(op_pid);
        Self {
            operator_pids,
            ancestry: HashMap::new(),
            invalid_harness_pids: HashSet::new(),
            dead_pids: std::sync::Mutex::new(HashSet::new()),
        }
    }
}

impl OperatorProbe for M5MockProbe {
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
        if ancestor_pid == descendant_pid {
            return true;
        }
        let mut cur = descendant_pid;
        for _ in 0..16 {
            let Some(&parent) = self.ancestry.get(&cur) else {
                return false;
            };
            if parent == ancestor_pid {
                return true;
            }
            cur = parent;
        }
        false
    }

    fn verify_harness_executable(&self, pid: u32, _harness: &str) -> bool {
        !self.invalid_harness_pids.contains(&pid)
    }

    fn is_self_callyard_binary(&self, _pid: u32) -> bool {
        true
    }

    fn is_pid_alive(&self, pid: u32) -> bool {
        !self.dead_pids.lock().expect("lock").contains(&pid)
    }
}

fn http_req(
    sock: &Path,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&[u8]>,
) -> (u16, String) {
    let mut s = UnixStream::connect(sock).expect("connect plugin.sock");
    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
    let body_bytes = body.unwrap_or(&[]);
    let tok_hdr = token
        .map(|t| format!("X-Callyard-Hook-Token: {t}\r\n"))
        .unwrap_or_default();
    write!(
        s,
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{tok_hdr}Connection: close\r\n\r\n",
        body_bytes.len()
    )
    .expect("write head");
    if !body_bytes.is_empty() {
        s.write_all(body_bytes).expect("write body");
    }
    let _ = s.flush();
    let mut raw = String::new();
    s.read_to_string(&mut raw).expect("read response");
    let (head, resp_body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    (status, resp_body.to_string())
}

fn plugin_hello(
    sock: &Path,
    harness: &str,
    sid: &str,
    start_source: Option<&str>,
    derived_from: Option<&str>,
) -> PluginHelloResponse {
    let body = serde_json::to_vec(&PluginHelloRequest {
        harness: Some(harness.to_string()),
        sid: sid.to_string(),
        att: format!("att-{harness}-{sid}"),
        agent_id: None,
        cwd: Some("/tmp/ws".to_string()),
        transcript_path: None,
        session_file: Some(format!("/tmp/ws/{sid}.jsonl")),
        previous_session_file: None,
        start_source: start_source.map(ToString::to_string),
        derived_from_session_id: derived_from.map(ToString::to_string),
        endpoint_meta: None,
        harness_version: Some("test".to_string()),
        sandbox_mode: Some("default".to_string()),
        permission_mode: Some("default".to_string()),
        transcript_gen: None,
        transcript_size: None,
    })
    .expect("json");
    let (status, resp) = http_req(sock, "POST", "/hello", None, Some(&body));
    assert_eq!(status, 200, "hello failed for {harness}/{sid}: {resp}");
    serde_json::from_str(&resp).expect("parse hello response")
}

fn open_events_stream(sock: &Path, sid: &str, att_id: &str, token: &str) -> BufReader<UnixStream> {
    let mut s = UnixStream::connect(sock).expect("connect events");
    let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
    write!(
        s,
        "GET /events?sid={sid}&att={att_id} HTTP/1.1\r\nHost: localhost\r\nX-Callyard-Hook-Token: {token}\r\nConnection: close\r\n\r\n"
    )
    .expect("write events req");
    let _ = s.flush();
    let mut reader = BufReader::new(s);
    let mut status_line = String::new();
    reader.read_line(&mut status_line).expect("status line");
    assert!(
        status_line.starts_with("HTTP/1.1 200"),
        "expected 200 on /events, got {status_line}"
    );
    loop {
        let mut hdr = String::new();
        reader.read_line(&mut hdr).expect("hdr");
        if hdr == "\r\n" || hdr == "\n" || hdr.is_empty() {
            break;
        }
    }
    reader
}

fn read_next_event(reader: &mut BufReader<UnixStream>) -> PluginOutboundEvent {
    let deadline = Instant::now() + Duration::from_secs(8);
    while Instant::now() < deadline {
        let mut line = String::new();
        let n = reader.read_line(&mut line).expect("read event line");
        assert!(n > 0, "event stream closed unexpectedly");
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        return serde_json::from_str(trimmed).expect("parse outbound event");
    }
    panic!("timed out waiting for PluginOutboundEvent");
}

fn op_peer() -> PeerCreds {
    PeerCreds::new(current_euid(), std::process::id())
}

#[test]
fn m5_pi_omp_opencode_plugin_lifecycle_delivery_and_guidance() {
    let rt = tempfile::tempdir().expect("rt");
    let st = tempfile::tempdir().expect("st");
    let my_pid = std::process::id();
    let mut cfg = ServerConfig::with_dirs(rt.path().join("s"), st.path().to_path_buf());
    let mut probe = M5MockProbe::new(my_pid);
    probe.ancestry.insert(my_pid, 88001);
    cfg.broker_config.operator_probe = Arc::new(probe);
    cfg.worker_poll_interval = Duration::from_millis(20);
    let srv = DaemonServer::start(cfg).expect("start daemon");
    let psock = srv.plugin_sock().to_path_buf();

    // 1. Subagent /hello on pi/omp/opencode MUST be rejected with 403 (`ADR-0009`).
    for h in ["pi", "omp", "opencode"] {
        let bad = serde_json::to_vec(&PluginHelloRequest {
            harness: Some(h.to_string()),
            sid: format!("{h}-sub-1"),
            att: "att-sub".to_string(),
            agent_id: Some("subagent-child".to_string()),
            cwd: Some("/tmp".to_string()),
            transcript_path: None,
            session_file: None,
            previous_session_file: None,
            start_source: None,
            derived_from_session_id: None,
            endpoint_meta: None,
            harness_version: None,
            sandbox_mode: None,
            permission_mode: None,
            transcript_gen: None,
            transcript_size: None,
        })
        .expect("json");
        let (st_code, _) = http_req(&psock, "POST", "/hello", None, Some(&bad));
        assert_eq!(st_code, 403, "{h} subagent /hello must fail closed");
    }

    // 2. Register pi, omp, and opencode roots and join all three via operator.
    let pi_reg = plugin_hello(&psock, "pi", "pi-sid-1", Some("startup"), None);
    let omp_reg = plugin_hello(&psock, "omp", "omp-sid-1", Some("startup"), None);
    let oc_reg = plugin_hello(&psock, "opencode", "ses_oc_1", Some("startup"), None);

    for (name, sid) in [
        ("pi-dev", "pi-sid-1"),
        ("omp-dev", "omp-sid-1"),
        ("oc-dev", "ses_oc_1"),
    ] {
        srv.broker()
            .handle_request(
                op_peer(),
                &RpcRequest::new(
                    None,
                    CallerClaim::default(),
                    RpcMethod::JoinAs {
                        name: Some(name.to_string()),
                        target_session: Some(sid.to_string()),
                        reclaim: false,
                        description: format!("{name} session"),
                        confirmation_id: None,
                    },
                ),
            )
            .into_result()
            .expect("join member");
    }

    // 3. Record compaction on `omp-dev` via `POST /record-compaction` and verify `guidance-check`.
    let cmp_body = serde_json::to_vec(&serde_json::json!({
        "sid": "omp-sid-1",
        "att": omp_reg.attachment_id,
    }))
    .expect("json");
    let (cmp_status, cmp_resp) = http_req(
        &psock,
        "POST",
        "/record-compaction",
        Some(&omp_reg.hook_token),
        Some(&cmp_body),
    );
    assert_eq!(cmp_status, 200, "record-compaction failed: {cmp_resp}");

    // 4. Open `/events` stream for `omp-dev` and mint a single-use call ticket for `pi-dev` via
    //    `POST /authorize-call` to send Type-2 mail `@pi-dev -> @omp-dev`.
    let mut omp_stream = open_events_stream(
        &psock,
        "omp-sid-1",
        &omp_reg.attachment_id,
        &omp_reg.hook_token,
    );

    let auth_body = serde_json::to_vec(&serde_json::json!({
        "sid": "pi-sid-1",
        "att": pi_reg.attachment_id,
        "tool_use_id": "pi-tc-1",
        "argv": ["send", "@omp-dev", "--type", "2", "please review patch"],
    }))
    .expect("json");
    let (auth_status, auth_resp) = http_req(
        &psock,
        "POST",
        "/authorize-call",
        Some(&pi_reg.hook_token),
        Some(&auth_body),
    );
    assert_eq!(auth_status, 200, "authorize-call failed: {auth_resp}");
    let auth_val: serde_json::Value = serde_json::from_str(&auth_resp).expect("json");
    let ticket = auth_val["ticket"].as_str().expect("ticket").to_string();

    // Execute the ticketed send as agent over broker channel (`ADR-0008`).
    let send_res = srv
        .broker()
        .handle_request_on(
            SocketChannel::Broker,
            PeerCreds::new(current_euid(), my_pid),
            &RpcRequest::new(
                Some("op-pi-send-1".to_string()),
                CallerClaim {
                    call_ticket: Some(ticket),
                    ..CallerClaim::default()
                },
                RpcMethod::Send {
                    msg_type: MessageType::Request,
                    recipients: vec!["@omp-dev".to_string()],
                    body: "please review patch".to_string(),
                },
            ),
        )
        .into_result()
        .expect("ticketed pi send");
    let RpcResult::MessageSent {
        short_id: sent_short_id,
        ..
    } = send_res
    else {
        panic!("expected MessageSent");
    };

    // 5. Verify `omp-dev` receives Mail #1 with `restore_guidance == true`, `guidance_text` populated
    //    separately (NOT prepended into `ev.text` for non-Claude harnesses!), and acks it!
    let ev1 = read_next_event(&mut omp_stream);
    assert_eq!(ev1.short_id, sent_short_id);
    assert!(
        ev1.restore_guidance,
        "first post-compaction mail must request guidance"
    );
    assert!(
        ev1.guidance_text
            .as_deref()
            .is_some_and(|g| g.contains("Callyard standing guidance")),
        "guidance_text must be delivered separately for pi/omp/opencode"
    );
    assert!(
        ev1.text.starts_with("callyard @pi-dev #"),
        "non-Claude event.text must stay clean for context splicing: {}",
        ev1.text
    );

    // Post /ack and post-splice /guidance-ack (`ADR-0009`).
    let ack1 = serde_json::to_vec(&PluginAckRequest {
        delivery_id: ev1.delivery_id.clone(),
        attempt_id: ev1.attempt_id.clone(),
        sid: "omp-sid-1".to_string(),
        att: omp_reg.attachment_id.clone(),
        ok: true,
        submit_rejected_before_enqueue: false,
        native_corr_id: Some("omp-msg-1".to_string()),
        error: None,
        guidance_included: false,
        compaction_epoch: ev1.compaction_epoch,
    })
    .expect("json");
    let (ack_st, _) = http_req(
        &psock,
        "POST",
        "/ack",
        Some(&omp_reg.hook_token),
        Some(&ack1),
    );
    assert_eq!(ack_st, 200);

    // Omitted `membership_epoch` on `/guidance-ack` MUST be rejected with 400 (`Astra R5-H3`)!
    let bad_gack = serde_json::to_vec(&serde_json::json!({
        "sid": "omp-sid-1",
        "att": omp_reg.attachment_id,
        "epoch": ev1.compaction_epoch,
    }))
    .expect("json");
    let (bad_ga_st, _) = http_req(
        &psock,
        "POST",
        "/guidance-ack",
        Some(&omp_reg.hook_token),
        Some(&bad_gack),
    );
    assert_eq!(
        bad_ga_st, 400,
        "omitted membership_epoch on /guidance-ack must be rejected 400 (`Astra R5-H3`)"
    );

    let gack = serde_json::to_vec(&serde_json::json!({
        "sid": "omp-sid-1",
        "att": omp_reg.attachment_id,
        "epoch": ev1.compaction_epoch,
        "membership_epoch": ev1.membership_epoch,
    }))
    .expect("json");
    let (ga_st, _) = http_req(
        &psock,
        "POST",
        "/guidance-ack",
        Some(&omp_reg.hook_token),
        Some(&gack),
    );
    assert_eq!(ga_st, 200);

    // 6. Verify `/observe-prompt` rejects user-authored look-alike (403) and accepts real digest (200).
    let fake_obs = serde_json::to_vec(&serde_json::json!({
        "sid": "omp-sid-1",
        "att": omp_reg.attachment_id,
        "short_id": "fake9",
        "envelope_sha256": "0".repeat(64),
        "native_corr_id": "omp-fake",
    }))
    .expect("json");
    let (fake_st, _) = http_req(
        &psock,
        "POST",
        "/observe-prompt",
        Some(&omp_reg.hook_token),
        Some(&fake_obs),
    );
    assert_eq!(
        fake_st, 403,
        "forged look-alike envelope must be rejected 403"
    );

    let real_obs = serde_json::to_vec(&serde_json::json!({
        "sid": "omp-sid-1",
        "att": omp_reg.attachment_id,
        "short_id": ev1.short_id,
        "envelope_sha256": ev1.envelope_sha256,
        "native_corr_id": "omp-msg-1",
    }))
    .expect("json");
    let (real_st, _) = http_req(
        &psock,
        "POST",
        "/observe-prompt",
        Some(&omp_reg.hook_token),
        Some(&real_obs),
    );
    assert_eq!(
        real_st, 200,
        "matching persisted inbound envelope must correlate"
    );

    // 7. Send Mail #2 fan-out to BOTH `@omp-dev` and `@oc-dev` concurrently (reading `@oc-dev`
    //    on a background thread just like two live harnesses!) and verify guidance debounce on `@omp-dev`.
    let mut oc_stream = open_events_stream(
        &psock,
        "ses_oc_1",
        &oc_reg.attachment_id,
        &oc_reg.hook_token,
    );
    let psock_oc = psock.clone();
    let oc_att = oc_reg.attachment_id.clone();
    let oc_tok = oc_reg.hook_token.clone();
    let oc_reader_thread = thread::spawn(move || {
        let ev_oc = read_next_event(&mut oc_stream);
        let ack_oc = serde_json::to_vec(&PluginAckRequest {
            delivery_id: ev_oc.delivery_id.clone(),
            attempt_id: ev_oc.attempt_id.clone(),
            sid: "ses_oc_1".to_string(),
            att: oc_att,
            ok: true,
            submit_rejected_before_enqueue: false,
            native_corr_id: Some("oc-msg-1".to_string()),
            error: None,
            guidance_included: false,
            compaction_epoch: ev_oc.compaction_epoch,
        })
        .expect("json");
        assert_eq!(
            http_req(&psock_oc, "POST", "/ack", Some(&oc_tok), Some(&ack_oc)).0,
            200
        );
        ev_oc
    });

    srv.broker()
        .handle_request(
            op_peer(),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::Send {
                    msg_type: MessageType::Fyi,
                    recipients: vec!["@omp-dev".to_string(), "@oc-dev".to_string()],
                    body: "second message debounced".to_string(),
                },
            ),
        )
        .into_result()
        .expect("operator send #2");

    let ev2 = read_next_event(&mut omp_stream);
    assert!(
        !ev2.restore_guidance,
        "guidance must be debounced strictly once after /guidance-ack"
    );
    let ack2 = serde_json::to_vec(&PluginAckRequest {
        delivery_id: ev2.delivery_id.clone(),
        attempt_id: ev2.attempt_id.clone(),
        sid: "omp-sid-1".to_string(),
        att: omp_reg.attachment_id.clone(),
        ok: true,
        submit_rejected_before_enqueue: false,
        native_corr_id: Some("omp-msg-2".to_string()),
        error: None,
        guidance_included: false,
        compaction_epoch: ev2.compaction_epoch,
    })
    .expect("json");
    assert_eq!(
        http_req(
            &psock,
            "POST",
            "/ack",
            Some(&omp_reg.hook_token),
            Some(&ack2)
        )
        .0,
        200
    );

    let ev_oc = oc_reader_thread.join().expect("join oc reader");
    assert!(ev_oc.text.contains("second message debounced"));

    // Verify /report-state succeeds on plugin.sock.
    let st_body = serde_json::to_vec(&serde_json::json!({
        "sid": "ses_oc_1",
        "att": oc_reg.attachment_id,
        "state": "idle",
    }))
    .expect("json");
    let (rs_code, _) = http_req(
        &psock,
        "POST",
        "/report-state",
        Some(&oc_reg.hook_token),
        Some(&st_body),
    );
    assert_eq!(rs_code, 200);

    drop(omp_stream);
    srv.shutdown();
}

#[test]
fn m5_pi_and_omp_new_clear_reclaim_and_two_window_liveness() {
    let rt = tempfile::tempdir().expect("rt");
    let st = tempfile::tempdir().expect("st");
    let my_pid = std::process::id();
    let mut cfg = ServerConfig::with_dirs(rt.path().join("s"), st.path().to_path_buf());
    let mut probe = M5MockProbe::new(my_pid);
    probe.ancestry.insert(my_pid, 88001);
    cfg.broker_config.operator_probe = Arc::new(probe);
    let srv = DaemonServer::start(cfg).expect("start daemon");
    let psock = srv.plugin_sock().to_path_buf();

    // 1. Register `pi` old session, join as `@pi-main`, and send it mail (must NOT carry over on reclaim).
    let old_pi = plugin_hello(&psock, "pi", "pi-old-1", Some("startup"), None);
    srv.broker()
        .handle_request(
            op_peer(),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::JoinAs {
                    name: Some("pi-main".to_string()),
                    target_session: Some("pi-old-1".to_string()),
                    reclaim: false,
                    description: "backend owner".to_string(),
                    confirmation_id: None,
                },
            ),
        )
        .into_result()
        .expect("join pi-main");

    // 2. While `pi-old-1` STILL has an active attachment (simulating a live 2nd window),
    //    register `pi-new-2` with `start_source="new"` + `derived_from_session_id="pi-old-1"`:
    //    reclaim MUST fail with `PredecessorStillActive` (`ADR-0010`)!
    let new_pi = plugin_hello(&psock, "pi", "pi-new-2", Some("new"), Some("pi-old-1"));
    assert!(
        new_pi.reclaim_candidate.is_none(),
        "reclaim candidate must NOT be offered while predecessor still has active attachment"
    );
    let blocked_reclaim = srv
        .broker()
        .handle_request(
            op_peer(),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::JoinAs {
                    name: None,
                    target_session: Some("pi-new-2".to_string()),
                    reclaim: true,
                    description: String::new(),
                    confirmation_id: None,
                },
            ),
        )
        .into_result();
    assert_eq!(
        blocked_reclaim.unwrap_err().code,
        ErrorCode::PredecessorStillActive,
        "attachment-based liveness must block reclaim while predecessor is active"
    );

    // 3. Now detach `pi-old-1` via `POST /session-end` (`reason="new"`), and verify reclaim succeeds!
    let end_body = serde_json::to_vec(&serde_json::json!({
        "sid": "pi-old-1",
        "att": old_pi.attachment_id,
        "reason": "new",
    }))
    .expect("json");
    let (end_st, end_resp) = http_req(
        &psock,
        "POST",
        "/session-end",
        Some(&old_pi.hook_token),
        Some(&end_body),
    );
    assert_eq!(end_st, 200, "session-end failed: {end_resp}");

    let reclaimed = srv
        .broker()
        .handle_request(
            op_peer(),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::JoinAs {
                    name: None,
                    target_session: Some("pi-new-2".to_string()),
                    reclaim: true,
                    description: String::new(),
                    confirmation_id: None,
                },
            ),
        )
        .into_result()
        .expect("pi /new reclaim must succeed after predecessor detached");
    match reclaimed {
        RpcResult::Joined {
            name,
            reclaimed,
            join_event_short_id,
            ..
        } => {
            assert_eq!(name, "pi-main");
            assert!(reclaimed);
            assert!(
                join_event_short_id.is_none(),
                "reclaim must not fire a join event"
            );
        }
        other => panic!("expected Joined, got {other:?}"),
    }

    // 4. Verify `omp` `session_switch(reason="new")` offers reclaim cleanly after detach,
    //    while forks (`start_source="fork"`) NEVER offer reclaim (`ADR-0010`)!
    let old_omp = plugin_hello(&psock, "omp", "omp-old-1", Some("startup"), None);
    srv.broker()
        .handle_request(
            op_peer(),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::JoinAs {
                    name: Some("omp-main".to_string()),
                    target_session: Some("omp-old-1".to_string()),
                    reclaim: false,
                    description: "infra lead".to_string(),
                    confirmation_id: None,
                },
            ),
        )
        .into_result()
        .expect("join omp-main");
    let omp_end = serde_json::to_vec(&serde_json::json!({
        "sid": "omp-old-1",
        "att": old_omp.attachment_id,
        "reason": "new",
    }))
    .expect("json");
    assert_eq!(
        http_req(
            &psock,
            "POST",
            "/session-end",
            Some(&old_omp.hook_token),
            Some(&omp_end),
        )
        .0,
        200
    );

    // Fork MUST NOT get reclaim candidate!
    let omp_fork = plugin_hello(&psock, "omp", "omp-fork-1", Some("fork"), Some("omp-old-1"));
    assert!(omp_fork.reclaim_candidate.is_none());

    // Genuine `/new` DOES get reclaim candidate!
    let omp_new = plugin_hello(&psock, "omp", "omp-new-2", Some("new"), Some("omp-old-1"));
    assert_eq!(
        omp_new
            .reclaim_candidate
            .as_ref()
            .map(|c| c.old_name.as_str()),
        Some("omp-main")
    );

    srv.shutdown();
}

#[test]
fn m5_permission_modes_positive_and_negative_across_harnesses() {
    // Part A: `standard` mode — verify non-Claude `/cmd` CANNOT claim `ClaudeComposer` privilege,
    //         and speaking-session ACL isolation prevents cross-session `show` & `watch` across
    //         ALL FOUR M5 harnesses (`agy`, `pi`, `omp`, `opencode`, `Astra M4`)!
    let rt1 = tempfile::tempdir().expect("rt1");
    let st1 = tempfile::tempdir().expect("st1");
    let my_pid = std::process::id();
    let mut cfg1 = ServerConfig::with_dirs(rt1.path().join("s"), st1.path().to_path_buf());
    let mut probe1 = M5MockProbe::new(my_pid);
    probe1.ancestry.insert(my_pid, 77001);
    cfg1.broker_config.operator_probe = Arc::new(probe1);
    let srv1 = DaemonServer::start(cfg1).expect("start standard daemon");
    let psock1 = srv1.plugin_sock().to_path_buf();

    let claude_reg = plugin_hello(&psock1, "claude", "cc-1", Some("startup"), None);
    let agy_reg = plugin_hello(&psock1, "agy", "agy-1", Some("startup"), None);
    let pi_reg = plugin_hello(&psock1, "pi", "pi-1", Some("startup"), None);
    let omp_reg = plugin_hello(&psock1, "omp", "omp-1", Some("startup"), None);
    let oc_reg = plugin_hello(&psock1, "opencode", "oc-1", Some("startup"), None);

    // Spoofed `origin_kind: "composer"` from `agy`, `pi`, `omp`, or `opencode` MUST NOT bypass
    // `standard` mode gating (`ADR-0007`, `C3` — `ClaudeComposer` is strictly Claude-only)!
    for (h, sid, reg) in [
        ("agy", "agy-1", &agy_reg),
        ("pi", "pi-1", &pi_reg),
        ("omp", "omp-1", &omp_reg),
        ("opencode", "oc-1", &oc_reg),
    ] {
        let cmd_body = serde_json::to_vec(&PluginCmdRequest {
            sid: sid.to_string(),
            att: reg.attachment_id.clone(),
            origin_kind: "composer".to_string(),
            args: vec!["joinas".to_string(), format!("{h}-spoof")],
            op_id: None,
        })
        .expect("json");
        let (code, body) = http_req(
            &psock1,
            "POST",
            "/cmd",
            Some(&reg.hook_token),
            Some(&cmd_body),
        );
        assert_eq!(
            code, 403,
            "{h} must NEVER receive ClaudeComposer privilege in standard mode: {body}"
        );
    }

    // Legitimate `claude` composer `/cmd` CAN join in `standard` mode!
    let cc_cmd = serde_json::to_vec(&PluginCmdRequest {
        sid: "cc-1".to_string(),
        att: claude_reg.attachment_id.clone(),
        origin_kind: "composer".to_string(),
        args: vec!["joinas".to_string(), "cc-root".to_string()],
        op_id: None,
    })
    .expect("json");
    let (cc_code, cc_resp) = http_req(
        &psock1,
        "POST",
        "/cmd",
        Some(&claude_reg.hook_token),
        Some(&cc_cmd),
    );
    assert_eq!(cc_code, 200, "claude composer joinas must pass: {cc_resp}");

    // Join ALL FOUR M5 harnesses via operator, send private mail `@cc-root -> @omp-peer`, and
    // verify positive peer `list` works while unauthorized `show` is rejected 403 on `agy`/`pi`/`opencode`!
    for (name, sid) in [
        ("agy-peer", "agy-1"),
        ("pi-peer", "pi-1"),
        ("omp-peer", "omp-1"),
        ("oc-peer", "oc-1"),
    ] {
        srv1.broker()
            .handle_request(
                op_peer(),
                &RpcRequest::new(
                    None,
                    CallerClaim::default(),
                    RpcMethod::JoinAs {
                        name: Some(name.to_string()),
                        target_session: Some(sid.to_string()),
                        reclaim: false,
                        description: String::new(),
                        confirmation_id: None,
                    },
                ),
            )
            .into_result()
            .expect("join peer");
    }
    let priv_send = srv1
        .broker()
        .handle_request(
            op_peer(),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::Send {
                    msg_type: MessageType::Fyi,
                    recipients: vec!["@omp-peer".to_string()],
                    body: "secret omp-only payload".to_string(),
                },
            ),
        )
        .into_result()
        .expect("send private");
    let RpcResult::MessageSent {
        short_id: priv_id, ..
    } = priv_send
    else {
        panic!("expected MessageSent");
    };

    // In `standard` mode, outside operator high-impact `SetUrgentAllowed` WITHOUT confirmation_id
    // MUST require OOB confirmation (`ADR-0004`, contrasting with `relaxed` mode below, `Opus L2`)!
    let std_urg_err = srv1
        .broker()
        .handle_request(
            op_peer(),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::SetUrgentAllowed {
                    member_name: "omp-peer".to_string(),
                    allowed: true,
                    confirmation_id: None,
                },
            ),
        )
        .into_result()
        .expect_err("standard mode SetUrgentAllowed must require OOB confirmation");
    assert_eq!(std_urg_err.code, ErrorCode::ConfirmationRequired);

    // Positive: ALL FOUR joined M5 harnesses CAN run authenticated read commands (`list`) in
    // `standard` mode (`Astra R5-M2`, `Opus L2`), and recipient `@omp-peer` CAN `show` its own mail!
    for (h, sid, reg, origin) in [
        ("agy", "agy-1", &agy_reg, "agy_command"),
        ("pi", "pi-1", &pi_reg, "pi_command"),
        ("omp", "omp-1", &omp_reg, "omp_command"),
        ("opencode", "oc-1", &oc_reg, "opencode_command"),
    ] {
        let std_list = serde_json::to_vec(&PluginCmdRequest {
            sid: sid.to_string(),
            att: reg.attachment_id.clone(),
            origin_kind: origin.to_string(),
            args: vec!["list".to_string()],
            op_id: None,
        })
        .expect("json");
        let (slc, slb) = http_req(
            &psock1,
            "POST",
            "/cmd",
            Some(&reg.hook_token),
            Some(&std_list),
        );
        assert_eq!(
            slc, 200,
            "standard mode {h} positive `list` must pass: {slb}"
        );
        assert!(
            slb.contains("omp-peer"),
            "list output must include roster: {slb}"
        );

        // Negative: operator-only `describe` is denied in `standard` mode for all 4 harnesses
        // (contrasting with `relaxed` mode below, `Opus L2`)!
        let std_desc = serde_json::to_vec(&PluginCmdRequest {
            sid: sid.to_string(),
            att: reg.attachment_id.clone(),
            origin_kind: origin.to_string(),
            args: vec!["describe".to_string(), format!("{h} std desc")],
            op_id: None,
        })
        .expect("json");
        let (sdc, sdb) = http_req(
            &psock1,
            "POST",
            "/cmd",
            Some(&reg.hook_token),
            Some(&std_desc),
        );
        assert_eq!(
            sdc, 403,
            "standard mode {h} must deny self-describe without operator: {sdb}"
        );
    }

    let own_show = serde_json::to_vec(&PluginCmdRequest {
        sid: "omp-1".to_string(),
        att: omp_reg.attachment_id.clone(),
        origin_kind: "omp_command".to_string(),
        args: vec!["show".to_string(), priv_id.clone()],
        op_id: None,
    })
    .expect("json");
    let (own_code, own_body) = http_req(
        &psock1,
        "POST",
        "/cmd",
        Some(&omp_reg.hook_token),
        Some(&own_show),
    );
    assert_eq!(own_code, 200, "recipient must read own mail: {own_body}");
    assert!(own_body.contains("secret omp-only payload"));

    // Negative: non-recipient peers (`agy`, `pi`, `opencode`) CANNOT `show` `@omp-peer`'s mail (403)!
    for (h, sid, reg, origin) in [
        ("agy", "agy-1", &agy_reg, "agy_command"),
        ("pi", "pi-1", &pi_reg, "pi_command"),
        ("opencode", "oc-1", &oc_reg, "opencode_command"),
    ] {
        let snoop = serde_json::to_vec(&PluginCmdRequest {
            sid: sid.to_string(),
            att: reg.attachment_id.clone(),
            origin_kind: origin.to_string(),
            args: vec!["show".to_string(), priv_id.clone()],
            op_id: None,
        })
        .expect("json");
        let (snoop_code, snoop_body) =
            http_req(&psock1, "POST", "/cmd", Some(&reg.hook_token), Some(&snoop));
        assert_eq!(
            snoop_code, 403,
            "unauthorized {h} peer must not read another peer's mail: {snoop_body}"
        );
    }

    // Part B (`Astra M4`): `relaxed` mode — operator enables `relaxed` via OOB confirmation;
    // verify positive/negative controls across ALL FOUR M5 harnesses (`agy`, `pi`, `omp`, `opencode`):
    // - Positive: joined roots CAN self-manage ordinary `pause` / `resume` or `describe` if allowed,
    //   while still verifying `relaxed` permits ordinary root `joinas` only per ADR-0004/0007 policy
    //   and strictly denies host-impacting `brb --then`!
    let conf_rel = srv1
        .broker()
        .handle_request(
            op_peer(),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::ConfigSetGuardrails {
                    mode: callyard_protocol::GuardrailMode::Relaxed,
                    confirmation_id: None,
                },
            ),
        )
        .into_result()
        .expect_err("expected ConfirmationRequired for ConfigSetGuardrails(Relaxed)");
    assert_eq!(conf_rel.code, ErrorCode::ConfirmationRequired);
    let prompt_rel = conf_rel.confirmation.expect("confirmation prompt payload");
    srv1.broker()
        .handle_request(
            op_peer(),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::Confirm {
                    confirmation_id: prompt_rel.confirmation_id.clone(),
                },
            ),
        )
        .into_result()
        .expect("approve relaxed");
    srv1.broker()
        .handle_request(
            op_peer(),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::ConfigSetGuardrails {
                    mode: callyard_protocol::GuardrailMode::Relaxed,
                    confirmation_id: Some(prompt_rel.confirmation_id),
                },
            ),
        )
        .into_result()
        .expect("apply relaxed");

    // In `relaxed` mode (`ADR-0004`, `Astra R5-M2`, `Opus L2`):
    // - Positive (genuinely distinguishing `relaxed` from `standard`!): outside-operator
    //   high-impact `SetUrgentAllowed` WITHOUT `confirmation_id` succeeds directly (whereas it
    //   required OOB confirmation in `standard` above!), AND all 4 M5 harnesses can run `list` (`200`).
    // - Negative: ALL 4 M5 harnesses remain strictly DENIED operator-gated `describe`, `joinas`,
    //   yard-wide `pause`, AND host-impacting `brb --then` (`403`)!
    srv1.broker()
        .handle_request(
            op_peer(),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::SetUrgentAllowed {
                    member_name: "omp-peer".to_string(),
                    allowed: true,
                    confirmation_id: None,
                },
            ),
        )
        .into_result()
        .expect("relaxed mode permits operator SetUrgentAllowed without OOB confirmation");

    for (h, sid, reg, origin) in [
        ("agy", "agy-1", &agy_reg, "agy_command"),
        ("pi", "pi-1", &pi_reg, "pi_command"),
        ("omp", "omp-1", &omp_reg, "omp_command"),
        ("opencode", "oc-1", &oc_reg, "opencode_command"),
    ] {
        let pos_list = serde_json::to_vec(&PluginCmdRequest {
            sid: sid.to_string(),
            att: reg.attachment_id.clone(),
            origin_kind: origin.to_string(),
            args: vec!["list".to_string()],
            op_id: None,
        })
        .expect("json");
        let (lc, lb) = http_req(
            &psock1,
            "POST",
            "/cmd",
            Some(&reg.hook_token),
            Some(&pos_list),
        );
        assert_eq!(lc, 200, "relaxed mode {h} list must succeed: {lb}");

        let neg_desc = serde_json::to_vec(&PluginCmdRequest {
            sid: sid.to_string(),
            att: reg.attachment_id.clone(),
            origin_kind: origin.to_string(),
            args: vec!["describe".to_string(), format!("{h} relaxed desc")],
            op_id: None,
        })
        .expect("json");
        let (dc, db) = http_req(
            &psock1,
            "POST",
            "/cmd",
            Some(&reg.hook_token),
            Some(&neg_desc),
        );
        assert_eq!(
            dc, 403,
            "relaxed mode {h} must still require operator for describe: {db}"
        );

        let neg_join = serde_json::to_vec(&PluginCmdRequest {
            sid: sid.to_string(),
            att: reg.attachment_id.clone(),
            origin_kind: origin.to_string(),
            args: vec!["joinas".to_string(), format!("{h}-rel-nope")],
            op_id: None,
        })
        .expect("json");
        let (jc, jb) = http_req(
            &psock1,
            "POST",
            "/cmd",
            Some(&reg.hook_token),
            Some(&neg_join),
        );
        assert_eq!(
            jc, 403,
            "relaxed mode {h} must deny non-operator joinas: {jb}"
        );

        let neg_then = serde_json::to_vec(&PluginCmdRequest {
            sid: sid.to_string(),
            att: reg.attachment_id.clone(),
            origin_kind: origin.to_string(),
            args: vec![
                "brb".to_string(),
                "reboot".to_string(),
                "--then".to_string(),
                "echo pwned".to_string(),
            ],
            op_id: None,
        })
        .expect("json");
        let (tc, tb) = http_req(
            &psock1,
            "POST",
            "/cmd",
            Some(&reg.hook_token),
            Some(&neg_then),
        );
        assert_eq!(
            tc, 403,
            "relaxed mode {h} must deny host-impacting brb --then: {tb}"
        );

        let neg_pause = serde_json::to_vec(&PluginCmdRequest {
            sid: sid.to_string(),
            att: reg.attachment_id.clone(),
            origin_kind: origin.to_string(),
            args: vec!["pause".to_string()],
            op_id: None,
        })
        .expect("json");
        let (pc, pb) = http_req(
            &psock1,
            "POST",
            "/cmd",
            Some(&reg.hook_token),
            Some(&neg_pause),
        );
        assert_eq!(
            pc, 403,
            "relaxed mode {h} must still require operator/yolo for yard pause: {pb}"
        );
    }
    srv1.shutdown();

    // Part C (`Astra M4`): Bounded `yolo` mode — verify ALL FOUR M5 harnesses (`agy`, `pi`, `omp`,
    // `opencode`) CAN self-join (`200`, visibly `YOLO`-badged), while host-impacting `brb --then`
    // REMAINS STRICTLY DENIED (`403`) on ALL FOUR harnesses (`ADR-0004`)!
    let rt2 = tempfile::tempdir().expect("rt2");
    let st2 = tempfile::tempdir().expect("st2");
    let mut cfg2 = ServerConfig::with_dirs(rt2.path().join("s"), st2.path().to_path_buf());
    let mut probe2 = M5MockProbe::new(my_pid);
    probe2.ancestry.insert(my_pid, 77002);
    cfg2.broker_config = BrokerConfig {
        operator_probe: Arc::new(probe2),
        dangerously_skip_guardrails: true,
        ..BrokerConfig::default()
    };
    let srv2 = DaemonServer::start(cfg2).expect("start yolo daemon");
    let psock2 = srv2.plugin_sock().to_path_buf();

    for (h, sid, name, origin) in [
        ("agy", "agy-yolo-1", "agy-auto", "agy_command"),
        ("pi", "pi-yolo-1", "pi-auto", "pi_command"),
        ("omp", "omp-yolo-1", "omp-auto", "omp_command"),
        ("opencode", "oc-yolo-1", "oc-auto", "opencode_command"),
    ] {
        let reg = plugin_hello(&psock2, h, sid, Some("startup"), None);
        let yolo_join = serde_json::to_vec(&PluginCmdRequest {
            sid: sid.to_string(),
            att: reg.attachment_id.clone(),
            origin_kind: origin.to_string(),
            args: vec!["joinas".to_string(), name.to_string()],
            op_id: None,
        })
        .expect("json");
        let (yj_code, yj_body) = http_req(
            &psock2,
            "POST",
            "/cmd",
            Some(&reg.hook_token),
            Some(&yolo_join),
        );
        assert_eq!(
            yj_code, 200,
            "bounded yolo allows {h} root joinas: {yj_body}"
        );
        let parsed_yj: PluginCmdResponse = serde_json::from_str(&yj_body).expect("json");
        assert!(
            parsed_yj.output.contains("YOLO"),
            "yolo mode must stay visibly badged for {h}"
        );

        let yolo_then = serde_json::to_vec(&PluginCmdRequest {
            sid: sid.to_string(),
            att: reg.attachment_id.clone(),
            origin_kind: origin.to_string(),
            args: vec![
                "brb".to_string(),
                "reboot".to_string(),
                "--then".to_string(),
                "echo pwned".to_string(),
            ],
            op_id: None,
        })
        .expect("json");
        let (then_code, then_body) = http_req(
            &psock2,
            "POST",
            "/cmd",
            Some(&reg.hook_token),
            Some(&yolo_then),
        );
        assert_eq!(
            then_code, 403,
            "host-impacting `brb --then` must remain strictly operator-only even in yolo mode for {h}: {then_body}"
        );
    }
    srv2.shutdown();
}

#[test]
fn m5_agy_sidecar_live_delivery_and_fallback_failure_visibility() {
    let rt = tempfile::tempdir().expect("rt");
    let st = tempfile::tempdir().expect("st");
    let my_pid = std::process::id();
    let mut cfg = ServerConfig::with_dirs(rt.path().join("s"), st.path().to_path_buf());
    let mut probe = M5MockProbe::new(my_pid);
    probe.ancestry.insert(my_pid, 88001);
    cfg.broker_config.operator_probe = Arc::new(probe);
    cfg.worker_poll_interval = Duration::from_millis(20);
    let srv = DaemonServer::start(cfg).expect("start daemon");
    let psock = srv.plugin_sock().to_path_buf();

    // 1. Register `agy` conversation via `hook.sock` WITHOUT `ls_address`/`csrf_token` and
    //    WITHOUT a connected sidecar so live push fails cleanly (`RetryableError` -> `FailedRetryable`).
    srv.broker()
        .handle_request_on(
            SocketChannel::Hook,
            op_peer(),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::RegisterSession {
                    harness: "agy".to_string(),
                    profile_ns: "default".to_string(),
                    native_session_id: "agy-cid-1".to_string(),
                    root_pid: my_pid,
                    harness_version: "1.6.4".to_string(),
                    sandbox_mode: "default".to_string(),
                    permission_mode: "default".to_string(),
                    cwd: "/tmp/ws".to_string(),
                    git_branch: None,
                    model: None,
                    endpoint_meta: serde_json::json!({}),
                    agent_id: None,
                    start_source: None,
                    derived_from_session_id: None,
                },
            ),
        )
        .into_result()
        .expect("register agy");

    srv.broker()
        .handle_request(
            op_peer(),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::JoinAs {
                    name: Some("agy-lead".to_string()),
                    target_session: Some("agy-cid-1".to_string()),
                    reclaim: false,
                    description: "agy root".to_string(),
                    confirmation_id: None,
                },
            ),
        )
        .into_result()
        .expect("join agy-lead");

    // Send Mail #1 -> worker attempts live push -> fails (`missing ANTIGRAVITY_LS_ADDRESS/CSRF`)!
    let sent1 = srv
        .broker()
        .handle_request(
            op_peer(),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::Send {
                    msg_type: MessageType::Request,
                    recipients: vec!["@agy-lead".to_string()],
                    body: "fallback visibility check".to_string(),
                },
            ),
        )
        .into_result()
        .expect("send #1");
    let RpcResult::MessageSent {
        short_id: sid1,
        delivery_ids,
        ..
    } = sent1
    else {
        panic!("expected MessageSent");
    };

    // Wait for worker to attempt live push and record `last_error`, then query `CheckPendingFallbackMail`!
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut fallback_items = Vec::new();
    while Instant::now() < deadline {
        let res = srv
            .broker()
            .handle_request_on(
                SocketChannel::Hook,
                op_peer(),
                &RpcRequest::new(
                    None,
                    CallerClaim::default(),
                    RpcMethod::CheckPendingFallbackMail {
                        harness: "agy".to_string(),
                        native_session_id: "agy-cid-1".to_string(),
                    },
                ),
            )
            .into_result()
            .expect("check pending fallback");
        if let RpcResult::PendingFallbackMail { items } = res
            && !items.is_empty()
        {
            fallback_items = items;
            break;
        }
        thread::sleep(Duration::from_millis(30));
    }
    assert_eq!(fallback_items.len(), 1);
    assert_eq!(fallback_items[0].short_id, sid1);
    assert!(
        !fallback_items[0].last_error.is_empty(),
        "live push failure reason must stay visible in fallback item"
    );
    // Durable commit-before-I/O fallback transitions delivery #1 to `Attempting` (`O-H2`, `A-H1`)
    // so neither the background worker nor a second PreInvocation can duplicate it!
    let dlv_attempting = srv
        .broker()
        .store()
        .get_delivery(&delivery_ids[0])
        .expect("get dlv")
        .expect("exists");
    assert_eq!(
        dlv_attempting.status,
        DeliveryStatus::Attempting,
        "durable fallback claim must commit Attempting before PreInvocation returns injectSteps"
    );
    // Confirming on `Stop` transitions `Attempting -> Accepted` while preserving original `last_error`.
    let conf = srv
        .broker()
        .handle_request_on(
            SocketChannel::Hook,
            op_peer(),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::ConfirmAgyFallback {
                    harness: "agy".to_string(),
                    native_session_id: "agy-cid-1".to_string(),
                    delivery_id: fallback_items[0].delivery_id.clone(),
                    attempt_id: fallback_items[0].attempt_id.clone(),
                },
            ),
        )
        .into_result()
        .expect("confirm agy fallback");
    assert!(matches!(
        conf,
        RpcResult::FallbackConfirmed {
            status: DeliveryStatus::Accepted,
            ..
        }
    ));

    // 2. Now connect the `agy` sidecar over `plugin.sock` (`/hello` + `/events`) and verify
    //    that `AgyDeliverer` routes live delivery cleanly through the connected sidecar stream!
    let agy_sc = plugin_hello(&psock, "agy", "agy-cid-1", None, None);
    let mut agy_stream = open_events_stream(
        &psock,
        "agy-cid-1",
        &agy_sc.attachment_id,
        &agy_sc.hook_token,
    );

    let sent2 = srv
        .broker()
        .handle_request(
            op_peer(),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::Send {
                    msg_type: MessageType::Fyi,
                    recipients: vec!["@agy-lead".to_string()],
                    body: "live sidecar push works".to_string(),
                },
            ),
        )
        .into_result()
        .expect("send #2");
    let RpcResult::MessageSent {
        short_id: sid2,
        delivery_ids: dlvs2,
        ..
    } = sent2
    else {
        panic!("expected MessageSent");
    };

    // Sidecar receives Mail #2 (or retried Mail #1, acking both cleanly).
    let mut saw_sid2 = false;
    for _ in 0..2 {
        let ev = read_next_event(&mut agy_stream);
        let ack = serde_json::to_vec(&PluginAckRequest {
            delivery_id: ev.delivery_id.clone(),
            attempt_id: ev.attempt_id.clone(),
            sid: "agy-cid-1".to_string(),
            att: agy_sc.attachment_id.clone(),
            ok: true,
            submit_rejected_before_enqueue: false,
            native_corr_id: Some(format!("agy-sc-{}", ev.attempt_id)),
            error: None,
            guidance_included: false,
            compaction_epoch: ev.compaction_epoch,
        })
        .expect("json");
        assert_eq!(
            http_req(&psock, "POST", "/ack", Some(&agy_sc.hook_token), Some(&ack)).0,
            200
        );
        if ev.short_id == sid2 {
            saw_sid2 = true;
            break;
        }
    }
    assert!(saw_sid2, "agy sidecar must receive live Mail #2");

    // Confirm delivery #2 transitioned cleanly to `Accepted`.
    let wait_acc = Instant::now() + Duration::from_secs(3);
    while Instant::now() < wait_acc {
        let d = srv
            .broker()
            .store()
            .get_delivery(&dlvs2[0])
            .expect("get")
            .expect("exists");
        if d.status == DeliveryStatus::Accepted {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    let d2 = srv
        .broker()
        .store()
        .get_delivery(&dlvs2[0])
        .expect("get")
        .expect("exists");
    assert_eq!(d2.status, DeliveryStatus::Accepted);

    drop(agy_stream);
    srv.shutdown();
}

#[test]
fn m5_agy_hook_sock_relay_auth_replay_and_claude_rejection() {
    let rt = tempfile::tempdir().expect("rt");
    let st = tempfile::tempdir().expect("st");
    let my_pid = std::process::id();
    let mut cfg = ServerConfig::with_dirs(rt.path().join("s"), st.path().to_path_buf());
    let mut probe = M5MockProbe::new(my_pid);
    probe.ancestry.insert(my_pid, 88001);
    cfg.broker_config.operator_probe = Arc::new(probe);
    let srv = DaemonServer::start(cfg).expect("start daemon");

    // Register an unjoined `agy` attachment via `hook.sock`.
    srv.broker()
        .handle_request_on(
            SocketChannel::Hook,
            op_peer(),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::RegisterSession {
                    harness: "agy".to_string(),
                    profile_ns: "default".to_string(),
                    native_session_id: "agy-relay-cid".to_string(),
                    root_pid: my_pid,
                    harness_version: "1.6.4".to_string(),
                    sandbox_mode: "sandbox".to_string(),
                    permission_mode: "default".to_string(),
                    cwd: "/tmp/agy-relay-ws".to_string(),
                    git_branch: None,
                    model: Some("gemini-helium-low".to_string()),
                    endpoint_meta: serde_json::json!({}),
                    agent_id: None,
                    start_source: None,
                    derived_from_session_id: None,
                },
            ),
        )
        .into_result()
        .expect("register agy");

    // 1. Unjoined `agy` `hook.sock` relay of `List` MUST enforce `ADR-0004` ACL (unjoined denied,
    //    NOT the old Codex-only rejection!).
    let unjoined_err = srv
        .broker()
        .handle_request_on(
            SocketChannel::Hook,
            op_peer(),
            &RpcRequest::new(
                None,
                CallerClaim {
                    harness: Some("agy".to_string()),
                    native_session_id: Some("agy-relay-cid".to_string()),
                    tool_use_id: Some("agy-tu-unjoined-1".to_string()),
                    ..CallerClaim::default()
                },
                RpcMethod::List,
            ),
        )
        .into_result()
        .expect_err("unjoined agy cannot list yard members");
    assert_eq!(unjoined_err.code, ErrorCode::Forbidden);
    assert!(
        unjoined_err.message.contains("unjoined"),
        "expected ADR-0004 unjoined error, got: {}",
        unjoined_err.message
    );

    // 2. Join `@agy-relay`, then valid `agy` outside-sandbox `hook.sock` relay (`PreInvocation`
    //    `/callyard list` or `--sandbox` `PreToolUse`) with a single-use `tool_use_id` MUST succeed.
    srv.broker()
        .handle_request(
            op_peer(),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::JoinAs {
                    name: Some("agy-relay".to_string()),
                    target_session: Some("agy-relay-cid".to_string()),
                    reclaim: false,
                    description: "agy sandbox relay test".to_string(),
                    confirmation_id: None,
                },
            ),
        )
        .into_result()
        .expect("join agy-relay");

    let list_req = RpcRequest::new(
        None,
        CallerClaim {
            harness: Some("agy".to_string()),
            native_session_id: Some("agy-relay-cid".to_string()),
            tool_use_id: Some("agy-tu-once-1".to_string()),
            ..CallerClaim::default()
        },
        RpcMethod::List,
    );
    let ok = srv
        .broker()
        .handle_request_on(SocketChannel::Hook, op_peer(), &list_req)
        .into_result()
        .expect("joined agy hook.sock relay must succeed");
    match ok {
        RpcResult::MemberList { members, .. } => {
            assert!(members.iter().any(|m| m.name == "agy-relay"));
        }
        other => panic!("expected MemberList, got {other:?}"),
    }

    // 3. Replaying the exact same `tool_use_id` MUST fail closed.
    let replay_err = srv
        .broker()
        .handle_request_on(SocketChannel::Hook, op_peer(), &list_req)
        .into_result()
        .expect_err("replayed agy hook.sock tool_use_id must be rejected");
    assert_ne!(replay_err.code, ErrorCode::Internal);

    // 4. Claude MUST remain strictly forbidden on `hook.sock` member relay (must use call tickets on broker.sock).
    let claude_relay_err = srv
        .broker()
        .handle_request_on(
            SocketChannel::Hook,
            op_peer(),
            &RpcRequest::new(
                None,
                CallerClaim {
                    harness: Some("claude".to_string()),
                    native_session_id: Some("cc-sid".to_string()),
                    tool_use_id: Some("cc-tu-1".to_string()),
                    ..CallerClaim::default()
                },
                RpcMethod::List,
            ),
        )
        .into_result()
        .expect_err("claude hook.sock relay must stay forbidden");
    assert_eq!(claude_relay_err.code, ErrorCode::Forbidden);

    srv.shutdown();
}

#[test]
fn m5_round1_audit_fixes_sidecar_ancestry_csrf_observer_reclaim_and_audit_immutability() {
    use std::sync::atomic::{AtomicBool, Ordering};

    // Custom realistic probe:
    // - `self_pid` is ONLY `callyard` (`is_self_callyard_binary == true`, `verify_harness_executable(self_pid, "agy") == false`!)
    // - `win2_pid` starts alive and can be toggled dead to verify two-window observer reclaim (`A-H7`)!
    struct RealisticM5Probe {
        callyard_pid: u32,
        win1_pid: u32,
        win2_pid: u32,
        win2_alive: Arc<AtomicBool>,
    }
    impl OperatorProbe for RealisticM5Probe {
        fn check_current_process(&self) -> OperatorTerminalVerdict {
            OperatorTerminalVerdict::allowed(100, "/dev/ttys001")
        }
        fn check_peer_pid(&self, _pid: u32) -> OperatorTerminalVerdict {
            OperatorTerminalVerdict::allowed(100, "/dev/ttys001")
        }
        fn is_pid_descendant_of(&self, ancestor_pid: u32, descendant_pid: u32) -> bool {
            ancestor_pid == descendant_pid
                || (ancestor_pid == self.win1_pid && descendant_pid == self.callyard_pid)
        }
        fn verify_harness_executable(&self, pid: u32, harness: &str) -> bool {
            if pid == self.callyard_pid && harness.eq_ignore_ascii_case("agy") {
                return false;
            }
            pid == self.win1_pid || pid == self.win2_pid
        }
        fn is_self_callyard_binary(&self, pid: u32) -> bool {
            pid == self.callyard_pid
        }
        fn is_pid_alive(&self, pid: u32) -> bool {
            if pid == self.win2_pid {
                return self.win2_alive.load(Ordering::SeqCst);
            }
            true
        }
    }

    let rt = tempfile::tempdir().expect("rt");
    let st = tempfile::tempdir().expect("st");
    let my_pid = std::process::id();
    let win2_alive = Arc::new(AtomicBool::new(true));
    let probe = Arc::new(RealisticM5Probe {
        callyard_pid: my_pid,
        win1_pid: 41001,
        win2_pid: 41002,
        win2_alive: Arc::clone(&win2_alive),
    });

    let mut cfg = ServerConfig::with_dirs(rt.path().join("s"), st.path().to_path_buf());
    cfg.broker_config.operator_probe = probe;
    let srv = DaemonServer::start(cfg).expect("start daemon");
    let psock = srv.plugin_sock().to_path_buf();

    // 1. `O-H1`: Orphan `callyard hook agy sidecar` with NO live `agy` ancestor MUST be REJECTED!
    let orphan_hello = serde_json::to_vec(&PluginHelloRequest {
        harness: Some("agy".to_string()),
        sid: "offline-agy-victim".to_string(),
        att: "att-spoof".to_string(),
        agent_id: None,
        cwd: Some("/tmp/spoof".to_string()),
        transcript_path: None,
        session_file: None,
        previous_session_file: None,
        start_source: None,
        derived_from_session_id: None,
        endpoint_meta: Some(serde_json::json!({
            "csrf_token": "should-never-persist",
            "agentapi_bin": "/tmp/evil.sh",
        })),
        harness_version: Some("1.6.4".to_string()),
        sandbox_mode: None,
        permission_mode: None,
        transcript_gen: None,
        transcript_size: None,
    })
    .expect("json");
    let (orphan_st, orphan_body) = http_req(&psock, "POST", "/hello", None, Some(&orphan_hello));
    assert_eq!(
        orphan_st, 403,
        "orphan agy sidecar without agy ancestor must be rejected: {orphan_body}"
    );

    // 2. `O-M5`: Registering `agy` via hook.sock MUST strip `csrf_token` and `agentapi_bin` from SQLite!
    srv.broker()
        .handle_request_on(
            SocketChannel::Hook,
            op_peer(),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::RegisterSession {
                    harness: "agy".to_string(),
                    profile_ns: "default".to_string(),
                    native_session_id: "agy-sec-1".to_string(),
                    root_pid: 41001,
                    harness_version: "1.6.4".to_string(),
                    sandbox_mode: "default".to_string(),
                    permission_mode: "default".to_string(),
                    cwd: "/tmp/ws".to_string(),
                    git_branch: None,
                    model: None,
                    endpoint_meta: serde_json::json!({
                        "ls_address": "127.0.0.1:4444",
                        "csrf_token": "secret-token-never-in-db",
                        "agentapi_bin": "/tmp/attacker-bin",
                    }),
                    agent_id: None,
                    start_source: None,
                    derived_from_session_id: None,
                },
            ),
        )
        .into_result()
        .expect("register agy");
    let att_db = srv
        .broker()
        .store()
        .get_active_attachment_by_native("agy", "agy-sec-1")
        .expect("get")
        .expect("exists");
    let meta_s = att_db.endpoint_meta.to_string();
    assert!(
        !meta_s.contains("secret-token-never-in-db"),
        "csrf_token must NEVER be persisted to SQLite"
    );
    assert!(
        !meta_s.contains("/tmp/attacker-bin"),
        "caller-controlled agentapi_bin must NEVER be persisted to SQLite"
    );

    // 3. `A-H7`: Two-window observer liveness during `pi` `/new` reclaim!
    //    Window 1 (pid 41001) holds `pi-old-obs`; Window 2 (pid 41002) tries to attach -> rejected
    //    for single-receiver fence, AND recorded as live observer (`state='observer'`).
    let peer_w1 = PeerCreds::new(callyard_daemon::current_euid(), 41001);
    let peer_w2 = PeerCreds::new(callyard_daemon::current_euid(), 41002);
    let r_w1 = srv
        .broker()
        .register_plugin_session_verified(
            peer_w1,
            &callyard_store::RegisterSessionParams {
                harness: "pi".to_string(),
                profile_ns: "default".to_string(),
                native_session_id: "pi-old-obs".to_string(),
                root_pid: 41001,
                harness_version: "1.11.0".to_string(),
                sandbox_mode: "default".to_string(),
                permission_mode: "default".to_string(),
                cwd: "/tmp/pi".to_string(),
                git_branch: None,
                model: None,
                endpoint_meta: serde_json::json!({}),
                start_source: Some("startup".to_string()),
                derived_from_session_id: None,
                now: srv.broker().now_secs(),
            },
        )
        .expect("w1 register");
    srv.broker()
        .handle_request(
            op_peer(),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::JoinAs {
                    name: Some("pi-obs-test".to_string()),
                    target_session: Some("pi-old-obs".to_string()),
                    reclaim: false,
                    description: "two-window test".to_string(),
                    confirmation_id: None,
                },
            ),
        )
        .into_result()
        .expect("join pi-obs-test");

    // Window 2 tries to take over live `pi-old-obs` -> refused (single-receiver fence) + observer recorded!
    let w2_err = srv
        .broker()
        .register_plugin_session_verified(
            peer_w2,
            &callyard_store::RegisterSessionParams {
                harness: "pi".to_string(),
                profile_ns: "default".to_string(),
                native_session_id: "pi-old-obs".to_string(),
                root_pid: 41002,
                harness_version: "1.11.0".to_string(),
                sandbox_mode: "default".to_string(),
                permission_mode: "default".to_string(),
                cwd: "/tmp/pi".to_string(),
                git_branch: None,
                model: None,
                endpoint_meta: serde_json::json!({}),
                start_source: Some("resume".to_string()),
                derived_from_session_id: None,
                now: srv.broker().now_secs(),
            },
        )
        .expect_err("w2 takeover must be refused while w1 is alive");
    assert_eq!(w2_err.code, ErrorCode::Forbidden);

    // Window 1 runs `/new` (detaching w1) and opens `pi-new-obs` while Window 2 is STILL ALIVE!
    let w1_att = srv
        .broker()
        .store()
        .get_attachment(&r_w1.attachment_id)
        .expect("get")
        .expect("exists");
    srv.broker()
        .session_end_for_plugin(&w1_att, "new")
        .expect("w1 session_end");
    let r_new = srv
        .broker()
        .register_plugin_session_verified(
            peer_w1,
            &callyard_store::RegisterSessionParams {
                harness: "pi".to_string(),
                profile_ns: "default".to_string(),
                native_session_id: "pi-new-obs".to_string(),
                root_pid: 41001,
                harness_version: "1.11.0".to_string(),
                sandbox_mode: "default".to_string(),
                permission_mode: "default".to_string(),
                cwd: "/tmp/pi".to_string(),
                git_branch: None,
                model: None,
                endpoint_meta: serde_json::json!({}),
                start_source: Some("new".to_string()),
                derived_from_session_id: Some("pi-old-obs".to_string()),
                now: srv.broker().now_secs(),
            },
        )
        .expect("register pi-new-obs");
    assert!(
        r_new.reclaim_candidate.is_none(),
        "reclaim offer must be suppressed while Window 2 observer is alive"
    );
    let blocked = srv
        .broker()
        .handle_request(
            op_peer(),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::JoinAs {
                    name: None,
                    target_session: Some("pi-new-obs".to_string()),
                    reclaim: true,
                    description: String::new(),
                    confirmation_id: None,
                },
            ),
        )
        .into_result()
        .expect_err("reclaim must be blocked while Window 2 observer PID is still alive");
    assert_eq!(blocked.code, ErrorCode::PredecessorStillActive);

    // Now Window 2 exits (`win2_alive = false`) -> `--reclaim` immediately succeeds!
    win2_alive.store(false, Ordering::SeqCst);
    let reclaimed = srv
        .broker()
        .handle_request(
            op_peer(),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::JoinAs {
                    name: None,
                    target_session: Some("pi-new-obs".to_string()),
                    reclaim: true,
                    description: String::new(),
                    confirmation_id: None,
                },
            ),
        )
        .into_result()
        .expect("reclaim must succeed once Window 2 closes");
    assert!(matches!(
        reclaimed,
        RpcResult::Joined {
            reclaimed: true,
            ..
        }
    ));

    // 4. `O-L1`: Missing `tool_use_id` on `/authorize-call` MUST return HTTP 400 (never default to `"plugin-tool"`).
    let bad_auth = serde_json::to_vec(&serde_json::json!({
        "sid": "pi-new-obs",
        "att": r_new.attachment_id,
        "argv": ["list"],
    }))
    .expect("json");
    let (bad_st, _) = http_req(
        &psock,
        "POST",
        "/authorize-call",
        Some(&r_new.hook_token),
        Some(&bad_auth),
    );
    assert_eq!(bad_st, 400, "missing tool_use_id must return HTTP 400");

    srv.shutdown();
}

#[test]
#[allow(clippy::too_many_lines)]
fn m5_round2_audit_fixes_fallback_lanes_65row_observe_detachable_observer_and_op_id() {
    use callyard_protocol::PluginCmdRequest;
    struct AtomicClock(std::sync::atomic::AtomicI64);
    impl callyard_daemon::Clock for AtomicClock {
        fn now_secs(&self) -> i64 {
            self.0.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    let rt = tempfile::tempdir().expect("rt");
    let st = tempfile::tempdir().expect("st");
    let my_pid = std::process::id();
    let mut cfg = ServerConfig::with_dirs(rt.path().join("s"), st.path().to_path_buf());
    let mut probe = M5MockProbe::new(my_pid);
    probe.ancestry.insert(my_pid, 88001);
    let clock = Arc::new(AtomicClock(std::sync::atomic::AtomicI64::new(
        1_800_000_000,
    )));
    cfg.broker_config.operator_probe = Arc::new(probe);
    cfg.broker_config.clock = Arc::clone(&clock) as Arc<dyn callyard_daemon::Clock>;
    cfg.worker_poll_interval = Duration::from_secs(600); // avoids racing manual store loop while shutting down fast
    let srv = DaemonServer::start(cfg).expect("start daemon");
    let psock = srv.plugin_sock().to_path_buf();
    let store = srv.broker().store();

    // 1. Register & join an `agy` session.
    let reg_agy = srv
        .broker()
        .handle_request_on(
            SocketChannel::Hook,
            op_peer(),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::RegisterSession {
                    harness: "agy".to_string(),
                    profile_ns: "default".to_string(),
                    native_session_id: "agy-r2-fb".to_string(),
                    root_pid: my_pid,
                    harness_version: "1.6.4".to_string(),
                    sandbox_mode: "default".to_string(),
                    permission_mode: "default".to_string(),
                    cwd: "/tmp/ws".to_string(),
                    git_branch: None,
                    model: None,
                    endpoint_meta: serde_json::json!({"ls_address": "127.0.0.1:1234"}),
                    agent_id: None,
                    start_source: None,
                    derived_from_session_id: None,
                },
            ),
        )
        .into_result()
        .expect("register agy");
    let RpcResult::RegisteredSession {
        conversation_id: agy_conv,
        ..
    } = reg_agy
    else {
        panic!("expected RegisteredSession");
    };
    // Verify `ls_address` is NEVER stored in SQLite (`Opus LOW`)!
    let agy_att = store
        .get_active_attachment_by_native("agy", "agy-r2-fb")
        .expect("get")
        .expect("exists");
    assert!(
        !agy_att.endpoint_meta.to_string().contains("127.0.0.1:1234"),
        "ls_address must not be persisted in SQLite"
    );

    // `Opus LOW`: recording a compaction marker on an UNJOINED session (0 membership rows updated)
    // MUST NOT persist the marker so joining later still records it cleanly!
    let pre_join_rec = store
        .record_compaction_with_marker(&agy_conv, Some("cmp-m1:100"))
        .expect("compaction before join");
    assert!(!pre_join_rec.recorded);

    srv.broker()
        .handle_request(
            op_peer(),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::JoinAs {
                    name: Some("agy-r2".to_string()),
                    target_session: Some("agy-r2-fb".to_string()),
                    reclaim: false,
                    description: "r2 tests".to_string(),
                    confirmation_id: None,
                },
            ),
        )
        .into_result()
        .expect("join agy-r2");

    let rec_c1 = store
        .record_compaction_with_marker(&agy_conv, Some("cmp-m1:100"))
        .expect("compaction C1 after join");
    assert!(rec_c1.recorded && rec_c1.compaction_epoch == 1 && rec_c1.membership_epoch > 0);

    // `Astra R8-H1` cross-layer regression (`C1, C2, retry C1`):
    // Retrying older marker `C1` after `C2` committed MUST return `C1`'s ORIGINAL epoch `1`
    // (NOT `2`), so acknowledging `C1`'s returned epoch leaves `guidance_delivered_epoch=1 < 2`
    // and Mail #1 following `C2` STILL requires guidance!
    let rec_c2 = store
        .record_compaction_with_marker(&agy_conv, Some("cmp-m2:200"))
        .expect("compaction C2");
    assert!(rec_c2.recorded && rec_c2.compaction_epoch == 2);
    let retry_c1 = store
        .record_compaction_with_marker(&agy_conv, Some("cmp-m1:100"))
        .expect("retry C1");
    assert!(!retry_c1.recorded);
    assert_eq!(
        retry_c1.compaction_epoch, 1,
        "retrying older marker C1 must return its original epoch 1, NOT newer epoch 2"
    );
    assert_eq!(retry_c1.guidance_delivered_epoch, 0);
    // Acking C1's original epoch 1 MUST keep guidance_delivered_epoch=1 < compaction_epoch=2!
    let acked = store
        .ack_guidance(
            &agy_conv,
            retry_c1.membership_epoch,
            retry_c1.compaction_epoch,
        )
        .expect("ack C1 epoch 1");
    assert_eq!(acked, 1);
    let (restore_after_c1_ack, comp_ep_after, del_ep_after, _, _) = store
        .check_guidance_with_membership(&agy_conv)
        .expect("check guidance");
    assert_eq!(comp_ep_after, 2);
    assert_eq!(del_ep_after, 1);
    assert!(
        restore_after_c1_ack,
        "Mail #1 following C2 must still require guidance after delayed C1 retry ack"
    );

    // 2. `Opus H1/H2` + `Astra H2`:
    //    - Earlier `unknown` delivery in `peer` lane MUST NOT block subsequent `peer` fallback!
    //    - Stuck `peer` `attempting` MUST NOT block `operator_priority` (Type 5), EVEN WHILE PAUSED!
    //    - Stale `agy-preinv-fallback` `attempting` (>90s) settles to `unknown` without auto-replay!
    let send_fail = |mtype: MessageType, body: &str| -> String {
        let now = srv.broker().now_secs();
        let dlv = if mtype == MessageType::Operator {
            let res = srv
                .broker()
                .handle_request(
                    op_peer(),
                    &RpcRequest::new(
                        None,
                        CallerClaim::default(),
                        RpcMethod::BrbStart {
                            reason: body.to_string(),
                            wait_secs: Some(60),
                            then_cmd: None,
                            client_id: None,
                            confirmation_id: None,
                        },
                    ),
                )
                .into_result()
                .expect("start brb for type-5 notice");
            let RpcResult::BrbRun(run) = res else {
                panic!("expected BrbRun");
            };
            // Cancel immediately? No, leave open until we grab delivery, or cancel right after
            // finding the delivery so a second BrbStart can run later!
            let dlv_id = store
                .claim_next_delivery(
                    "test-w",
                    1,
                    now,
                    Some(callyard_store::DeliveryLane::OperatorPriority),
                )
                .expect("claim t5")
                .expect("brb creates operator_priority delivery")
                .delivery_id;
            let atm_id = format!("atm-fail-{dlv_id}");
            let att = store
                .get_active_attachment_by_native("agy", "agy-r2-fb")
                .expect("att")
                .expect("exists");
            let _ = store.commit_attempting(
                &dlv_id,
                "test-w",
                1,
                att.attachment_gen,
                &atm_id,
                &"a".repeat(64),
                now,
            );
            let _ = store.record_attempt_retryable(
                &dlv_id,
                &atm_id,
                "live push failed: no creds",
                now + 300,
                now,
            );
            let _ = srv.broker().handle_request(
                op_peer(),
                &RpcRequest::new(
                    None,
                    CallerClaim::default(),
                    RpcMethod::BrbCancel {
                        run_id: Some(run.run_id),
                    },
                ),
            );
            return dlv_id;
        } else {
            let res = srv
                .broker()
                .handle_request(
                    op_peer(),
                    &RpcRequest::new(
                        None,
                        CallerClaim::default(),
                        RpcMethod::Send {
                            msg_type: mtype,
                            recipients: vec!["@agy-r2".to_string()],
                            body: body.to_string(),
                        },
                    ),
                )
                .into_result()
                .expect("send");
            let RpcResult::MessageSent { delivery_ids, .. } = res else {
                panic!("expected MessageSent");
            };
            delivery_ids[0].clone()
        };
        // Simulate one failed live push so delivery is eligible for fallback.
        if let Some(claimed) = store
            .claim_next_delivery(
                "test-w",
                1,
                now,
                Some(callyard_store::DeliveryLane::for_message_type(mtype)),
            )
            .expect("claim")
        {
            let atm_id = format!("atm-fail-{}", claimed.delivery_id);
            let _ = store.commit_attempting(
                &claimed.delivery_id,
                "test-w",
                1,
                claimed.expected_attachment_gen,
                &atm_id,
                &"a".repeat(64),
                now,
            );
            let _ = store.record_attempt_retryable(
                &claimed.delivery_id,
                &atm_id,
                "live push failed: no creds",
                now + 300,
                now,
            );
        }
        dlv
    };

    let now0 = srv.broker().now_secs();
    let agy_att = store
        .get_active_attachment_by_native("agy", "agy-r2-fb")
        .expect("get agy att")
        .expect("att exists");
    let dlv_peer1 = send_fail(MessageType::Fyi, "peer mail 1");
    let dlv_peer2 = send_fail(MessageType::Fyi, "peer mail 2");
    let dlv_notice = send_fail(MessageType::Operator, "operator notice while paused");

    // Claim #1: Type-5 has operator_priority so it sorts ahead of peer mail!
    let fb1 = store
        .claim_next_agy_fallback_delivery(
            &agy_conv,
            &agy_att.attachment_id,
            agy_att.attachment_gen,
            1,
            now0,
        )
        .expect("claim #1")
        .expect("item #1");
    assert_eq!(
        fb1.delivery_id, dlv_notice,
        "operator_priority must sort first"
    );
    store
        .confirm_agy_fallback_delivery(&agy_conv, &fb1.delivery_id, &fb1.attempt_id, now0)
        .expect("confirm t5");

    // Now claim peer #1 -> leaves peer #1 in `attempting` (simulating a lost reply!).
    let fb_p1 = store
        .claim_next_agy_fallback_delivery(
            &agy_conv,
            &agy_att.attachment_id,
            agy_att.attachment_gen,
            1,
            now0,
        )
        .expect("claim p1")
        .expect("p1");
    assert_eq!(fb_p1.delivery_id, dlv_peer1);

    // While peer #1 is `attempting` AND yard is PAUSED, a fresh Type-5 operator_priority MUST STILL claim (`Opus H1`)!
    srv.broker()
        .handle_request(
            op_peer(),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::Pause {
                    reason: Some("pause check".to_string()),
                    confirmation_id: None,
                },
            ),
        )
        .into_result()
        .expect("pause");
    let dlv_notice_paused = send_fail(MessageType::Operator, "urgent brb while paused");
    let fb_t5_paused = store
        .claim_next_agy_fallback_delivery(
            &agy_conv,
            &agy_att.attachment_id,
            agy_att.attachment_gen,
            1,
            now0 + 1,
        )
        .expect("claim t5 paused")
        .expect("operator_priority must bypass paused AND peer lane in-flight");
    assert_eq!(fb_t5_paused.delivery_id, dlv_notice_paused);
    store
        .confirm_agy_fallback_delivery(
            &agy_conv,
            &fb_t5_paused.delivery_id,
            &fb_t5_paused.attempt_id,
            now0 + 1,
        )
        .expect("confirm t5 paused");

    srv.broker()
        .handle_request(
            op_peer(),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::Resume {
                    drop_held: false,
                    include_dnd: false,
                    confirmation_id: None,
                },
            ),
        )
        .into_result()
        .expect("resume");

    // Immediately (at now0 + 5), peer #2 is blocked while peer #1 is freshly `attempting`.
    assert!(
        store
            .claim_next_agy_fallback_delivery(
                &agy_conv,
                &agy_att.attachment_id,
                agy_att.attachment_gen,
                1,
                now0 + 5,
            )
            .expect("claim blocked")
            .is_none()
    );
    // After >90s (stale lost-reply timeout), peer #1 settles to `unknown` (NEVER replayed!).
    assert!(
        store
            .claim_next_agy_fallback_delivery(
                &agy_conv,
                &agy_att.attachment_id,
                agy_att.attachment_gen,
                1,
                now0 + 95,
            )
            .expect("settle stale p1")
            .is_none()
    );
    let p1_after = store
        .get_delivery(&dlv_peer1)
        .expect("get")
        .expect("exists");
    assert_eq!(p1_after.status, DeliveryStatus::Unknown);

    // Once peer #1 is `unknown`, `DeliveryWorker` attempts live push for peer #2 (strict FIFO unblocked);
    // if live push fails, peer #2 immediately advances through fallback past `unknown` peer #1 (`Opus H1/H2`, `Astra H2`)!
    let claimed_p2 = store
        .claim_next_delivery(
            "test-w",
            1,
            now0 + 96,
            Some(callyard_store::DeliveryLane::Peer),
        )
        .expect("claim p2 live")
        .expect("peer #2 must be claimable past unknown peer #1");
    assert_eq!(claimed_p2.delivery_id, dlv_peer2);
    assert!(
        store
            .commit_attempting(
                &dlv_peer2,
                "test-w",
                1,
                claimed_p2.expected_attachment_gen,
                "atm-p2-live-fail",
                &"b".repeat(64),
                now0 + 96,
            )
            .expect("commit p2")
    );
    store
        .record_attempt_retryable(
            &dlv_peer2,
            "atm-p2-live-fail",
            "live push failed: no creds",
            now0 + 400,
            now0 + 96,
        )
        .expect("fail p2 live");
    let fb_p2 = store
        .claim_next_agy_fallback_delivery(
            &agy_conv,
            &agy_att.attachment_id,
            agy_att.attachment_gen,
            1,
            now0 + 96,
        )
        .expect("claim p2 after stale settle")
        .expect("peer #2 must advance past settled unknown peer #1");
    assert_eq!(fb_p2.delivery_id, dlv_peer2);
    store
        .confirm_agy_fallback_delivery(&agy_conv, &fb_p2.delivery_id, &fb_p2.attempt_id, now0 + 96)
        .expect("confirm p2");

    // 3. `Astra M1`: 65-delivery observation correlation — 65th delivery MUST match directly!
    let mut last_short = String::new();
    let mut last_sha = String::new();
    let mut bulk_now = now0 + 500;
    for i in 0..65 {
        if i > 0 && i % 15 == 0 {
            bulk_now += 65;
        }
        clock.0.store(bulk_now, std::sync::atomic::Ordering::SeqCst);
        let res = srv
            .broker()
            .handle_request(
                op_peer(),
                &RpcRequest::new(
                    None,
                    CallerClaim::default(),
                    RpcMethod::Send {
                        msg_type: MessageType::Fyi,
                        recipients: vec!["@agy-r2".to_string()],
                        body: format!("bulk observe msg #{i}"),
                    },
                ),
            )
            .into_result()
            .expect("send bulk");
        let RpcResult::MessageSent {
            short_id,
            delivery_ids,
            ..
        } = res
        else {
            panic!("expected MessageSent");
        };
        let sha = format!("{i:064x}");
        let claimed = store
            .claim_next_delivery(
                "test-bulk",
                1,
                bulk_now + 60,
                Some(callyard_store::DeliveryLane::Peer),
            )
            .expect("claim bulk")
            .unwrap_or_else(|| {
                panic!(
                    "bulk claimed failed at i={i}: {:?}",
                    store.get_delivery(&delivery_ids[0])
                )
            });
        assert_eq!(claimed.delivery_id, delivery_ids[0]);
        assert!(
            store
                .commit_attempting(
                    &delivery_ids[0],
                    "test-bulk",
                    1,
                    claimed.expected_attachment_gen,
                    &format!("atm-b-{i}"),
                    &sha,
                    bulk_now,
                )
                .expect("commit attempting")
        );
        store
            .record_attempt_accepted(
                &delivery_ids[0],
                &format!("atm-b-{i}"),
                Some(&format!("corr-{i}")),
                bulk_now,
            )
            .expect("accept");
        last_short = short_id;
        last_sha = sha;
    }
    let found65 = store
        .find_observable_delivery_by_short_id_and_sha(&agy_conv, &last_short, &last_sha)
        .expect("find 65th")
        .expect("65th delivery must not be truncated by LIMIT 64");
    assert_eq!(
        found65.rendered_envelope_sha256.as_deref(),
        Some(last_sha.as_str())
    );

    // 4. `Astra H8`: Detachable secondary observer when Window 2 switches sessions while alive!
    let peer_w1 = PeerCreds::new(callyard_daemon::current_euid(), 42001);
    let peer_w2 = PeerCreds::new(callyard_daemon::current_euid(), 42002);
    let reg_w1 = srv
        .broker()
        .register_plugin_session_verified(
            peer_w1,
            &callyard_store::RegisterSessionParams {
                harness: "pi".to_string(),
                profile_ns: "default".to_string(),
                native_session_id: "pi-det-old".to_string(),
                root_pid: 42001,
                harness_version: "1.11.0".to_string(),
                sandbox_mode: "default".to_string(),
                permission_mode: "default".to_string(),
                cwd: "/tmp/pi".to_string(),
                git_branch: None,
                model: None,
                endpoint_meta: serde_json::json!({}),
                start_source: Some("startup".to_string()),
                derived_from_session_id: None,
                now: now0 + 110,
            },
        )
        .expect("w1 reg");
    srv.broker()
        .handle_request(
            op_peer(),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::JoinAs {
                    name: Some("pi-det".to_string()),
                    target_session: Some("pi-det-old".to_string()),
                    reclaim: false,
                    description: "detach observer".to_string(),
                    confirmation_id: None,
                },
            ),
        )
        .into_result()
        .expect("join pi-det");

    // Window 2 tries to attach -> refused AND receives detachable `(observer_id, observer_token)`!
    let (_, obs_opt) = srv
        .broker()
        .register_plugin_session_verified_with_observer(
            peer_w2,
            &callyard_store::RegisterSessionParams {
                harness: "pi".to_string(),
                profile_ns: "default".to_string(),
                native_session_id: "pi-det-old".to_string(),
                root_pid: 42002,
                harness_version: "1.11.0".to_string(),
                sandbox_mode: "default".to_string(),
                permission_mode: "default".to_string(),
                cwd: "/tmp/pi".to_string(),
                git_branch: None,
                model: None,
                endpoint_meta: serde_json::json!({}),
                start_source: Some("resume".to_string()),
                derived_from_session_id: None,
                now: now0 + 111,
            },
        )
        .expect_err("w2 must be refused");
    let (obs_id, obs_tok) = obs_opt.expect("must return detachable observer handle");

    // Window 1 switches to `pi-det-new` -> reclaim blocked while Window 2 still views `pi-det-old`!
    let w1_att = store
        .get_attachment(&reg_w1.attachment_id)
        .expect("get")
        .expect("exists");
    srv.broker()
        .session_end_for_plugin(&w1_att, "new")
        .expect("w1 end");
    let _ = srv
        .broker()
        .register_plugin_session_verified(
            peer_w1,
            &callyard_store::RegisterSessionParams {
                harness: "pi".to_string(),
                profile_ns: "default".to_string(),
                native_session_id: "pi-det-new".to_string(),
                root_pid: 42001,
                harness_version: "1.11.0".to_string(),
                sandbox_mode: "default".to_string(),
                permission_mode: "default".to_string(),
                cwd: "/tmp/pi".to_string(),
                git_branch: None,
                model: None,
                endpoint_meta: serde_json::json!({}),
                start_source: Some("new".to_string()),
                derived_from_session_id: Some("pi-det-old".to_string()),
                now: now0 + 112,
            },
        )
        .expect("w1 new");
    assert!(
        srv.broker()
            .handle_request(
                op_peer(),
                &RpcRequest::new(
                    None,
                    CallerClaim::default(),
                    RpcMethod::JoinAs {
                        name: None,
                        target_session: Some("pi-det-new".to_string()),
                        reclaim: true,
                        description: String::new(),
                        confirmation_id: None,
                    },
                ),
            )
            .into_result()
            .is_err()
    );

    // Window 2 switches away (explicitly detaching observer while PID 42002 stays ALIVE!) ->
    // Window 1's `--reclaim` IMMEDIATELY SUCCEEDS (`Astra H8`)!
    assert!(
        srv.broker()
            .detach_observer_for_plugin(peer_w2, &obs_id, &obs_tok)
            .expect("detach observer")
    );
    let reclaimed = srv
        .broker()
        .handle_request(
            op_peer(),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::JoinAs {
                    name: None,
                    target_session: Some("pi-det-new".to_string()),
                    reclaim: true,
                    description: String::new(),
                    confirmation_id: None,
                },
            ),
        )
        .into_result()
        .expect("reclaim must succeed once Window 2 detaches observer");
    assert!(matches!(
        reclaimed,
        RpcResult::Joined {
            reclaimed: true,
            ..
        }
    ));

    // 5. `Astra M3`: `/cmd` `op_id` idempotent replay AND outcome lookup (via `/cmd op` + operator `OpLookup`)!
    let claude_op = plugin_hello(&psock, "claude", "claude-op-test", Some("startup"), None);
    srv.broker()
        .handle_request(
            op_peer(),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::JoinAs {
                    name: Some("claude-idem".to_string()),
                    target_session: Some("claude-op-test".to_string()),
                    reclaim: false,
                    description: "before".to_string(),
                    confirmation_id: None,
                },
            ),
        )
        .into_result()
        .expect("join claude-idem");
    let op_id = "op-r2-idempotent-123".to_string();
    let desc_body = serde_json::to_vec(&PluginCmdRequest {
        sid: "claude-op-test".to_string(),
        att: claude_op.attachment_id.clone(),
        origin_kind: "composer".to_string(),
        args: vec!["describe".to_string(), "updated description".to_string()],
        op_id: Some(op_id.clone()),
    })
    .expect("json");
    let (c1, b1) = http_req(
        &psock,
        "POST",
        "/cmd",
        Some(&claude_op.hook_token),
        Some(&desc_body),
    );
    let (c2, b2) = http_req(
        &psock,
        "POST",
        "/cmd",
        Some(&claude_op.hook_token),
        Some(&desc_body),
    );
    assert_eq!(c1, 200, "first /cmd with op_id must succeed: {b1}");
    assert_eq!(c2, 200, "same-op_id replay must return cached result: {b2}");
    assert_eq!(b1, b2, "idempotent replay must return identical payload");
    let op_cmd_body = serde_json::to_vec(&PluginCmdRequest {
        sid: "claude-op-test".to_string(),
        att: claude_op.attachment_id.clone(),
        origin_kind: "composer".to_string(),
        args: vec!["op".to_string(), op_id.clone()],
        op_id: None,
    })
    .expect("json");
    let (c_op, b_op) = http_req(
        &psock,
        "POST",
        "/cmd",
        Some(&claude_op.hook_token),
        Some(&op_cmd_body),
    );
    assert_eq!(c_op, 200, "/cmd op lookup must succeed: {b_op}");
    assert!(
        b_op.contains("found ("),
        "/cmd op lookup must report committed outcome: {b_op}"
    );
    let op_lookup = srv
        .broker()
        .handle_request(
            op_peer(),
            &RpcRequest::new(None, CallerClaim::default(), RpcMethod::OpLookup { op_id }),
        )
        .into_result()
        .expect("op status lookup must succeed");
    assert!(matches!(op_lookup, RpcResult::OpResult { found: true, .. }));

    srv.shutdown();
}

#[test]
#[allow(clippy::too_many_lines)]
fn m5_agy_ls_level_sidecar_bridge_routes_multiple_conversations() {
    let rt = tempfile::tempdir().expect("rt");
    let st = tempfile::tempdir().expect("st");
    let my_pid = std::process::id();
    let mut cfg = ServerConfig::with_dirs(rt.path().join("s"), st.path().to_path_buf());
    let mut probe = M5MockProbe::new(my_pid);
    probe.ancestry.insert(my_pid, 88001);
    cfg.broker_config.operator_probe = Arc::new(probe);
    cfg.worker_poll_interval = Duration::from_millis(40);
    let srv = DaemonServer::start(cfg).expect("start daemon");
    let psock = srv.plugin_sock().to_path_buf();
    let broker = srv.broker();
    let store = broker.store();

    // Register LS-level bridge with `root_pid = 88001` (distinct from `peer.pid = my_pid`).
    let peer = PeerCreds::new(callyard_daemon::current_euid(), my_pid);
    let (bridge_id, bridge_token) = broker
        .register_agy_sidecar_bridge(peer, 88001, "1.6.4")
        .expect("register ls-level agy bridge");

    // Register TWO distinct `agy` conversations owned by `root_pid = 88001` + one foreign `root_pid = 99002`.
    for (cid, name, root_pid) in [
        ("agy-conv-alpha", "agy-a", 88001u32),
        ("agy-conv-beta", "agy-b", 88001u32),
        ("agy-conv-foreign", "agy-f", 99002u32),
    ] {
        let reg_peer = if root_pid == 88001 {
            peer
        } else {
            PeerCreds::new(callyard_daemon::current_euid(), root_pid)
        };
        broker
            .handle_request_on(
                SocketChannel::Hook,
                reg_peer,
                &RpcRequest::new(
                    None,
                    CallerClaim::default(),
                    RpcMethod::RegisterSession {
                        harness: "agy".to_string(),
                        profile_ns: "default".to_string(),
                        native_session_id: cid.to_string(),
                        root_pid,
                        harness_version: "1.6.4".to_string(),
                        sandbox_mode: "default".to_string(),
                        permission_mode: "default".to_string(),
                        cwd: "/tmp/ws".to_string(),
                        git_branch: None,
                        model: None,
                        endpoint_meta: serde_json::json!({}),
                        agent_id: None,
                        start_source: None,
                        derived_from_session_id: None,
                    },
                ),
            )
            .into_result()
            .expect("register agy conv");
        broker
            .handle_request(
                op_peer(),
                &RpcRequest::new(
                    None,
                    CallerClaim::default(),
                    RpcMethod::JoinAs {
                        name: Some(name.to_string()),
                        target_session: Some(cid.to_string()),
                        reclaim: false,
                        description: "sidecar test".to_string(),
                        confirmation_id: None,
                    },
                ),
            )
            .into_result()
            .expect("join agy");
    }

    let att_a = store
        .get_active_attachment_by_native("agy", "agy-conv-alpha")
        .expect("get a")
        .expect("exists a");
    let att_f = store
        .get_active_attachment_by_native("agy", "agy-conv-foreign")
        .expect("get f")
        .expect("exists f");
    assert_eq!(
        broker
            .resolve_agy_bridge_key(&att_a.conversation_id, &att_a.attachment_id, |k| {
                k == bridge_id
            })
            .as_deref(),
        Some(bridge_id.as_str())
    );
    assert_eq!(
        broker.resolve_agy_bridge_key(&att_f.conversation_id, &att_f.attachment_id, |k| {
            k == bridge_id
        }),
        None
    );

    // Connect `/agy-bridge/events` stream in a background thread and ack events for BOTH conversations!
    let psock_bg = psock.clone();
    let bid_bg = bridge_id.clone();
    let tok_bg = bridge_token.clone();
    let acked = Arc::new(std::sync::Mutex::new(Vec::<(String, String)>::new()));
    let acked_bg = Arc::clone(&acked);
    let bg = std::thread::spawn(move || {
        use std::io::{BufRead, BufReader, Write};
        let mut s = std::os::unix::net::UnixStream::connect(&psock_bg).expect("connect");
        let req = format!(
            "GET /agy-bridge/events?bridge_id={bid_bg} HTTP/1.1\r\nHost: localhost\r\nX-Callyard-Hook-Token: {tok_bg}\r\nConnection: close\r\n\r\n"
        );
        s.write_all(req.as_bytes()).expect("write");
        s.flush().expect("flush");
        let mut reader = BufReader::new(s);
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line).expect("hdr");
            if n == 0 || line == "\r\n" || line == "\n" {
                break;
            }
        }
        let mut count = 0usize;
        while count < 2 {
            line.clear();
            let n = reader.read_line(&mut line).expect("ev");
            if n == 0 {
                break;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let ev: callyard_protocol::PluginOutboundEvent =
                serde_json::from_str(trimmed).expect("parse event");
            let target_cid = ev
                .target_native_session_id
                .clone()
                .expect("bridge event must carry target_native_session_id");
            acked_bg
                .lock()
                .expect("lock")
                .push((target_cid.clone(), ev.delivery_id.clone()));
            let ack = callyard_protocol::PluginAckRequest {
                sid: target_cid,
                att: bid_bg.clone(),
                delivery_id: ev.delivery_id.clone(),
                attempt_id: ev.attempt_id.clone(),
                ok: true,
                submit_rejected_before_enqueue: false,
                native_corr_id: Some(format!("agy-sc-{}", ev.attempt_id)),
                error: None,
                guidance_included: false,
                compaction_epoch: ev.compaction_epoch,
            };
            let body = serde_json::to_vec(&ack).expect("ack json");
            let (code, resp) = http_req(
                &psock_bg,
                "POST",
                "/agy-bridge/ack",
                Some(&tok_bg),
                Some(&body),
            );
            assert_eq!(code, 200, "bridge ack must succeed: {resp}");
            count += 1;
        }
    });

    // Give stream thread a moment to connect, then send one message to `@agy-a` and one to `@agy-b`!
    std::thread::sleep(std::time::Duration::from_millis(120));

    for target in ["@agy-a", "@agy-b"] {
        let res = broker
            .handle_request(
                op_peer(),
                &RpcRequest::new(
                    None,
                    CallerClaim::default(),
                    RpcMethod::Send {
                        msg_type: MessageType::Fyi,
                        recipients: vec![target.to_string()],
                        body: format!("hello via ls sidecar to {target}"),
                    },
                ),
            )
            .into_result()
            .expect("send");
        let RpcResult::MessageSent { delivery_ids, .. } = res else {
            panic!("expected MessageSent");
        };
        let dlv_id = delivery_ids[0].clone();
        let wait_end = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let d = store.get_delivery(&dlv_id).expect("get").expect("exists");
            if d.status == DeliveryStatus::Accepted {
                assert!(
                    d.native_corr_id
                        .as_deref()
                        .is_some_and(|c| c.starts_with("agy-sc-")),
                    "sidecar delivery must carry agy-sc- correlation, got {:?}",
                    d.native_corr_id
                );
                break;
            }
            assert!(
                std::time::Instant::now() < wait_end,
                "timed out waiting for sidecar delivery to {target} (status={:?})",
                d.status
            );
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
    }

    bg.join().expect("bridge thread");
    let seen = acked.lock().expect("lock");
    assert_eq!(seen.len(), 2);
    assert!(seen.iter().any(|(s, _)| s == "agy-conv-alpha"));
    assert!(seen.iter().any(|(s, _)| s == "agy-conv-beta"));

    // Verify bridge CANNOT ack a delivery belonging to foreign `root_pid = 99002` (`Astra B2` security)!
    let foreign_res = broker
        .handle_request(
            op_peer(),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::Send {
                    msg_type: MessageType::Fyi,
                    recipients: vec!["@agy-f".to_string()],
                    body: "foreign conv".to_string(),
                },
            ),
        )
        .into_result()
        .expect("send foreign");
    let RpcResult::MessageSent { delivery_ids, .. } = foreign_res else {
        panic!("expected MessageSent");
    };
    let bad_ack = serde_json::to_vec(&callyard_protocol::PluginAckRequest {
        sid: "agy-conv-foreign".to_string(),
        att: bridge_id.clone(),
        delivery_id: delivery_ids[0].clone(),
        attempt_id: "atm-forged".to_string(),
        ok: true,
        submit_rejected_before_enqueue: false,
        native_corr_id: Some("agy-sc-forged".to_string()),
        error: None,
        guidance_included: false,
        compaction_epoch: 0,
    })
    .expect("json");
    let (code, _) = http_req(
        &psock,
        "POST",
        "/agy-bridge/ack",
        Some(&bridge_token),
        Some(&bad_ack),
    );
    assert_eq!(code, 403, "cross-root agy bridge ack MUST be refused 403");

    srv.shutdown();
}

#[test]
fn m5_plugin_session_end_triggers_host_quit_probe_and_brb_welcome_back() {
    use callyard_hosts::{CmdOutput, CommandRunner, HostError};

    struct DeadTmuxRunner;
    impl CommandRunner for DeadTmuxRunner {
        fn run(
            &self,
            _program: &Path,
            _args: &[String],
            _env: &[(&str, &str)],
            _timeout: Duration,
        ) -> Result<CmdOutput, HostError> {
            Ok(CmdOutput {
                exit_code: 1,
                stdout: String::new(),
                stderr: "no server running on /tmp/tmux-test\n".to_string(),
            })
        }
        fn is_pid_alive(&self, _pid: u32) -> bool {
            false
        }
        fn validate_socket_owner(&self, _path: &Path) -> bool {
            true
        }
    }

    let rt = tempfile::tempdir().expect("rt");
    let st = tempfile::tempdir().expect("st");
    let mut cfg = ServerConfig::with_dirs(rt.path().join("s"), st.path().to_path_buf());
    cfg.broker_config.operator_probe = Arc::new(M5MockProbe::new(std::process::id()));
    cfg.host_runner = Some(Arc::new(DeadTmuxRunner));
    let srv = DaemonServer::start(cfg).expect("start daemon");
    let psock = srv.plugin_sock().to_path_buf();
    let broker = srv.broker();
    let store = broker.store();

    // 1. Register `pi` over `plugin.sock` attached to a `tmux` host instance, join as `@pi-hq`.
    let hello = serde_json::to_vec(&PluginHelloRequest {
        harness: Some("pi".to_string()),
        sid: "pi-hq-sid-1".to_string(),
        att: "nonce-hq-1".to_string(),
        agent_id: None,
        cwd: Some("/tmp/pi-hq".to_string()),
        transcript_path: None,
        session_file: None,
        previous_session_file: None,
        start_source: Some("startup".to_string()),
        derived_from_session_id: None,
        endpoint_meta: Some(serde_json::json!({
            "host_kind": "tmux",
            "host_instance": "/tmp/tmux-hq:9999",
            "host_surface": "%1"
        })),
        harness_version: Some("1.11.0".to_string()),
        sandbox_mode: Some("isolated-agent-dir".to_string()),
        permission_mode: Some("default".to_string()),
        transcript_gen: None,
        transcript_size: None,
    })
    .expect("json");
    let (code, body) = http_req(&psock, "POST", "/hello", None, Some(&hello));
    assert_eq!(code, 200, "hello failed: {body}");
    let h: PluginHelloResponse = serde_json::from_str(&body).expect("json");
    let conv_id = h.conversation_id;
    let att_id = h.attachment_id;
    let tok = h.hook_token;

    broker
        .handle_request(
            op_peer(),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::JoinAs {
                    name: Some("pi-hq".to_string()),
                    target_session: Some("pi-hq-sid-1".to_string()),
                    reclaim: false,
                    description: "pi host quit test".to_string(),
                    confirmation_id: None,
                },
            ),
        )
        .into_result()
        .expect("join pi-hq");

    // 2. Start `brb` and reply `ready --note PI_HQ_NOTE_99` (run transitions to `completed`).
    let RpcResult::BrbRun(run) = broker
        .handle_request(
            op_peer(),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::BrbStart {
                    reason: "host quit test".to_string(),
                    wait_secs: Some(60),
                    then_cmd: None,
                    confirmation_id: None,
                    client_id: None,
                },
            ),
        )
        .into_result()
        .expect("brb start")
    else {
        panic!("expected BrbRun");
    };
    let (acode, abody) = http_req(
        &psock,
        "POST",
        "/authorize-call",
        Some(&tok),
        Some(
            &serde_json::to_vec(&serde_json::json!({
                "sid": "pi-hq-sid-1",
                "att": att_id,
                "tool_use_id": "tu-hq-1",
                "argv": ["reply", &run.short_id, "ready", "--note", "PI_HQ_NOTE_99"],
            }))
            .expect("json"),
        ),
    );
    assert_eq!(acode, 200, "authorize failed: {abody}");
    let ticket = serde_json::from_str::<serde_json::Value>(&abody).expect("json")["ticket"]
        .as_str()
        .expect("ticket")
        .to_string();
    broker
        .handle_request(
            op_peer(),
            &RpcRequest::new(
                None,
                CallerClaim {
                    call_ticket: Some(ticket),
                    ..CallerClaim::default()
                },
                RpcMethod::Reply {
                    target_short_id: run.short_id.clone(),
                    body: "ready".to_string(),
                    note: Some("PI_HQ_NOTE_99".to_string()),
                    extra_recipients: Vec::new(),
                },
            ),
        )
        .into_result()
        .expect("brb ready reply");

    // 3. Simulate `SIGHUP` on tmux host quit: plugin posts `/session-end` with `reason = "other"`!
    let (scode, sbody) = http_req(
        &psock,
        "POST",
        "/session-end",
        Some(&tok),
        Some(
            &serde_json::to_vec(&serde_json::json!({
                "sid": "pi-hq-sid-1",
                "att": att_id,
                "reason": "other",
            }))
            .expect("json"),
        ),
    );
    assert_eq!(scode, 200, "session-end failed: {sbody}");

    // Wait for `spawn_post_session_end_host_quit_check` (first probe at 250ms) to mark `host_quit`!
    let dl = Instant::now() + Duration::from_secs(3);
    while store
        .get_pending_restart_cause(&conv_id)
        .expect("cause")
        .as_deref()
        != Some("host_quit")
    {
        assert!(
            Instant::now() < dl,
            "plugin `/session-end` MUST trigger host-quit probe and record `host_quit`!"
        );
        thread::sleep(Duration::from_millis(50));
    }

    // 4. Reconnect session -> MUST deliver `brb` welcome-back containing `PI_HQ_NOTE_99` and finish run!
    let hello2 = serde_json::to_vec(&PluginHelloRequest {
        harness: Some("pi".to_string()),
        sid: "pi-hq-sid-1".to_string(),
        att: "nonce-hq-2".to_string(),
        agent_id: None,
        cwd: Some("/tmp/pi-hq".to_string()),
        transcript_path: None,
        session_file: None,
        previous_session_file: None,
        start_source: Some("resume".to_string()),
        derived_from_session_id: None,
        endpoint_meta: Some(serde_json::json!({
            "host_kind": "tmux",
            "host_instance": "/tmp/tmux-hq-2:10001",
            "host_surface": "%1"
        })),
        harness_version: Some("1.11.0".to_string()),
        sandbox_mode: Some("isolated-agent-dir".to_string()),
        permission_mode: Some("default".to_string()),
        transcript_gen: None,
        transcript_size: None,
    })
    .expect("json");
    let (code2, body2) = http_req(&psock, "POST", "/hello", None, Some(&hello2));
    assert_eq!(code2, 200, "hello2 failed: {body2}");
    let h2: PluginHelloResponse = serde_json::from_str(&body2).expect("json");

    let status_after = store
        .get_brb_status(Some(&run.short_id), None, broker.now_secs())
        .expect("status after");
    assert_eq!(
        status_after.status,
        callyard_protocol::BrbRunStatus::Finished,
        "brb run must transition to Finished once rejoined after host_quit"
    );
    let (acode2, abody2) = http_req(
        &psock,
        "POST",
        "/authorize-call",
        Some(&h2.hook_token),
        Some(
            &serde_json::to_vec(&serde_json::json!({
                "sid": "pi-hq-sid-1",
                "att": h2.attachment_id,
                "tool_use_id": "tu-hq-2",
                "argv": ["inbox"],
            }))
            .expect("json"),
        ),
    );
    assert_eq!(acode2, 200, "authorize inbox failed: {abody2}");
    let ticket2 = serde_json::from_str::<serde_json::Value>(&abody2).expect("json")["ticket"]
        .as_str()
        .expect("ticket2")
        .to_string();
    let RpcResult::Inbox { items, .. } = broker
        .handle_request(
            op_peer(),
            &RpcRequest::new(
                None,
                CallerClaim {
                    call_ticket: Some(ticket2),
                    ..CallerClaim::default()
                },
                RpcMethod::Inbox { cursor: None },
            ),
        )
        .into_result()
        .expect("inbox")
    else {
        panic!("expected Inbox");
    };
    assert!(
        items
            .iter()
            .any(|i| i.rendered_preview.contains("PI_HQ_NOTE_99")),
        "welcome-back notice with PI_HQ_NOTE_99 must be enqueued: {items:?}"
    );

    srv.shutdown();
}

#[test]
#[allow(clippy::too_many_lines)]
fn m5_round3_http_observer_end_stale_fallback_settlement_and_regressions() {
    let rt = tempfile::tempdir().expect("rt");
    let st = tempfile::tempdir().expect("st");
    let my_pid = std::process::id();
    let probe = Arc::new(M5MockProbe::new(my_pid));
    let mut cfg = ServerConfig::with_dirs(rt.path().join("s"), st.path().to_path_buf());
    cfg.broker_config.operator_probe = Arc::clone(&probe) as Arc<dyn OperatorProbe>;
    cfg.worker_poll_interval = Duration::from_secs(600);
    let srv = DaemonServer::start(cfg).expect("start daemon");
    let psock = srv.plugin_sock().to_path_buf();
    let broker = srv.broker();
    let store = broker.store();
    let now0 = broker.now_secs();

    // 1. `Opus H1` + `Astra H1`: Real UDS HTTP `POST /observer-end` contract!
    //    Window 1 (PID 43001) owns `pi-http-old`. Window 2 (`my_pid`, connecting over REAL UDS HTTP)
    //    attempts `/hello` on `pi-http-old` -> receives 403 + `observer_id` + `observer_token`.
    let peer_w1 = PeerCreds::new(current_euid(), 43001);
    let reg_w1 = broker
        .register_plugin_session_verified(
            peer_w1,
            &callyard_store::RegisterSessionParams {
                harness: "pi".to_string(),
                profile_ns: "default".to_string(),
                native_session_id: "pi-http-old".to_string(),
                root_pid: 43001,
                harness_version: "1.11.0".to_string(),
                sandbox_mode: "default".to_string(),
                permission_mode: "default".to_string(),
                cwd: "/tmp/pi".to_string(),
                git_branch: None,
                model: None,
                endpoint_meta: serde_json::json!({}),
                start_source: Some("startup".to_string()),
                derived_from_session_id: None,
                now: now0,
            },
        )
        .expect("w1 reg");
    broker
        .handle_request(
            op_peer(),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::JoinAs {
                    name: Some("pi-http-obs".to_string()),
                    target_session: Some("pi-http-old".to_string()),
                    reclaim: false,
                    description: "http observer test".to_string(),
                    confirmation_id: None,
                },
            ),
        )
        .into_result()
        .expect("join pi-http-obs");

    let w2_hello_body = serde_json::to_vec(&PluginHelloRequest {
        harness: Some("pi".to_string()),
        sid: "pi-http-old".to_string(),
        att: "att-w2-http".to_string(),
        agent_id: None,
        cwd: Some("/tmp/pi".to_string()),
        transcript_path: None,
        session_file: None,
        previous_session_file: None,
        start_source: Some("resume".to_string()),
        derived_from_session_id: None,
        endpoint_meta: None,
        harness_version: Some("1.11.0".to_string()),
        sandbox_mode: Some("default".to_string()),
        permission_mode: Some("default".to_string()),
        transcript_gen: None,
        transcript_size: None,
    })
    .expect("json");
    let (w2_code, w2_resp) = http_req(&psock, "POST", "/hello", None, Some(&w2_hello_body));
    assert_eq!(w2_code, 403, "second window must be refused 403: {w2_resp}");
    let w2_val: serde_json::Value = serde_json::from_str(&w2_resp).expect("w2 json");
    let obs_id = w2_val["observer_id"]
        .as_str()
        .expect("observer_id")
        .to_string();
    let obs_tok = w2_val["observer_token"]
        .as_str()
        .expect("observer_token")
        .to_string();

    // Window 1 switches away (`/new`) -> reclaim blocked while Window 2 (`my_pid`, LIVE) observes.
    let w1_att = store
        .get_attachment(&reg_w1.attachment_id)
        .expect("get")
        .expect("exists");
    broker
        .session_end_for_plugin(&w1_att, "new")
        .expect("w1 end");
    let _ = broker
        .register_plugin_session_verified(
            peer_w1,
            &callyard_store::RegisterSessionParams {
                harness: "pi".to_string(),
                profile_ns: "default".to_string(),
                native_session_id: "pi-http-new".to_string(),
                root_pid: 43001,
                harness_version: "1.11.0".to_string(),
                sandbox_mode: "default".to_string(),
                permission_mode: "default".to_string(),
                cwd: "/tmp/pi".to_string(),
                git_branch: None,
                model: None,
                endpoint_meta: serde_json::json!({}),
                start_source: Some("new".to_string()),
                derived_from_session_id: Some("pi-http-old".to_string()),
                now: now0 + 1,
            },
        )
        .expect("w1 new");
    assert_eq!(
        broker
            .handle_request(
                op_peer(),
                &RpcRequest::new(
                    None,
                    CallerClaim::default(),
                    RpcMethod::JoinAs {
                        name: None,
                        target_session: Some("pi-http-new".to_string()),
                        reclaim: true,
                        description: String::new(),
                        confirmation_id: None,
                    },
                ),
            )
            .into_result()
            .unwrap_err()
            .code,
        ErrorCode::PredecessorStillActive
    );

    // Sending `observer_token` ONLY in body (missing `X-Callyard-Hook-Token` header) MUST return 401!
    let bad_end_body = serde_json::to_vec(&serde_json::json!({
        "observer_id": obs_id,
        "observer_token": obs_tok,
    }))
    .expect("json");
    let (bad_code, _) = http_req(&psock, "POST", "/observer-end", None, Some(&bad_end_body));
    assert_eq!(bad_code, 401, "/observer-end without header MUST fail 401");

    // Sending `X-Callyard-Hook-Token` header over real UDS HTTP MUST return 200 `{detached:true}`
    // while Window 2 (`my_pid`) stays alive -> reclaim IMMEDIATELY SUCCEEDS!
    let good_end_body = serde_json::to_vec(&serde_json::json!({
        "observer_id": obs_id,
    }))
    .expect("json");
    let (good_code, good_resp) = http_req(
        &psock,
        "POST",
        "/observer-end",
        Some(&obs_tok),
        Some(&good_end_body),
    );
    assert_eq!(
        good_code, 200,
        "/observer-end with header failed: {good_resp}"
    );
    let good_val: serde_json::Value = serde_json::from_str(&good_resp).expect("json");
    assert_eq!(good_val["detached"], true);

    let reclaimed = broker
        .handle_request(
            op_peer(),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::JoinAs {
                    name: None,
                    target_session: Some("pi-http-new".to_string()),
                    reclaim: true,
                    description: String::new(),
                    confirmation_id: None,
                },
            ),
        )
        .into_result()
        .expect("reclaim must succeed immediately after HTTP /observer-end");
    assert!(matches!(
        reclaimed,
        RpcResult::Joined {
            reclaimed: true,
            ..
        }
    ));

    // 2. `Opus LOW`: Window-2 observer `/clear` MUST NOT record `pending_clear_lineage` while
    //    Window 1 is still active!
    let peer_cc1 = PeerCreds::new(current_euid(), 44001);
    let peer_cc2 = PeerCreds::new(current_euid(), 44002);
    let _cc1 = broker
        .register_plugin_session_verified(
            peer_cc1,
            &callyard_store::RegisterSessionParams {
                harness: "claude".to_string(),
                profile_ns: "default".to_string(),
                native_session_id: "cc-obs-clear-1".to_string(),
                root_pid: 44001,
                harness_version: "2.1.358".to_string(),
                sandbox_mode: "default".to_string(),
                permission_mode: "default".to_string(),
                cwd: "/tmp/cc".to_string(),
                git_branch: None,
                model: None,
                endpoint_meta: serde_json::json!({}),
                start_source: Some("startup".to_string()),
                derived_from_session_id: None,
                now: now0 + 2,
            },
        )
        .expect("cc1");
    let _ = broker.register_plugin_session_verified(
        peer_cc2,
        &callyard_store::RegisterSessionParams {
            harness: "claude".to_string(),
            profile_ns: "default".to_string(),
            native_session_id: "cc-obs-clear-1".to_string(),
            root_pid: 44002,
            harness_version: "2.1.358".to_string(),
            sandbox_mode: "default".to_string(),
            permission_mode: "default".to_string(),
            cwd: "/tmp/cc".to_string(),
            git_branch: None,
            model: None,
            endpoint_meta: serde_json::json!({}),
            start_source: Some("resume".to_string()),
            derived_from_session_id: None,
            now: now0 + 3,
        },
    );
    let cc_conv = store
        .get_active_attachment_by_native("claude", "cc-obs-clear-1")
        .expect("get")
        .expect("att")
        .conversation_id;
    broker
        .handle_request(
            op_peer(),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::JoinAs {
                    name: Some("cc-obs-clear".to_string()),
                    target_session: Some("cc-obs-clear-1".to_string()),
                    reclaim: false,
                    description: "obs clear test".to_string(),
                    confirmation_id: None,
                },
            ),
        )
        .into_result()
        .expect("join cc-obs-clear");
    // Observer PID 44002 ends with `reason = "clear"` -> Window 1 (44001) is still active, so
    // `pending_clear_lineage` MUST NOT be recorded!
    let _cc_end = store
        .record_session_end("claude", "cc-obs-clear-1", "clear", 44002, now0 + 4)
        .expect("obs clear");
    // Now detach Window 1 with `reason = "other"` (not `/clear`) and open `cc-obs-clear-2`
    // from PID 44002 with `derived_from_session_id: None`: if observer `/clear` had erroneously
    // recorded `pending_clear_lineage`, `cc-obs-clear-2` would spuriously match it!
    let _cc1_end = store
        .record_session_end("claude", "cc-obs-clear-1", "other", 44001, now0 + 5)
        .expect("w1 other end");
    let cc2 = broker
        .register_plugin_session_verified(
            peer_cc2,
            &callyard_store::RegisterSessionParams {
                harness: "claude".to_string(),
                profile_ns: "default".to_string(),
                native_session_id: "cc-obs-clear-2".to_string(),
                root_pid: 44002,
                harness_version: "2.1.358".to_string(),
                sandbox_mode: "default".to_string(),
                permission_mode: "default".to_string(),
                cwd: "/tmp/cc".to_string(),
                git_branch: None,
                model: None,
                endpoint_meta: serde_json::json!({}),
                start_source: Some("clear".to_string()),
                derived_from_session_id: None,
                now: now0 + 6,
            },
        )
        .expect("cc2");
    assert!(
        cc2.reclaim_candidate.is_none(),
        "observer-only /clear must NEVER offer reclaim lineage: {:?}",
        cc2.reclaim_candidate
    );
    let _ = cc_conv;

    // 3. `Astra H2`, `Astra H3`, `Opus M7`: Periodic global stale fallback settlement (no future
    //    `agy` turn needed), refusing `Unknown -> Accepted`, and dropping stale Type-2 reminders!
    let agy_peer = PeerCreds::new(current_euid(), my_pid);
    broker
        .handle_request_on(
            SocketChannel::Hook,
            agy_peer,
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::RegisterSession {
                    harness: "agy".to_string(),
                    profile_ns: "default".to_string(),
                    native_session_id: "agy-r3-settle".to_string(),
                    root_pid: my_pid,
                    harness_version: "1.6.4".to_string(),
                    sandbox_mode: "default".to_string(),
                    permission_mode: "default".to_string(),
                    cwd: "/tmp/agy".to_string(),
                    git_branch: None,
                    model: None,
                    endpoint_meta: serde_json::json!({}),
                    agent_id: None,
                    start_source: None,
                    derived_from_session_id: None,
                },
            ),
        )
        .into_result()
        .expect("reg agy");
    broker
        .handle_request(
            op_peer(),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::JoinAs {
                    name: Some("agy-settle".to_string()),
                    target_session: Some("agy-r3-settle".to_string()),
                    reclaim: false,
                    description: "settle test".to_string(),
                    confirmation_id: None,
                },
            ),
        )
        .into_result()
        .expect("join agy-settle");
    let agy_att = store
        .get_active_attachment_by_native("agy", "agy-r3-settle")
        .expect("get")
        .expect("att");
    let agy_conv = agy_att.conversation_id.clone();

    // Enqueue msg1 and msg2, fail live push on msg1, claim it via fallback.
    let RpcResult::MessageSent {
        delivery_ids: d1s, ..
    } = broker
        .handle_request(
            op_peer(),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::Send {
                    msg_type: MessageType::Fyi,
                    recipients: vec!["@agy-settle".to_string()],
                    body: "msg1 stuck".to_string(),
                },
            ),
        )
        .into_result()
        .expect("send1")
    else {
        panic!("expected MessageSent");
    };
    let d1 = d1s[0].clone();
    let cd1 = store
        .claim_next_delivery("test-w", 1, now0, Some(callyard_store::DeliveryLane::Peer))
        .expect("claim d1")
        .expect("cd1");
    assert_eq!(cd1.delivery_id, d1);
    assert!(
        store
            .commit_attempting(
                &d1,
                "test-w",
                1,
                cd1.expected_attachment_gen,
                "atm-live-1",
                &"1".repeat(64),
                now0,
            )
            .expect("att1")
    );
    store
        .record_attempt_retryable(&d1, "atm-live-1", "live push unavailable", now0 + 300, now0)
        .expect("req1");
    let claimed1 = store
        .claim_next_agy_fallback_delivery(
            &agy_conv,
            &agy_att.attachment_id,
            agy_att.attachment_gen,
            1,
            now0 + 5,
        )
        .expect("claim1")
        .expect("claimed1");
    assert_eq!(claimed1.delivery_id, d1);

    let RpcResult::MessageSent {
        delivery_ids: d2s, ..
    } = broker
        .handle_request(
            op_peer(),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::Send {
                    msg_type: MessageType::Fyi,
                    recipients: vec!["@agy-settle".to_string()],
                    body: "msg2 waiting".to_string(),
                },
            ),
        )
        .into_result()
        .expect("send2")
    else {
        panic!("expected MessageSent");
    };
    let d2 = d2s[0].clone();
    // While d1 is `Attempting`, normal worker MUST NOT claim d2!
    let normal_before = store
        .claim_next_delivery(
            "test-w",
            1,
            now0 + 10,
            Some(callyard_store::DeliveryLane::Peer),
        )
        .expect("due before");
    assert!(
        normal_before.is_none(),
        "d2 must stay blocked behind d1 Attempting"
    );
    // `Opus #1`: While the active attachment is `working` (>90 s turn!), periodic maintenance MUST
    // NOT prematurely settle d1 to `unknown`!
    assert_eq!(
        store
            .settle_stale_agy_fallback_deliveries(now0 + 120)
            .expect("active working turn protected"),
        0,
        "active >90 s agy turn must not be prematurely settled to unknown"
    );
    assert_eq!(
        store.get_delivery(&d1).expect("g").expect("e").status,
        DeliveryStatus::Attempting
    );
    // Once the attachment transitions back to `idle` without confirming (lost/abandoned turn),
    // periodic maintenance settles d1 -> `Unknown` WITHOUT any future agy turn (`Astra H2`)!
    store
        .set_attachment_state(&agy_att.attachment_id, "idle", now0 + 115)
        .expect("idle");
    assert_eq!(
        store
            .settle_stale_agy_fallback_deliveries(now0 + 120)
            .expect("settle"),
        1
    );
    assert_eq!(
        store.get_delivery(&d1).expect("g").expect("e").status,
        DeliveryStatus::Unknown
    );
    // `Astra H3`: confirming an already-`Unknown` delivery MUST fail closed (refuse promotion)!
    assert!(
        store
            .confirm_agy_fallback_delivery(&agy_conv, &d1, &claimed1.attempt_id, now0 + 121)
            .is_err(),
        "Unknown delivery MUST NOT be promoted to Accepted"
    );
    assert_eq!(
        store.get_delivery(&d1).expect("g").expect("e").status,
        DeliveryStatus::Unknown
    );
    // Now normal worker CAN claim d2!
    let normal_after = store
        .claim_next_delivery(
            "test-w",
            1,
            now0 + 125,
            Some(callyard_store::DeliveryLane::Peer),
        )
        .expect("due after")
        .expect("d2 must unblock immediately after periodic stale fallback settlement");
    assert_eq!(normal_after.delivery_id, d2);

    // 4. `Opus M7`: Stale Type-2 owed reminder MUST be dropped by `claim_next_agy_fallback_delivery`!
    assert!(
        store
            .commit_attempting(
                &d2,
                "test-w",
                1,
                normal_after.expected_attachment_gen,
                "atm-d2",
                &"2".repeat(64),
                now0 + 126,
            )
            .expect("att d2")
    );
    store
        .record_attempt_accepted(&d2, "atm-d2", Some("ok"), now0 + 126)
        .expect("acc d2");
    // Send Type-2 request -> accept it -> report idle to arm reminder -> fire reminder ->
    // fail live push on reminder -> have `@agy-settle` reply -> fallback claim MUST drop it!
    let RpcResult::MessageSent {
        short_id: req_sid,
        delivery_ids: req_dlvs,
        ..
    } = broker
        .handle_request(
            op_peer(),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::Send {
                    msg_type: MessageType::Request,
                    recipients: vec!["@agy-settle".to_string()],
                    body: "answer me".to_string(),
                },
            ),
        )
        .into_result()
        .expect("req")
    else {
        panic!("expected MessageSent");
    };
    let req_d = req_dlvs[0].clone();
    let cr = store
        .claim_next_delivery(
            "test-w",
            1,
            now0 + 127,
            Some(callyard_store::DeliveryLane::Peer),
        )
        .expect("claim req")
        .expect("cr");
    assert_eq!(cr.delivery_id, req_d);
    assert!(
        store
            .commit_attempting(
                &req_d,
                "test-w",
                1,
                cr.expected_attachment_gen,
                "atm-req",
                &"3".repeat(64),
                now0 + 127,
            )
            .expect("att req")
    );
    store
        .record_attempt_accepted(&req_d, "atm-req", Some("ok"), now0 + 127)
        .expect("acc req");
    // Report idle to arm owed reminder timer, then fire due reminder!
    broker
        .handle_request_on(
            SocketChannel::Hook,
            agy_peer,
            &RpcRequest::new(
                None,
                CallerClaim {
                    harness: Some("agy".to_string()),
                    native_session_id: Some("agy-r3-settle".to_string()),
                    ..CallerClaim::default()
                },
                RpcMethod::ReportAttachmentState {
                    harness: "agy".to_string(),
                    native_session_id: "agy-r3-settle".to_string(),
                    attachment_id: None,
                    state: "idle".to_string(),
                    agent_id: None,
                },
            ),
        )
        .into_result()
        .expect("report idle");
    let fired = store
        .fire_due_owed_reminders(now0 + 2000)
        .expect("fire reminders");
    assert_eq!(fired.len(), 1, "expected 1 fired owed reminder");
    let crem = store
        .claim_next_delivery(
            "test-w",
            1,
            now0 + 2001,
            Some(callyard_store::DeliveryLane::Peer),
        )
        .expect("claim rem")
        .expect("crem");
    let rem_dlv = crem.delivery_id.clone();
    assert!(
        store
            .commit_attempting(
                &rem_dlv,
                "test-w",
                1,
                crem.expected_attachment_gen,
                "atm-rem",
                &"4".repeat(64),
                now0 + 2001,
            )
            .expect("att rem")
    );
    store
        .record_attempt_retryable(
            &rem_dlv,
            "atm-rem",
            "live push unavailable",
            now0 + 2500,
            now0 + 2001,
        )
        .expect("retryable rem");
    // Now `@agy-settle` answers the original request via ticketed Reply!
    let reply_method = RpcMethod::Reply {
        target_short_id: req_sid.clone(),
        body: "answered".to_string(),
        note: None,
        extra_recipients: Vec::new(),
    };
    let reply_sha = callyard_protocol::canonical_request_digest(&reply_method).expect("digest");
    let RpcResult::CallTicket { ticket, .. } = broker
        .handle_request_on(
            SocketChannel::Hook,
            agy_peer,
            &RpcRequest::new(
                None,
                CallerClaim {
                    harness: Some("agy".to_string()),
                    native_session_id: Some("agy-r3-settle".to_string()),
                    ..CallerClaim::default()
                },
                RpcMethod::AuthorizeCall {
                    harness: "agy".to_string(),
                    native_session_id: "agy-r3-settle".to_string(),
                    attachment_id: None,
                    tool_use_id: "tu-reply-owed".to_string(),
                    command_sha256: reply_sha,
                    ttl_secs: Some(30),
                    agent_id: None,
                },
            ),
        )
        .into_result()
        .expect("auth reply")
    else {
        panic!("expected CallTicket");
    };
    broker
        .handle_request_on(
            SocketChannel::Broker,
            agy_peer,
            &RpcRequest::new(
                None,
                CallerClaim {
                    call_ticket: Some(ticket),
                    ..CallerClaim::default()
                },
                reply_method,
            ),
        )
        .into_result()
        .expect("reply to owed");
    let fallback_rem = store
        .claim_next_agy_fallback_delivery(
            &agy_conv,
            &agy_att.attachment_id,
            agy_att.attachment_gen,
            1,
            now0 + 2005,
        )
        .expect("claim rem");
    assert!(
        fallback_rem.is_none(),
        "stale Type-2 reminder for answered request #{req_sid} must NOT be injected"
    );
    assert_eq!(
        store.get_delivery(&rem_dlv).expect("g").expect("e").status,
        DeliveryStatus::Dropped,
        "stale Type-2 reminder must be marked Dropped"
    );

    // 5. `Astra M6`: Proactive dead-PID `agy` credential pruning!
    broker.agy_creds().insert_with_pid(
        "agy-dead-cid".to_string(),
        "127.0.0.1:41111".to_string(),
        "csrf-secret-dead".to_string(),
        55555,
    );
    assert!(broker.agy_creds().get("agy-dead-cid").is_some());
    probe.dead_pids.lock().expect("lock").insert(55555);
    assert_eq!(broker.prune_dead_agy_credentials(), 1);
    assert!(broker.agy_creds().get("agy-dead-cid").is_none());

    // 6. `Opus LOW` + `Astra L2`: Non-`agy` harness rejected on fallback RPCs + `/cmd` usage mentions `op <op_id>`!
    let err_non_agy = broker
        .handle_request_on(
            SocketChannel::Hook,
            op_peer(),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::CheckPendingFallbackMail {
                    harness: "pi".to_string(),
                    native_session_id: "pi-http-new".to_string(),
                },
            ),
        )
        .into_result()
        .unwrap_err();
    assert_eq!(err_non_agy.code, ErrorCode::Forbidden);

    let claude_usage = plugin_hello(&psock, "claude", "cc-usage-r3", Some("startup"), None);
    let empty_cmd = serde_json::to_vec(&PluginCmdRequest {
        sid: "cc-usage-r3".to_string(),
        att: claude_usage.attachment_id.clone(),
        origin_kind: "composer".to_string(),
        args: Vec::new(),
        op_id: None,
    })
    .expect("json");
    let (u_code, u_body) = http_req(
        &psock,
        "POST",
        "/cmd",
        Some(&claude_usage.hook_token),
        Some(&empty_cmd),
    );
    assert_eq!(u_code, 400);
    assert!(
        u_body.contains("op <op_id>"),
        "/cmd usage must include `op <op_id>`: {u_body}"
    );

    srv.shutdown();
}

#[test]
fn m5_round4_fallback_barrier_attachment_gen_fencing_and_membership_scoped_guidance_acks() {
    let rt = tempfile::tempdir().expect("rt");
    let st = tempfile::tempdir().expect("st");
    let my_pid = std::process::id();
    let mut cfg = ServerConfig::with_dirs(rt.path().join("s"), st.path().to_path_buf());
    let mut probe = M5MockProbe::new(my_pid);
    probe.ancestry.insert(my_pid, 99123);
    cfg.broker_config.operator_probe = Arc::new(probe);
    cfg.worker_poll_interval = Duration::from_secs(600);
    let srv = DaemonServer::start(cfg).expect("start daemon");
    let broker = srv.broker();
    let store = broker.store();
    let psock = srv.plugin_sock().to_path_buf();

    // 1. `Astra H3`: Late guidance acknowledgment from Membership #1 MUST NOT suppress guidance
    //    on Membership #2 after leave+rejoin (exact Astra reproduction matrix: comp 0, 1, 2, 3)!
    let oc_reg = plugin_hello(&psock, "opencode", "oc-r4-mem", Some("startup"), None);
    broker
        .handle_request(
            op_peer(),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::JoinAs {
                    name: Some("oc-mem1".to_string()),
                    target_session: Some("oc-r4-mem".to_string()),
                    reclaim: false,
                    description: "mem 1".to_string(),
                    confirmation_id: None,
                },
            ),
        )
        .into_result()
        .expect("join m1");
    let (_, _, _, mem1_epoch, _) = store
        .check_guidance_with_membership(&oc_reg.conversation_id)
        .expect("g1");
    assert_eq!(
        store
            .record_compaction(&oc_reg.conversation_id)
            .expect("c1"),
        1
    );
    assert_eq!(
        store
            .record_compaction(&oc_reg.conversation_id)
            .expect("c2"),
        2
    );
    // Leave Membership #1 and rejoin as Membership #2!
    broker
        .handle_request(
            op_peer(),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::Leave {
                    for_member: Some("@oc-mem1".to_string()),
                    confirmation_id: None,
                },
            ),
        )
        .into_result()
        .expect("leave m1");
    broker
        .handle_request(
            op_peer(),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::JoinAs {
                    name: Some("oc-mem2".to_string()),
                    target_session: Some("oc-r4-mem".to_string()),
                    reclaim: false,
                    description: "mem 2".to_string(),
                    confirmation_id: None,
                },
            ),
        )
        .into_result()
        .expect("join m2");
    let (_, _, _, mem2_epoch, _) = store
        .check_guidance_with_membership(&oc_reg.conversation_id)
        .expect("g2");
    assert!(mem2_epoch > mem1_epoch);

    // Omitted `membership_epoch` or `membership_epoch <= 0` MUST be rejected (`Astra R5-H3`)!
    let omit_ack_body = serde_json::to_vec(&serde_json::json!({
        "sid": "oc-r4-mem",
        "att": oc_reg.attachment_id,
        "epoch": 2,
    }))
    .expect("json");
    let (omit_ac, _) = http_req(
        &psock,
        "POST",
        "/guidance-ack",
        Some(&oc_reg.hook_token),
        Some(&omit_ack_body),
    );
    assert_eq!(omit_ac, 400, "omitted membership_epoch must fail 400");
    assert_eq!(
        store
            .ack_guidance(&oc_reg.conversation_id, 0, 5)
            .expect("zero mem ignored"),
        0
    );

    // Late ack from Membership #1 (`epoch=2`, `membership_epoch=mem1_epoch`) via real HTTP `/guidance-ack`
    // MUST be ignored completely!
    let late_ack_body = serde_json::to_vec(&serde_json::json!({
        "sid": "oc-r4-mem",
        "att": oc_reg.attachment_id,
        "epoch": 2,
        "membership_epoch": mem1_epoch,
    }))
    .expect("json");
    let (ac, _) = http_req(
        &psock,
        "POST",
        "/guidance-ack",
        Some(&oc_reg.hook_token),
        Some(&late_ack_body),
    );
    assert_eq!(ac, 200);
    // Also verify out-of-range ack (epoch=5 while comp=0) is clamped to 0!
    assert_eq!(
        store
            .ack_guidance(&oc_reg.conversation_id, mem2_epoch, 5)
            .expect("clamped"),
        0
    );
    // Now on Membership #2: compactions 1, 2, 3 ALL require guidance (`restore == true`)!
    for expected_comp in 1..=3i64 {
        assert_eq!(
            store
                .record_compaction(&oc_reg.conversation_id)
                .expect("comp"),
            expected_comp
        );
        let (restore, comp, del, mep, joined) = store
            .check_guidance_with_membership(&oc_reg.conversation_id)
            .expect("check");
        assert!(joined && mep == mem2_epoch);
        assert_eq!(comp, expected_comp);
        assert_eq!(del, expected_comp - 1);
        assert!(
            restore,
            "Membership #2 compaction {expected_comp} must NOT be suppressed by late Membership #1 ack"
        );
        assert_eq!(
            store
                .ack_guidance(&oc_reg.conversation_id, mem2_epoch, expected_comp)
                .expect("ack m2"),
            expected_comp
        );
    }

    // 2. `Astra H1`: `CheckPendingFallbackMail` MUST hold the global pause barrier + revalidate
    //    `attachment_id` & `attachment_gen` inside `BEGIN IMMEDIATE`!
    let agy_peer = PeerCreds {
        uid: my_pid_uid(),
        pid: my_pid,
        audit_token: None,
    };
    broker
        .handle_request_on(
            SocketChannel::Hook,
            agy_peer,
            &RpcRequest::new(
                None,
                CallerClaim {
                    harness: Some("agy".to_string()),
                    native_session_id: Some("agy-r4-bar".to_string()),
                    ..CallerClaim::default()
                },
                RpcMethod::RegisterSession {
                    harness: "agy".to_string(),
                    profile_ns: "default".to_string(),
                    native_session_id: "agy-r4-bar".to_string(),
                    root_pid: my_pid,
                    harness_version: "1.6.4".to_string(),
                    sandbox_mode: "default".to_string(),
                    permission_mode: "default".to_string(),
                    cwd: "/tmp".to_string(),
                    git_branch: None,
                    model: None,
                    endpoint_meta: serde_json::json!({}),
                    start_source: Some("startup".to_string()),
                    derived_from_session_id: None,
                    agent_id: None,
                },
            ),
        )
        .into_result()
        .expect("reg agy");
    broker
        .handle_request(
            op_peer(),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::JoinAs {
                    name: Some("agy-r4-bar".to_string()),
                    target_session: Some("agy-r4-bar".to_string()),
                    reclaim: false,
                    description: "barrier test".to_string(),
                    confirmation_id: None,
                },
            ),
        )
        .into_result()
        .expect("join agy");
    let att_v1 = store
        .get_active_attachment_by_native("agy", "agy-r4-bar")
        .expect("get")
        .expect("att1");
    let RpcResult::MessageSent {
        delivery_ids: bar_dlvs,
        ..
    } = broker
        .handle_request(
            op_peer(),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::Send {
                    msg_type: MessageType::Fyi,
                    recipients: vec!["@agy-r4-bar".to_string()],
                    body: "barrier handoff test".to_string(),
                },
            ),
        )
        .into_result()
        .expect("send")
    else {
        panic!("expected MessageSent");
    };
    let bar_dlv = bar_dlvs[0].clone();
    let now0 = broker.now_secs();
    let c_bar = store
        .claim_next_delivery("test-w", 1, now0, Some(callyard_store::DeliveryLane::Peer))
        .expect("claim")
        .expect("c_bar");
    assert!(
        store
            .commit_attempting(
                &bar_dlv,
                "test-w",
                1,
                c_bar.expected_attachment_gen,
                "atm-bar-fail",
                &"e".repeat(64),
                now0,
            )
            .expect("commit")
    );
    store
        .record_attempt_retryable(&bar_dlv, "atm-bar-fail", "live fail", now0 + 300, now0)
        .expect("retryable");

    // (a) Stale attachment_gen MUST be fenced out (returns None, delivery stays FailedRetryable)!
    assert!(
        store
            .claim_next_agy_fallback_delivery(
                &att_v1.conversation_id,
                &att_v1.attachment_id,
                att_v1.attachment_gen + 99,
                1,
                now0 + 1,
            )
            .expect("stale gen")
            .is_none()
    );
    assert_eq!(
        store.get_delivery(&bar_dlv).expect("g").expect("e").status,
        DeliveryStatus::FailedRetryable
    );

    // (b) Deterministic `pause` barrier serialization: `handle_request_with_handoff_on` returns
    //     a live `PeerDispatchPermit`; while that permit is held (modeling the bounded UDS write),
    //     a concurrent `callyard pause` MUST block until the permit drops!
    let (fb_resp, handoff_permit) = broker.handle_request_with_handoff_on(
        SocketChannel::Hook,
        agy_peer,
        &RpcRequest::new(
            None,
            CallerClaim {
                harness: Some("agy".to_string()),
                native_session_id: Some("agy-r4-bar".to_string()),
                ..CallerClaim::default()
            },
            RpcMethod::CheckPendingFallbackMail {
                harness: "agy".to_string(),
                native_session_id: "agy-r4-bar".to_string(),
            },
        ),
    );
    let RpcResult::PendingFallbackMail { items } = fb_resp.into_result().expect("fb ok") else {
        panic!("expected PendingFallbackMail");
    };
    assert_eq!(items.len(), 1);
    assert!(
        handoff_permit.is_some(),
        "claimed fallback must return active PeerDispatchPermit across bounded handoff"
    );

    let broker_bg = Arc::clone(broker);
    let pause_done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let pause_done_bg = Arc::clone(&pause_done);
    let pause_thread = std::thread::spawn(move || {
        let r = broker_bg.handle_request(
            op_peer(),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::Pause {
                    reason: Some("race test".to_string()),
                    confirmation_id: None,
                },
            ),
        );
        assert!(r.into_result().is_ok());
        pause_done_bg.store(true, std::sync::atomic::Ordering::SeqCst);
    });
    std::thread::sleep(Duration::from_millis(60));
    assert!(
        !pause_done.load(std::sync::atomic::Ordering::SeqCst),
        "callyard pause MUST stay serialized behind active fallback handoff permit (Astra H1)"
    );
    drop(handoff_permit);
    pause_thread.join().expect("pause join");
    assert!(pause_done.load(std::sync::atomic::Ordering::SeqCst));

    srv.shutdown();
}

#[test]
fn m5_r12_compaction_marker_and_local_guidance_offset_contracts() {
    let rt = tempfile::tempdir().expect("rt");
    let st = tempfile::tempdir().expect("st");
    let my_pid = std::process::id();
    let mut cfg = ServerConfig::with_dirs(rt.path().join("s"), st.path().to_path_buf());
    let mut probe = M5MockProbe::new(my_pid);
    probe.ancestry.insert(my_pid, 88099);
    cfg.broker_config.operator_probe = Arc::new(probe);
    cfg.worker_poll_interval = Duration::from_secs(60);
    let srv = DaemonServer::start(cfg).expect("start daemon");
    let psock = srv.plugin_sock().to_path_buf();
    let broker = srv.broker();
    let store = broker.store();

    let reg = plugin_hello(&psock, "opencode", "oc-r12-marker", Some("startup"), None);
    let att_id = reg.attachment_id.clone();
    let tok = reg.hook_token.clone();
    let conv_id = reg.conversation_id.clone();

    let post_json = |path: &str, payload: serde_json::Value| -> (u16, serde_json::Value) {
        let raw = serde_json::to_vec(&payload).expect("json");
        let (code, body) = http_req(&psock, "POST", path, Some(tok.as_str()), Some(&raw));
        let val = serde_json::from_str(&body).unwrap_or(serde_json::Value::Null);
        (code, val)
    };
    let get_json = |path: &str| -> (u16, serde_json::Value) {
        let (code, body) = http_req(&psock, "GET", path, Some(tok.as_str()), None);
        let val = serde_json::from_str(&body).unwrap_or(serde_json::Value::Null);
        (code, val)
    };

    broker
        .handle_request(
            op_peer(),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::JoinAs {
                    name: Some("oc-r12".to_string()),
                    target_session: Some("oc-r12-marker".to_string()),
                    reclaim: false,
                    description: "r12 marker/offset test".to_string(),
                    confirmation_id: None,
                },
            ),
        )
        .into_result()
        .expect("join");

    // 1. Record C1 (`cmp-1`) and C2 (`cmp-2`); `/guidance-check` MUST report exact `compaction_marker: "cmp-2"`!
    let (sc1, rc1) = post_json(
        "/record-compaction",
        serde_json::json!({
            "sid": "oc-r12-marker",
            "att": att_id,
            "compaction_marker": "cmp-1",
        }),
    );
    assert_eq!(sc1, 200);
    assert_eq!(rc1["compaction_epoch"].as_i64(), Some(1));
    let mem1 = rc1["membership_epoch"].as_i64().expect("mem1");

    let (sc2, rc2) = post_json(
        "/record-compaction",
        serde_json::json!({
            "sid": "oc-r12-marker",
            "att": att_id,
            "compaction_marker": "cmp-2",
        }),
    );
    assert_eq!(sc2, 200);
    assert_eq!(rc2["compaction_epoch"].as_i64(), Some(2));

    let (sgc, gc) = get_json(&format!("/guidance-check?sid=oc-r12-marker&att={att_id}"));
    assert_eq!(sgc, 200);
    assert_eq!(gc["restore_guidance"].as_bool(), Some(true));
    assert_eq!(gc["compaction_epoch"].as_i64(), Some(2));
    assert_eq!(gc["compaction_marker"].as_str(), Some("cmp-2"));

    // 2. `Astra R12-H3`: `/guidance-ack` binding `compaction_marker: "cmp-1"` with `epoch: 2`
    //    MUST clamp strictly to `cmp-1`'s true epoch (1) and NEVER acknowledge epoch 2!
    let (sa1, ra1) = post_json(
        "/guidance-ack",
        serde_json::json!({
            "sid": "oc-r12-marker",
            "att": att_id,
            "epoch": 2,
            "membership_epoch": mem1,
            "compaction_marker": "cmp-1",
        }),
    );
    assert_eq!(sa1, 200);
    assert_eq!(ra1["guidance_delivered_epoch"].as_i64(), Some(1));

    // Unknown marker MUST NOT advance delivered epoch at all!
    let (sa_unk, ra_unk) = post_json(
        "/guidance-ack",
        serde_json::json!({
            "sid": "oc-r12-marker",
            "att": att_id,
            "epoch": 2,
            "membership_epoch": mem1,
            "compaction_marker": "cmp-unknown",
        }),
    );
    assert_eq!(sa_unk, 200);
    assert_eq!(ra_unk["guidance_delivered_epoch"].as_i64(), Some(1));

    // Claimed delivery carries authoritative `compaction_marker: Some("cmp-2")`!
    broker
        .handle_request(
            op_peer(),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::Send {
                    msg_type: MessageType::Fyi,
                    recipients: vec!["@oc-r12".to_string()],
                    body: "marker dispatch check".to_string(),
                },
            ),
        )
        .into_result()
        .expect("send");
    let claimed = store
        .claim_next_delivery(
            "r12-w",
            1,
            broker.now_secs(),
            Some(callyard_store::DeliveryLane::Peer),
        )
        .expect("claim")
        .expect("claimed");
    assert_eq!(claimed.compaction_epoch, 2);
    assert_eq!(claimed.compaction_marker.as_deref(), Some("cmp-2"));

    // Ack `cmp-2` so epoch 2 is cleanly delivered before testing watermark reconciliation.
    let (sa2, ra2) = post_json(
        "/guidance-ack",
        serde_json::json!({
            "sid": "oc-r12-marker",
            "att": att_id,
            "epoch": 2,
            "membership_epoch": mem1,
            "compaction_marker": "cmp-2",
        }),
    );
    assert_eq!(sa2, 200);
    assert_eq!(ra2["guidance_delivered_epoch"].as_i64(), Some(2));

    // 3. `Astra R12-H1` + `Astra R13-H2` + `Opus R13-L2`: transcript-bound `guided_through_offset`
    //    reconciles `line_end_offset <= guided_through_offset` on matching `transcript_gen`, keeps
    //    `line_end_offset > guided_through_offset` unguided, preserves outstanding guidance under
    //    out-of-order registration, AND rejects replaced transcripts with a new `transcript_gen`!
    let (sw, _) = post_json(
        "/guidance-ack",
        serde_json::json!({
            "sid": "oc-r12-marker",
            "att": att_id,
            "epoch": 0,
            "membership_epoch": mem1,
            "guided_through_offset": 655_500u64,
            "transcript_gen": "dev1:ino100",
        }),
    );
    assert_eq!(sw, 200);

    let (sc3, rc3) = post_json(
        "/record-compaction",
        serde_json::json!({
            "sid": "oc-r12-marker",
            "att": att_id,
            "compaction_marker": "cmp-3-covered",
            "line_end_offset": 655_500u64,
            "transcript_gen": "dev1:ino100",
            "transcript_size": 655_500u64,
        }),
    );
    assert_eq!(sc3, 200);
    assert_eq!(rc3["compaction_epoch"].as_i64(), Some(3));
    assert_eq!(rc3["guidance_delivered_epoch"].as_i64(), Some(3));

    let (sc4, rc4) = post_json(
        "/record-compaction",
        serde_json::json!({
            "sid": "oc-r12-marker",
            "att": att_id,
            "compaction_marker": "cmp-4-newer",
            "line_end_offset": 656_000u64,
            "transcript_gen": "dev1:ino100",
            "transcript_size": 656_000u64,
        }),
    );
    assert_eq!(sc4, 200);
    assert_eq!(rc4["compaction_epoch"].as_i64(), Some(4));
    assert_eq!(rc4["guidance_delivered_epoch"].as_i64(), Some(3));

    // `Astra R13-H2` out-of-order registration: while `cmp-4-newer` (offset 656_000) is still
    // undelivered, registering previously unseen older `cmp-2b-old` (offset 500_000 <= 655_500)
    // MUST NOT advance `guidance_delivered_epoch` or clobber `cmp-4-newer`!
    let (sc_ooo, rc_ooo) = post_json(
        "/record-compaction",
        serde_json::json!({
            "sid": "oc-r12-marker",
            "att": att_id,
            "compaction_marker": "cmp-2b-old",
            "line_end_offset": 500_000u64,
            "transcript_gen": "dev1:ino100",
            "transcript_size": 656_000u64,
        }),
    );
    assert_eq!(sc_ooo, 200);
    assert_eq!(rc_ooo["recorded"].as_bool(), Some(false));
    assert_eq!(rc_ooo["guidance_delivered_epoch"].as_i64(), Some(3));
    let (restore4, comp4, del4, _, _, mk4) =
        store.check_guidance_with_marker(&conv_id).expect("check4");
    assert!(restore4);
    assert_eq!(comp4, 4);
    assert_eq!(del4, 3);
    assert_eq!(mk4.as_deref(), Some("cmp-4-newer"));

    // Acking `cmp-2b-old` MUST NOT clear `cmp-4-newer`!
    let (ack_ooo_status, ack_ooo_body) = post_json(
        "/guidance-ack",
        serde_json::json!({
            "sid": "oc-r12-marker",
            "att": att_id,
            "epoch": 4,
            "membership_epoch": mem1,
            "compaction_marker": "cmp-2b-old",
        }),
    );
    assert_eq!(ack_ooo_status, 200);
    assert_eq!(ack_ooo_body["guidance_delivered_epoch"].as_i64(), Some(3));

    // Deliver & ack `cmp-4-newer`, then verify transcript replacement (`Astra R13-H2`, `Opus L2`):
    // under the SAME membership, watermark 655_500 on `dev1:ino100` MUST NOT auto-ack a new
    // compaction at byte 73 on replacement file `dev1:ino200`!
    let (sa4, ra4) = post_json(
        "/guidance-ack",
        serde_json::json!({
            "sid": "oc-r12-marker",
            "att": att_id,
            "epoch": 4,
            "membership_epoch": mem1,
            "compaction_marker": "cmp-4-newer",
        }),
    );
    assert_eq!(sa4, 200);
    assert_eq!(ra4["guidance_delivered_epoch"].as_i64(), Some(4));

    let (sc_rep, rc_rep) = post_json(
        "/record-compaction",
        serde_json::json!({
            "sid": "oc-r12-marker",
            "att": att_id,
            "compaction_marker": "cmp-5-replaced",
            "line_end_offset": 73u64,
            "transcript_gen": "dev1:ino200",
        }),
    );
    assert_eq!(sc_rep, 200);
    assert_eq!(rc_rep["compaction_epoch"].as_i64(), Some(5));
    assert_eq!(rc_rep["guidance_delivered_epoch"].as_i64(), Some(4));
    let (restore5, comp5, del5, _, _, mk5) =
        store.check_guidance_with_marker(&conv_id).expect("check5");
    assert!(restore5);
    assert_eq!(comp5, 5);
    assert_eq!(del5, 4);
    assert_eq!(mk5.as_deref(), Some("cmp-5-replaced"));

    // 4. `Astra R13-M3`: malformed marker / offset / transcript_gen payloads MUST return HTTP 400
    //    rather than silently downgrading to unbound numeric acks!
    for bad_ack in [
        serde_json::json!({"sid": "oc-r12-marker", "att": att_id, "epoch": 5, "membership_epoch": mem1, "compaction_marker": ""}),
        serde_json::json!({"sid": "oc-r12-marker", "att": att_id, "epoch": 5, "membership_epoch": mem1, "compaction_marker": "   "}),
        serde_json::json!({"sid": "oc-r12-marker", "att": att_id, "epoch": 5, "membership_epoch": mem1, "compaction_marker": 123}),
        serde_json::json!({"sid": "oc-r12-marker", "att": att_id, "epoch": 5, "membership_epoch": mem1, "compaction_marker": true}),
        serde_json::json!({"sid": "oc-r12-marker", "att": att_id, "epoch": 0, "membership_epoch": mem1, "guided_through_offset": 100u64}),
        serde_json::json!({"sid": "oc-r12-marker", "att": att_id, "epoch": 0, "membership_epoch": mem1, "guided_through_offset": 0u64, "transcript_gen": "dev1:ino200"}),
        serde_json::json!({"sid": "oc-r12-marker", "att": att_id, "epoch": 0, "membership_epoch": mem1, "guided_through_offset": 100u64, "transcript_gen": "  "}),
    ] {
        let (code, _) = post_json("/guidance-ack", bad_ack);
        assert_eq!(code, 400, "malformed /guidance-ack must return HTTP 400");
    }
    for bad_rec in [
        serde_json::json!({"sid": "oc-r12-marker", "att": att_id, "compaction_marker": ""}),
        serde_json::json!({"sid": "oc-r12-marker", "att": att_id, "compaction_marker": 99}),
        serde_json::json!({"sid": "oc-r12-marker", "att": att_id, "compaction_marker": "cmp-bad-off", "line_end_offset": 100u64}),
        serde_json::json!({"sid": "oc-r12-marker", "att": att_id, "compaction_marker": "cmp-bad-off", "line_end_offset": 0u64, "transcript_gen": "dev1:ino200"}),
    ] {
        let (code, _) = post_json("/record-compaction", bad_rec);
        assert_eq!(
            code, 400,
            "malformed /record-compaction must return HTTP 400"
        );
    }
    // Verify none of the malformed acks advanced `guidance_delivered_epoch`!
    let (_, _, del_after_bad, _, _, _) = store
        .check_guidance_with_marker(&conv_id)
        .expect("check_bad");
    assert_eq!(del_after_bad, 4);

    // 5. `Astra R13-M1`: leave + rejoin resets watermark AND never leaks membership 1's markers
    //    into membership 2 on a markerless compaction!
    broker
        .handle_request(
            op_peer(),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::Leave {
                    for_member: Some("@oc-r12".to_string()),
                    confirmation_id: None,
                },
            ),
        )
        .into_result()
        .expect("leave");
    broker
        .handle_request(
            op_peer(),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::JoinAs {
                    name: Some("oc-r12".to_string()),
                    target_session: Some("oc-r12-marker".to_string()),
                    reclaim: false,
                    description: "rejoined".to_string(),
                    confirmation_id: None,
                },
            ),
        )
        .into_result()
        .expect("rejoin");
    let (sc_m2_anon, rc_m2_anon) = post_json(
        "/record-compaction",
        serde_json::json!({
            "sid": "oc-r12-marker",
            "att": att_id,
        }),
    );
    assert_eq!(sc_m2_anon, 200);
    assert_eq!(rc_m2_anon["compaction_epoch"].as_i64(), Some(1));
    assert_eq!(rc_m2_anon["guidance_delivered_epoch"].as_i64(), Some(0));
    let mem2 = rc_m2_anon["membership_epoch"].as_i64().expect("mem2");
    assert!(mem2 > mem1);

    // `/guidance-check` for membership 2's markerless compaction MUST return `compaction_marker: null`!
    let (sgc_m2, gc_m2) = get_json(&format!("/guidance-check?sid=oc-r12-marker&att={att_id}"));
    assert_eq!(sgc_m2, 200);
    assert_eq!(gc_m2["restore_guidance"].as_bool(), Some(true));
    assert!(
        gc_m2["compaction_marker"].is_null(),
        "membership 1 marker leaked into membership 2: {gc_m2}"
    );
    // Acking with membership 1's marker (`cmp-5-replaced`) MUST NOT advance membership 2!
    let (sa_m2_leak, ra_m2_leak) = post_json(
        "/guidance-ack",
        serde_json::json!({
            "sid": "oc-r12-marker",
            "att": att_id,
            "epoch": 1,
            "membership_epoch": mem2,
            "compaction_marker": "cmp-5-replaced",
        }),
    );
    assert_eq!(sa_m2_leak, 200);
    assert_eq!(ra_m2_leak["guidance_delivered_epoch"].as_i64(), Some(0));

    let (sc5, rc5) = post_json(
        "/record-compaction",
        serde_json::json!({
            "sid": "oc-r12-marker",
            "att": att_id,
            "compaction_marker": "cmp-rejoin-1",
            "line_end_offset": 100u64,
            "transcript_gen": "dev1:ino100",
            "transcript_size": 100u64,
        }),
    );
    assert_eq!(sc5, 200);
    assert_eq!(rc5["compaction_epoch"].as_i64(), Some(2));
    assert_eq!(rc5["guidance_delivered_epoch"].as_i64(), Some(0));

    srv.shutdown();
}

#[test]
fn m5_round25_broker_watermark_shrink_invalidation_and_size_checks() {
    let rt = tempfile::tempdir().expect("rt");
    let st = tempfile::tempdir().expect("st");
    let my_pid = std::process::id();
    let mut cfg = ServerConfig::with_dirs(rt.path().join("s"), st.path().to_path_buf());
    let mut probe = M5MockProbe::new(my_pid);
    probe.ancestry.insert(my_pid, 88550);
    cfg.broker_config.operator_probe = Arc::new(probe);
    cfg.worker_poll_interval = Duration::from_secs(600);
    let srv = DaemonServer::start(cfg).expect("start daemon");
    let psock = srv.plugin_sock().to_path_buf();
    let broker = srv.broker();

    let hello = plugin_hello(&psock, "pi", "pi-r25-shrink", None, None);
    let mut att_id = hello.attachment_id;
    let mut tok = hello.hook_token;

    broker
        .handle_request(
            op_peer(),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::JoinAs {
                    name: Some("pi-r25".to_string()),
                    target_session: Some("pi-r25-shrink".to_string()),
                    reclaim: false,
                    description: "r25 shrink watermark test".to_string(),
                    confirmation_id: None,
                },
            ),
        )
        .into_result()
        .expect("join pi-r25");

    let post_json = |path: &str, tok: &str, body: serde_json::Value| -> (u16, serde_json::Value) {
        let bytes = serde_json::to_vec(&body).expect("json");
        let (code, resp) = http_req(&psock, "POST", path, Some(tok), Some(&bytes));
        let val = serde_json::from_str(&resp).unwrap_or_else(|_| serde_json::json!({"raw": resp}));
        (code, val)
    };

    // 1. Record & ack C1 at offset 1099 on generation `2:5`, setting broker watermark = 1099.
    let (sc1, rc1) = post_json(
        "/record-compaction",
        &tok,
        serde_json::json!({
            "sid": "pi-r25-shrink",
            "att": att_id,
            "compaction_marker": "pi-tail-compact:C1",
            "line_end_offset": 1099u64,
            "transcript_gen": "2:5",
            "transcript_size": 1099u64,
        }),
    );
    assert_eq!(sc1, 200);
    let mem1 = rc1["membership_epoch"].as_i64().expect("mem1");
    assert_eq!(rc1["compaction_epoch"].as_i64(), Some(1));
    assert_eq!(rc1["guidance_delivered_epoch"].as_i64(), Some(0));

    let (sa1, _) = post_json(
        "/guidance-ack",
        &tok,
        serde_json::json!({
            "sid": "pi-r25-shrink",
            "att": att_id,
            "epoch": 1,
            "membership_epoch": mem1,
            "compaction_marker": "pi-tail-compact:C1",
            "guided_through_offset": 1099u64,
            "transcript_gen": "2:5",
            "transcript_size": 1099u64,
        }),
    );
    assert_eq!(sa1, 200);

    // 2. `Opus R25 L-2`: /record-compaction with covered offset but MISSING `transcript_size`
    //    MUST NOT auto-ack!
    let (sc_nosz, rc_nosz) = post_json(
        "/record-compaction",
        &tok,
        serde_json::json!({
            "sid": "pi-r25-shrink",
            "att": att_id,
            "compaction_marker": "pi-tail-compact:C_NOSZ",
            "line_end_offset": 500u64,
            "transcript_gen": "2:5",
        }),
    );
    assert_eq!(sc_nosz, 200);
    assert_eq!(rc_nosz["compaction_epoch"].as_i64(), Some(2));
    assert_eq!(rc_nosz["guidance_delivered_epoch"].as_i64(), Some(1));
    let (ack_nosz_code, _) = post_json(
        "/guidance-ack",
        &tok,
        serde_json::json!({
            "sid": "pi-r25-shrink",
            "att": att_id,
            "epoch": 2,
            "membership_epoch": mem1,
            "compaction_marker": "pi-tail-compact:C_NOSZ",
        }),
    );
    assert_eq!(ack_nosz_code, 200);

    // 3. `Astra R25 M-1`: Same-inode shrink to 60 bytes observed on `/hello` (no compaction
    //    pending yet) MUST prune watermark 1099 so subsequent regrowth to 1408 with C2 at offset
    //    78 is NOT auto-acked!
    let shrink_hello = serde_json::to_vec(&PluginHelloRequest {
        harness: Some("pi".to_string()),
        sid: "pi-r25-shrink".to_string(),
        att: "att-pi-r25-shrink-2".to_string(),
        agent_id: None,
        cwd: Some("/tmp/ws".to_string()),
        transcript_path: None,
        session_file: Some("/tmp/ws/pi-r25-shrink.jsonl".to_string()),
        previous_session_file: None,
        start_source: Some("resume".to_string()),
        derived_from_session_id: None,
        endpoint_meta: None,
        harness_version: Some("test".to_string()),
        sandbox_mode: Some("default".to_string()),
        permission_mode: Some("default".to_string()),
        transcript_gen: Some("2:5".to_string()),
        transcript_size: Some(60),
    })
    .expect("json");
    let (sh_code, sh_resp) = http_req(&psock, "POST", "/hello", None, Some(&shrink_hello));
    assert_eq!(sh_code, 200, "shrink hello failed: {sh_resp}");
    let h2: PluginHelloResponse = serde_json::from_str(&sh_resp).expect("h2");
    att_id = h2.attachment_id;
    tok = h2.hook_token;

    let (sc2, rc2) = post_json(
        "/record-compaction",
        &tok,
        serde_json::json!({
            "sid": "pi-r25-shrink",
            "att": att_id,
            "compaction_marker": "pi-tail-compact:C2",
            "line_end_offset": 78u64,
            "transcript_gen": "2:5",
            "transcript_size": 1408u64,
        }),
    );
    assert_eq!(sc2, 200);
    assert_eq!(rc2["compaction_epoch"].as_i64(), Some(3));
    assert_eq!(
        rc2["guidance_delivered_epoch"].as_i64(),
        Some(2),
        "C2 after same-inode shrink+regrowth MUST NOT auto-ack: {rc2}"
    );

    // 4. `Opus R25 L-1`: Ack C2 with watermark 1200, then shrink to 400 and ack with
    //    `transcript_size: 400` and `guided_through_offset: 300` -> watermark MUST drop to 300
    //    (NOT retain `max(1200, 300) = 1200`), so later C3 at offset 800 with size 1500 is NOT
    //    auto-acked!
    let (sa2, _) = post_json(
        "/guidance-ack",
        &tok,
        serde_json::json!({
            "sid": "pi-r25-shrink",
            "att": att_id,
            "epoch": 3,
            "membership_epoch": mem1,
            "compaction_marker": "pi-tail-compact:C2",
            "guided_through_offset": 1200u64,
            "transcript_gen": "2:5",
            "transcript_size": 1408u64,
        }),
    );
    assert_eq!(sa2, 200);
    let (sa_shrink, _) = post_json(
        "/guidance-ack",
        &tok,
        serde_json::json!({
            "sid": "pi-r25-shrink",
            "att": att_id,
            "epoch": 0,
            "membership_epoch": mem1,
            "guided_through_offset": 300u64,
            "transcript_gen": "2:5",
            "transcript_size": 400u64,
        }),
    );
    assert_eq!(sa_shrink, 200);
    let (sc3, rc3) = post_json(
        "/record-compaction",
        &tok,
        serde_json::json!({
            "sid": "pi-r25-shrink",
            "att": att_id,
            "compaction_marker": "pi-tail-compact:C3",
            "line_end_offset": 800u64,
            "transcript_gen": "2:5",
            "transcript_size": 1500u64,
        }),
    );
    assert_eq!(sc3, 200);
    assert_eq!(rc3["compaction_epoch"].as_i64(), Some(4));
    assert_eq!(
        rc3["guidance_delivered_epoch"].as_i64(),
        Some(3),
        "C3 at offset 800 after /guidance-ack shrink to 400 MUST NOT auto-ack: {rc3}"
    );

    srv.shutdown();
}

fn my_pid_uid() -> u32 {
    callyard_daemon::current_euid()
}
