//! Milestone `M5.5`: End-to-end Devin CLI (`devin`) integration tests exercising `hook.sock`
//! relay auth, `daemon.sock` ACP idle/offline/uncertain delivery, `UserPromptSubmit`
//! `ObservePrompt` promotion, `PostCompact` post-compaction guidance ordering, sibling root ACL
//! isolation, and `standard` vs `yolo` authority boundaries (`ADR-0004`..`ADR-0013`).

#![allow(clippy::too_many_lines)]

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use callyard_daemon::{
    DaemonServer, OperatorProbe, OperatorTerminalVerdict, PeerCreds, ServerConfig, SocketChannel,
    current_euid,
};
use callyard_protocol::{
    CallerClaim, DeliveryStatus, ErrorCode, IsolationBoundary, MessageType, RpcMethod, RpcRequest,
    RpcResult, classify_isolation, format_safe_resume_cmd,
};

struct DevinMockProbe {
    operator_pids: HashSet<u32>,
    ancestry: HashMap<u32, u32>,
}

impl DevinMockProbe {
    fn new(op_pid: u32) -> Self {
        let mut operator_pids = HashSet::new();
        operator_pids.insert(op_pid);
        Self {
            operator_pids,
            ancestry: HashMap::new(),
        }
    }
}

impl OperatorProbe for DevinMockProbe {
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

    fn verify_harness_executable(&self, _pid: u32, harness: &str) -> bool {
        harness.eq_ignore_ascii_case("devin")
    }

    fn is_self_callyard_binary(&self, _pid: u32) -> bool {
        true
    }

    fn is_pid_alive(&self, _pid: u32) -> bool {
        true
    }
}

#[test]
fn m55_devin_acp_delivery_relay_acl_compaction_guidance_and_uncertain_observe() {
    assert_eq!(
        classify_isolation("devin", "sandbox", "autonomous"),
        IsolationBoundary::OsIsolatedWriteConfined
    );
    assert_eq!(
        classify_isolation("devin", "default", "normal"),
        IsolationBoundary::NoOsIsolationBestEffort
    );
    assert_eq!(
        format_safe_resume_cmd("devin", "lapis-mollusk"),
        "devin -r lapis-mollusk"
    );

    let rt = tempfile::tempdir().expect("rt");
    let st = tempfile::tempdir().expect("st");
    let acp_dir = rt.path().join("daemon");
    fs::create_dir_all(&acp_dir).expect("mkdir");
    fs::set_permissions(&acp_dir, fs::Permissions::from_mode(0o700)).expect("chmod dir");
    let acp_sock = acp_dir.join("daemon.sock");
    let listener = UnixListener::bind(&acp_sock).expect("bind acp");
    fs::set_permissions(&acp_sock, fs::Permissions::from_mode(0o600)).expect("chmod sock");

    let acp_prompts: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let acp_held: Arc<Mutex<bool>> = Arc::new(Mutex::new(true));
    let acp_drop_reply: Arc<Mutex<bool>> = Arc::new(Mutex::new(false));
    let acp_stop: Arc<Mutex<bool>> = Arc::new(Mutex::new(false));

    let prompts_srv = Arc::clone(&acp_prompts);
    let held_srv = Arc::clone(&acp_held);
    let drop_srv = Arc::clone(&acp_drop_reply);
    let stop_srv = Arc::clone(&acp_stop);
    let _ = listener.set_nonblocking(true);
    let acp_thread = thread::spawn(move || {
        let mut msg_seq = 0u64;
        while !*stop_srv.lock().expect("stop") {
            let Ok((stream, _)) = listener.accept() else {
                thread::sleep(Duration::from_millis(10));
                continue;
            };
            let _ = stream.set_nonblocking(false);
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut writer = stream;
            let mut line = String::new();
            loop {
                line.clear();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                let Ok(req) = serde_json::from_str::<serde_json::Value>(line.trim()) else {
                    continue;
                };
                let id = req["id"].as_u64().unwrap_or(0);
                let method = req["method"].as_str().unwrap_or("");
                match method {
                    "initialize" => {
                        let _ = writeln!(
                            writer,
                            "{}",
                            serde_json::json!({"jsonrpc":"2.0","id":id,"result":{"protocolVersion":1}})
                        );
                    }
                    "session/list" => {
                        let held = *held_srv.lock().expect("held");
                        let _ = writeln!(
                            writer,
                            "{}",
                            serde_json::json!({
                                "jsonrpc":"2.0",
                                "id":id,
                                "result":{
                                    "sessions":[
                                        {
                                            "sessionId":"devin-root-a",
                                            "cwd":"/tmp/ws",
                                            "_meta":{"cognition.ai/daemon/sessionStatus":{"held":held,"state":"idle"}}
                                        },
                                        {
                                            "sessionId":"devin-root-b",
                                            "cwd":"/tmp/ws",
                                            "_meta":{"cognition.ai/daemon/sessionStatus":{"held":true,"state":"idle"}}
                                        }
                                    ]
                                }
                            })
                        );
                    }
                    "session/load" => {
                        let _ = writeln!(
                            writer,
                            "{}",
                            serde_json::json!({"jsonrpc":"2.0","id":id,"result":{}})
                        );
                    }
                    "session/prompt" => {
                        let text = req["params"]["prompt"][0]["text"]
                            .as_str()
                            .unwrap_or("")
                            .to_string();
                        prompts_srv.lock().expect("prompts").push(text);
                        if *drop_srv.lock().expect("drop") {
                            // Simulate abrupt EOF after `session/prompt` crossed the wire -> `Unknown`!
                            break;
                        }
                        msg_seq += 1;
                        let _ = writeln!(
                            writer,
                            "{}",
                            serde_json::json!({
                                "jsonrpc":"2.0",
                                "id":id,
                                "result":{
                                    "stopReason":"end_turn",
                                    "_meta":{"cognition.ai/userMessageId":format!("umsg-devin-{msg_seq}")}
                                }
                            })
                        );
                        break;
                    }
                    _ => {}
                }
            }
        }
    });

    let my_pid = std::process::id();
    let devin_daemon_pid = 91001u32;
    let mut cfg = ServerConfig::with_dirs(rt.path().join("rt"), st.path().to_path_buf());
    let mut probe = DevinMockProbe::new(my_pid);
    probe.ancestry.insert(my_pid, devin_daemon_pid);
    cfg.broker_config.operator_probe = Arc::new(probe);
    cfg.worker_poll_interval = Duration::from_millis(20);
    let srv = DaemonServer::start(cfg).expect("start daemon");
    let broker = srv.broker();
    let op_peer = PeerCreds::new(current_euid(), my_pid);

    // 1. Register two sibling Devin roots (`devin-root-a` and `devin-root-b`) via hook.sock.
    for sid in ["devin-root-a", "devin-root-b"] {
        broker
            .handle_request_on(
                SocketChannel::Hook,
                op_peer,
                &RpcRequest::new(
                    None,
                    CallerClaim::default(),
                    RpcMethod::RegisterSession {
                        harness: "devin".to_string(),
                        profile_ns: "default".to_string(),
                        native_session_id: sid.to_string(),
                        root_pid: devin_daemon_pid,
                        harness_version: "3000.18.13".to_string(),
                        sandbox_mode: "sandbox".to_string(),
                        permission_mode: "autonomous".to_string(),
                        cwd: "/tmp/ws".to_string(),
                        git_branch: None,
                        model: Some("swe-2-1-low".to_string()),
                        endpoint_meta: serde_json::json!({
                            "devin_daemon_sock": acp_sock.to_string_lossy(),
                            "cwd": "/tmp/ws",
                        }),
                        agent_id: None,
                        start_source: Some("startup".to_string()),
                        derived_from_session_id: None,
                    },
                ),
            )
            .into_result()
            .expect("register devin");
    }

    // Join both siblings via verified outside operator terminal.
    for (name, sid) in [("devin-a", "devin-root-a"), ("devin-b", "devin-root-b")] {
        broker
            .handle_request(
                op_peer,
                &RpcRequest::new(
                    None,
                    CallerClaim::default(),
                    RpcMethod::JoinAs {
                        name: Some(name.to_string()),
                        target_session: Some(sid.to_string()),
                        reclaim: false,
                        description: format!("devin root {name}"),
                        confirmation_id: None,
                    },
                ),
            )
            .into_result()
            .expect("join devin");
    }

    // 2. Record compaction on `@devin-a` -> Mail #1 MUST include standing guidance, Mail #2 MUST NOT!
    broker
        .handle_request_on(
            SocketChannel::Hook,
            op_peer,
            &RpcRequest::new(
                None,
                CallerClaim {
                    harness: Some("devin".to_string()),
                    native_session_id: Some("devin-root-a".to_string()),
                    ..CallerClaim::default()
                },
                RpcMethod::RecordCompaction {
                    harness: "devin".to_string(),
                    native_session_id: "devin-root-a".to_string(),
                    attachment_id: None,
                    agent_id: None,
                },
            ),
        )
        .into_result()
        .expect("record compaction");

    let RpcResult::MessageSent {
        short_id: m1_short_id,
        ..
    } = broker
        .handle_request(
            op_peer,
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::Send {
                    recipients: vec!["@devin-a".to_string()],
                    msg_type: MessageType::Request,
                    body: "First mail after compaction".to_string(),
                },
            ),
        )
        .into_result()
        .expect("send m1")
    else {
        panic!("expected MessageSent");
    };

    let dl = Instant::now() + Duration::from_secs(5);
    while acp_prompts.lock().expect("p").is_empty() {
        assert!(Instant::now() < dl, "timed out waiting for ACP mail #1");
        thread::sleep(Duration::from_millis(20));
    }
    assert!(
        acp_prompts.lock().expect("p")[0].contains("Callyard standing guidance"),
        "Mail #1 after compaction MUST prepend standing guidance"
    );

    let _ = broker
        .handle_request(
            op_peer,
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::Send {
                    recipients: vec!["@devin-a".to_string()],
                    msg_type: MessageType::Fyi,
                    body: "Second mail after compaction".to_string(),
                },
            ),
        )
        .into_result()
        .expect("send m2");

    let dl2 = Instant::now() + Duration::from_secs(5);
    while acp_prompts.lock().expect("p").len() < 2 {
        assert!(Instant::now() < dl2, "timed out waiting for ACP mail #2");
        thread::sleep(Duration::from_millis(20));
    }
    assert!(
        !acp_prompts.lock().expect("p")[1].contains("Callyard standing guidance"),
        "Mail #2 MUST NOT repeat standing guidance"
    );

    // 3. Outside-sandbox hook.sock relay for `@devin-a` reply works ONCE; replaying `tool_use_id` fails!
    let relay_req = RpcRequest::new(
        Some("op-devin-reply-1".to_string()),
        CallerClaim {
            harness: Some("devin".to_string()),
            native_session_id: Some("devin-root-a".to_string()),
            tool_use_id: Some("exec:devin:1".to_string()),
            ..CallerClaim::default()
        },
        RpcMethod::Reply {
            target_short_id: m1_short_id.clone(),
            body: "DEVIN_ACK_OK".to_string(),
            note: None,
            extra_recipients: Vec::new(),
        },
    );
    broker
        .handle_request_on(SocketChannel::Hook, op_peer, &relay_req)
        .into_result()
        .expect("first devin hook relay reply");

    // Replaying exact same `tool_use_id` with a fresh `op_id` MUST be rejected (`ADR-0008`).
    let dup_tool_req = RpcRequest::new(
        Some("op-devin-reply-replay".to_string()),
        CallerClaim {
            harness: Some("devin".to_string()),
            native_session_id: Some("devin-root-a".to_string()),
            tool_use_id: Some("exec:devin:1".to_string()),
            ..CallerClaim::default()
        },
        RpcMethod::List,
    );
    assert!(
        broker
            .handle_request_on(SocketChannel::Hook, op_peer, &dup_tool_req)
            .into_result()
            .is_err(),
        "reused tool_use_id on devin hook.sock MUST fail closed"
    );

    // 4. Sibling ACL isolation: `@devin-b` CANNOT `show` `@devin-a`'s private message (`ADR-0008`).
    let sib_show = broker
        .handle_request_on(
            SocketChannel::Hook,
            op_peer,
            &RpcRequest::new(
                None,
                CallerClaim {
                    harness: Some("devin".to_string()),
                    native_session_id: Some("devin-root-b".to_string()),
                    tool_use_id: Some("exec:devin-b:1".to_string()),
                    ..CallerClaim::default()
                },
                RpcMethod::Show {
                    short_id: m1_short_id,
                },
            ),
        )
        .into_result();
    assert!(
        matches!(sib_show, Err(ref e) if e.code == ErrorCode::Forbidden),
        "sibling @devin-b must be denied 403 on @devin-a private mail: {sib_show:?}"
    );

    // 5. Abrupt EOF after `session/prompt` -> settles as `Unknown` (ZERO auto-replay!), and
    //    `UserPromptSubmit` `ObservePrompt` with exact envelope SHA-256 promotes `Unknown -> Accepted`!
    *acp_drop_reply.lock().expect("drop") = true;
    let RpcResult::MessageSent {
        short_id: m3_short_id,
        delivery_ids: m3_deliveries,
        ..
    } = broker
        .handle_request(
            op_peer,
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::Send {
                    recipients: vec!["@devin-a".to_string()],
                    msg_type: MessageType::Fyi,
                    body: "Ambiguous ACP prompt test".to_string(),
                },
            ),
        )
        .into_result()
        .expect("send m3")
    else {
        panic!("expected MessageSent");
    };
    let m3_dlv_id = m3_deliveries[0].clone();
    let dl3 = Instant::now() + Duration::from_secs(5);
    let m3_dlv = loop {
        let rec = broker
            .store()
            .get_delivery(&m3_dlv_id)
            .expect("dlv")
            .expect("exists");
        if rec.status == DeliveryStatus::Unknown {
            break rec;
        }
        assert!(
            Instant::now() < dl3,
            "m3 did not settle as Unknown: {rec:?}"
        );
        thread::sleep(Duration::from_millis(25));
    };
    assert_eq!(acp_prompts.lock().expect("p").len(), 3);
    // Wait briefly and confirm ZERO automatic replay of `Unknown` delivery!
    thread::sleep(Duration::from_millis(150));
    assert_eq!(
        acp_prompts.lock().expect("p").len(),
        3,
        "Unknown ACP delivery MUST NEVER auto-replay"
    );

    // Now simulate `UserPromptSubmit` hook posting `ObservePrompt` with exact envelope SHA-256.
    let env_sha = m3_dlv
        .rendered_envelope_sha256
        .clone()
        .expect("rendered sha");
    broker
        .handle_request_on(
            SocketChannel::Hook,
            op_peer,
            &RpcRequest::new(
                None,
                CallerClaim {
                    harness: Some("devin".to_string()),
                    native_session_id: Some("devin-root-a".to_string()),
                    ..CallerClaim::default()
                },
                RpcMethod::ObservePrompt {
                    harness: "devin".to_string(),
                    native_session_id: "devin-root-a".to_string(),
                    short_id: m3_short_id,
                    envelope_sha256: env_sha,
                    native_corr_id: "devin-ups-corr-3".to_string(),
                },
            ),
        )
        .into_result()
        .expect("observe prompt promotes unknown");
    let rec_after = broker
        .store()
        .get_delivery(&m3_dlv_id)
        .expect("dlv after")
        .expect("exists");
    assert_eq!(rec_after.status, DeliveryStatus::Accepted);

    // 6. Offline TUI (`held: false`) MUST NOT submit `session/prompt`!
    *acp_drop_reply.lock().expect("drop") = false;
    *acp_held.lock().expect("held") = false;
    let _ = broker
        .handle_request(
            op_peer,
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::Send {
                    recipients: vec!["@devin-a".to_string()],
                    msg_type: MessageType::Fyi,
                    body: "While TUI offline".to_string(),
                },
            ),
        )
        .into_result()
        .expect("send offline");
    thread::sleep(Duration::from_millis(200));
    assert_eq!(
        acp_prompts.lock().expect("p").len(),
        3,
        "offline TUI (held=false) must NEVER receive session/prompt"
    );

    *acp_stop.lock().expect("stop") = true;
    srv.shutdown();
    acp_thread.join().expect("acp server");
}
