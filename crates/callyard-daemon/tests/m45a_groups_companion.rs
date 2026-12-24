//! Milestone `M4.5a` integration test suite (`m45a_groups_*`):
//! - Hierarchical groups, unified `@target` namespace, `@group@machine` local-only error,
//!   post-resolution broadcast parity, `PreviewRecipients` digest staleness, `/clear --reclaim`
//!   group + `display_order` preservation, reparenting on delete, and `YardControl` ACLs.
//! - Operator-origin mail (`SenderPrincipal::Operator`), canonical `callyard operator #id type N:`
//!   header preservation (`I4`), durable `operator_mailbox` routing & partial obligation closure.
//! - Kernel-verified `OperatorSurface::Companion` enrollment/TOCTOU/revocation, exact RPC
//!   allowlist enforcement (`I2`), surface-scoped `op_id`, and immediate active-stream cut (`B1`).
//! - Hardened V5 confirmations (`ConfirmDecision`, `RevokeConfirmation`, `GetConfirmationDetail`,
//!   binding digest check, surface separation, `CallyardNotifier withdraw` callback `I1`, and
//!   single-tx `RecordExternalIntent`).
//! - Committed-`event_log` monotonic ordered publisher under concurrent writers (`B8`).
//! - Stale-safe 3-phase `FocusMember` with expected `(conversation_id, epoch, attachment_gen)`
//!   and `selected_window_not_raised` outcomes (`B9`, `I10`).

#![allow(clippy::too_many_lines, clippy::items_after_statements)]

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use callyard_daemon::{
    Broker, BrokerConfig, Clock, CompanionSigningPolicy, DeliveryWorker,
    EXPECTED_COMPANION_SIGNING_ID, EnrolledCompanionTrust, OperatorProbe, OperatorTerminalVerdict,
    PeerCreds, SocketChannel, StaticCompanionInfo, StepOutcome, VerifiedCompanionPeer,
    current_euid,
};
use callyard_harnesses::{DeliveryAttemptOutcome, DeliveryDispatch, HarnessDeliverer};
use callyard_hosts::{CmdOutput, CommandRunner, HostError};
use callyard_notify::{
    BasicAlert, ConfirmationNotice, ConfirmationOutcome, NotifierBackend, NotifyDispatchOutcome,
};
use callyard_protocol::{
    CallerClaim, ConfirmationDecisionKind, ErrorCode, EventStreamPacket, GuardrailMode,
    MessageType, RpcMethod, RpcRequest, RpcResult, canonical_request_digest,
};
use callyard_store::{DeliveryLane, Store};

// ---------------------------------------------------------------------------
// Deterministic Test Fixtures
// ---------------------------------------------------------------------------

struct TestClock {
    wall: AtomicI64,
    awake: AtomicI64,
}

impl TestClock {
    fn new(t0: i64) -> Self {
        Self {
            wall: AtomicI64::new(t0),
            awake: AtomicI64::new(1000),
        }
    }

    fn advance(&self, secs: i64) {
        self.wall.fetch_add(secs, Ordering::SeqCst);
        self.awake.fetch_add(secs, Ordering::SeqCst);
    }
}

impl Clock for TestClock {
    fn now_secs(&self) -> i64 {
        self.wall.load(Ordering::SeqCst)
    }

    fn awake_secs(&self) -> i64 {
        self.awake.load(Ordering::SeqCst)
    }

    fn boot_id(&self) -> String {
        "m45a-boot-1".to_string()
    }

    fn boot_epoch_secs(&self) -> i64 {
        self.wall.load(Ordering::SeqCst) - self.awake.load(Ordering::SeqCst)
    }
}

struct M45aMockProbe {
    operator_pids: HashSet<u32>,
    companion_peers: Mutex<HashMap<u32, String>>, // pid -> cdhash
    bundle_info: Mutex<StaticCompanionInfo>,
    dead_pids: Mutex<HashSet<u32>>,
}

impl M45aMockProbe {
    fn new(operator_pids: &[u32], companion_pid: u32, cdhash: &str) -> Self {
        let mut comp = HashMap::new();
        comp.insert(companion_pid, cdhash.to_string());
        Self {
            operator_pids: operator_pids.iter().copied().collect(),
            companion_peers: Mutex::new(comp),
            bundle_info: Mutex::new(StaticCompanionInfo {
                bundle_path: PathBuf::from(
                    "/Users/example/.local/share/callyard/CallyardCompanion.app",
                ),
                executable_path: PathBuf::from(
                    "/Users/example/.local/share/callyard/CallyardCompanion.app/Contents/MacOS/callyard-companion",
                ),
                signing_id: EXPECTED_COMPANION_SIGNING_ID.to_string(),
                cdhash: cdhash.to_string(),
                signing_policy: CompanionSigningPolicy::Adhoc,
                hardened_runtime: true,
                entitlement_count: 0,
            }),
            dead_pids: Mutex::new(HashSet::new()),
        }
    }

    fn set_bundle_cdhash(&self, cdhash: &str) {
        self.bundle_info.lock().expect("bundle").cdhash = cdhash.to_string();
    }
}

impl OperatorProbe for M45aMockProbe {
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
        ancestor_pid == descendant_pid || descendant_pid == ancestor_pid + 10_000
    }

    fn verify_harness_executable(&self, _pid: u32, _harness: &str) -> bool {
        true
    }

    fn is_self_callyard_binary(&self, _pid: u32) -> bool {
        true
    }

    fn is_pid_alive(&self, pid: u32) -> bool {
        !self.dead_pids.lock().expect("dead").contains(&pid)
    }

    fn pid_start_time(&self, _pid: u32) -> Option<i64> {
        Some(1_699_000_000)
    }

    fn inspect_companion_bundle(&self, _bundle_path: &Path) -> Result<StaticCompanionInfo, String> {
        Ok(self.bundle_info.lock().expect("bundle").clone())
    }

    fn check_companion_peer(
        &self,
        peer: PeerCreds,
        enrolled: &EnrolledCompanionTrust,
    ) -> Result<VerifiedCompanionPeer, String> {
        let map = self.companion_peers.lock().expect("comp");
        let Some(actual_cdhash) = map.get(&peer.pid) else {
            return Err(format!("pid {} is not a verified Companion peer", peer.pid));
        };
        if actual_cdhash != &enrolled.cdhash {
            return Err(format!(
                "cdhash mismatch (peer={actual_cdhash}, enrolled={})",
                enrolled.cdhash
            ));
        }
        Ok(VerifiedCompanionPeer {
            pid: peer.pid,
            uid: peer.uid,
            cdhash: actual_cdhash.clone(),
            bundle_path: enrolled.bundle_path.clone(),
            executable_path: enrolled.executable_path.clone(),
            signing_id: enrolled.signing_id.clone(),
            hardened_runtime: enrolled.hardened_runtime,
        })
    }
}

struct RecordingDeliverer {
    dispatches: Mutex<Vec<DeliveryDispatch>>,
}

impl RecordingDeliverer {
    fn new() -> Self {
        Self {
            dispatches: Mutex::new(Vec::new()),
        }
    }

    fn take_dispatches(&self) -> Vec<DeliveryDispatch> {
        std::mem::take(&mut *self.dispatches.lock().expect("dispatches"))
    }
}

impl HarnessDeliverer for RecordingDeliverer {
    fn deliver(&self, dispatch: &DeliveryDispatch) -> DeliveryAttemptOutcome {
        self.dispatches
            .lock()
            .expect("dispatches")
            .push(dispatch.clone());
        DeliveryAttemptOutcome::Accepted {
            native_corr_id: Some(format!("corr-{}", dispatch.short_id)),
            guidance_delivered: true,
        }
    }
}

struct RecordingNotifier {
    withdrawn_ids: Mutex<Vec<String>>,
}

impl RecordingNotifier {
    fn new() -> Self {
        Self {
            withdrawn_ids: Mutex::new(Vec::new()),
        }
    }

    fn withdrawn(&self) -> Vec<String> {
        self.withdrawn_ids.lock().expect("withdrawn").clone()
    }
}

impl NotifierBackend for RecordingNotifier {
    fn send_alert(&self, _alert: &BasicAlert) -> NotifyDispatchOutcome {
        NotifyDispatchOutcome::Submitted {
            route: "mock".to_string(),
            detail: None,
        }
    }

    fn prompt_confirmation(&self, _notice: &ConfirmationNotice) -> ConfirmationOutcome {
        ConfirmationOutcome::Unavailable("mock".to_string())
    }

    fn withdraw_notification(&self, id: &str) {
        self.withdrawn_ids
            .lock()
            .expect("withdrawn")
            .push(id.to_string());
    }
}

struct StubHostRunner {
    focus_calls: Mutex<Vec<Vec<String>>>,
    tmux_clients_output: Mutex<String>,
}

impl StubHostRunner {
    fn new() -> Self {
        Self {
            focus_calls: Mutex::new(Vec::new()),
            tmux_clients_output: Mutex::new(String::new()),
        }
    }

    fn focus_call_count(&self) -> usize {
        self.focus_calls.lock().expect("focus_calls").len()
    }
}

impl CommandRunner for StubHostRunner {
    fn run(
        &self,
        bin: &Path,
        args: &[String],
        _env: &[(&str, &str)],
        _timeout: Duration,
    ) -> Result<CmdOutput, HostError> {
        let bin_name = bin.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if bin_name == "tmux" || args.iter().any(|a| a == "list-panes" || a == "select-pane") {
            if args.iter().any(|a| a == "list-panes") {
                return Ok(CmdOutput {
                    exit_code: 0,
                    stdout: "%1\t0\t$1\t@1\n".to_string(),
                    stderr: String::new(),
                });
            }
            if args.iter().any(|a| a == "list-clients") {
                return Ok(CmdOutput {
                    exit_code: 0,
                    stdout: self.tmux_clients_output.lock().expect("clients").clone(),
                    stderr: String::new(),
                });
            }
            if args
                .iter()
                .any(|a| a == "select-pane" || a == "select-window")
            {
                self.focus_calls.lock().expect("focus").push(args.to_vec());
                return Ok(CmdOutput {
                    exit_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                });
            }
        }
        Ok(CmdOutput {
            exit_code: 0,
            stdout: "{}".to_string(),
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

const OP_PID: u32 = 9001;
const COMP_PID: u32 = 9002;
const ROGUE_PID: u32 = 9999;

fn peer(pid: u32) -> PeerCreds {
    PeerCreds::new(current_euid(), pid)
}

fn call_broker(
    broker: &Broker,
    channel: SocketChannel,
    pid: u32,
    op_id: Option<&str>,
    caller: CallerClaim,
    method: RpcMethod,
) -> Result<RpcResult, callyard_protocol::RpcError> {
    broker
        .handle_request_on(
            channel,
            peer(pid),
            &RpcRequest::new(op_id.map(ToString::to_string), caller, method),
        )
        .into_result()
}

fn register_and_join(
    broker: &Broker,
    harness: &str,
    sid: &str,
    root_pid: u32,
    name: &str,
    endpoint_meta: serde_json::Value,
) -> (String, String, i64) {
    let reg = call_broker(
        broker,
        SocketChannel::Hook,
        root_pid,
        None,
        CallerClaim::default(),
        RpcMethod::RegisterSession {
            harness: harness.to_string(),
            profile_ns: "default".to_string(),
            native_session_id: sid.to_string(),
            root_pid,
            harness_version: "2.0.0".to_string(),
            sandbox_mode: "sandbox-enabled".to_string(),
            permission_mode: "default".to_string(),
            cwd: "/tmp/ws".to_string(),
            git_branch: Some("main".to_string()),
            model: Some("test-model".to_string()),
            endpoint_meta,
            agent_id: None,
            start_source: None,
            derived_from_session_id: None,
        },
    )
    .expect("register");
    let RpcResult::RegisteredSession {
        conversation_id,
        attachment_id,
        attachment_gen,
        ..
    } = reg
    else {
        panic!("expected RegisteredSession");
    };
    call_broker(
        broker,
        SocketChannel::Broker,
        OP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::JoinAs {
            name: Some(name.to_string()),
            target_session: Some(sid.to_string()),
            reclaim: false,
            description: format!("member {name}"),
            confirmation_id: None,
        },
    )
    .expect("joinas");
    (conversation_id, attachment_id, attachment_gen)
}

fn mint_call_ticket(
    broker: &Broker,
    harness: &str,
    sid: &str,
    root_pid: u32,
    tool_use_id: &str,
    method: &RpcMethod,
) -> CallerClaim {
    let cmd_sha = canonical_request_digest(method).expect("digest");
    let res = call_broker(
        broker,
        SocketChannel::Hook,
        root_pid,
        None,
        CallerClaim::default(),
        RpcMethod::AuthorizeCall {
            harness: harness.to_string(),
            native_session_id: sid.to_string(),
            attachment_id: None,
            tool_use_id: tool_use_id.to_string(),
            command_sha256: cmd_sha,
            agent_id: None,
            ttl_secs: Some(60),
        },
    )
    .expect("authorize call");
    let RpcResult::CallTicket { ticket, .. } = res else {
        panic!("expected CallTicket");
    };
    CallerClaim {
        call_ticket: Some(ticket),
        ..CallerClaim::default()
    }
}

fn enroll_companion_in_standard(broker: &Broker) -> String {
    let err = call_broker(
        broker,
        SocketChannel::Broker,
        OP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::CompanionTrust {
            bundle_path: Some(
                "/Users/example/.local/share/callyard/CallyardCompanion.app".to_string(),
            ),
            revoke: false,
            confirmation_id: None,
        },
    )
    .expect_err("first companion trust in standard requires OOB confirmation");
    assert_eq!(err.code, ErrorCode::ConfirmationRequired);
    let cfm = err.confirmation.expect("confirmation prompt");
    // `H6`: binding-less `Confirm` must be rejected for `companion_trust`; must use `ConfirmDecision` with exact `binding_sha256`!
    let bare_err = call_broker(
        broker,
        SocketChannel::Broker,
        OP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::Confirm {
            confirmation_id: cfm.confirmation_id.clone(),
        },
    )
    .expect_err("companion_trust must reject binding-less Confirm");
    assert_eq!(bare_err.code, ErrorCode::Forbidden);
    call_broker(
        broker,
        SocketChannel::Broker,
        OP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::ConfirmDecision {
            confirmation_id: cfm.confirmation_id.clone(),
            binding_sha256: cfm.binding_sha256,
            decision: ConfirmationDecisionKind::Approve,
        },
    )
    .expect("confirm trust with explicit binding");
    let enrolled = call_broker(
        broker,
        SocketChannel::Broker,
        OP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::CompanionTrust {
            bundle_path: Some(
                "/Users/example/.local/share/callyard/CallyardCompanion.app".to_string(),
            ),
            revoke: false,
            confirmation_id: Some(cfm.confirmation_id),
        },
    )
    .expect("commit companion trust");
    let RpcResult::CompanionTrust(view) = enrolled else {
        panic!("expected CompanionTrust");
    };
    assert!(view.enrolled);
    view.cdhash.expect("cdhash")
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn m45a_groups_hierarchy_broadcast_parity_preview_digest_staleness_and_yolo_acl() {
    let clock = Arc::new(TestClock::new(1_700_000_000));
    let probe = Arc::new(M45aMockProbe::new(&[OP_PID], COMP_PID, "cdhash-comp-1"));
    let store = Arc::new(Store::open_in_memory().expect("store"));
    let broker = Broker::new(
        Arc::clone(&store),
        BrokerConfig {
            dangerously_skip_guardrails: false,
            operator_probe: probe,
            clock: Arc::clone(&clock) as Arc<dyn Clock>,
        },
    )
    .expect("broker");

    let (conv_a, _, _) = register_and_join(
        &broker,
        "claude",
        "sid-a",
        101,
        "alpha",
        serde_json::json!({}),
    );
    let (conv_b, _, _) = register_and_join(
        &broker,
        "codex",
        "sid-b",
        102,
        "beta",
        serde_json::json!({}),
    );
    let (conv_c, _, _) = register_and_join(
        &broker,
        "claude",
        "sid-c",
        103,
        "gamma",
        serde_json::json!({}),
    );

    // Agent CANNOT create groups in `standard` mode.
    let create_req = RpcMethod::CreateGroup {
        name: "agent-grp".to_string(),
        parent_group_id: None,
        description: String::new(),
    };
    let ticket = mint_call_ticket(&broker, "claude", "sid-a", 101, "tu-1", &create_req);
    let denied = call_broker(
        &broker,
        SocketChannel::Broker,
        101,
        None,
        ticket,
        create_req,
    )
    .expect_err("agent denied group creation in standard");
    assert_eq!(denied.code, ErrorCode::GuardrailsDenied);

    // Operator creates nested groups `eng -> backend (alpha, beta), frontend (gamma)`.
    let RpcResult::Group(eng) = call_broker(
        &broker,
        SocketChannel::Broker,
        OP_PID,
        Some("op-g1"),
        CallerClaim::default(),
        RpcMethod::CreateGroup {
            name: "eng".to_string(),
            parent_group_id: None,
            description: "engineering".to_string(),
        },
    )
    .expect("create eng") else {
        panic!("expected Group");
    };
    let RpcResult::Group(backend) = call_broker(
        &broker,
        SocketChannel::Broker,
        OP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::CreateGroup {
            name: "backend".to_string(),
            parent_group_id: Some(eng.group_id.clone()),
            description: "be".to_string(),
        },
    )
    .expect("create backend") else {
        panic!("expected Group");
    };
    let RpcResult::Group(frontend) = call_broker(
        &broker,
        SocketChannel::Broker,
        OP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::CreateGroup {
            name: "frontend".to_string(),
            parent_group_id: Some(eng.group_id.clone()),
            description: "fe".to_string(),
        },
    )
    .expect("create frontend") else {
        panic!("expected Group");
    };

    call_broker(
        &broker,
        SocketChannel::Broker,
        OP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::SetGroupMembers {
            group_id: backend.group_id.clone(),
            conversation_ids: vec![conv_a.clone(), conv_b.clone()],
            expected_revision: backend.revision,
        },
    )
    .expect("set backend members");
    call_broker(
        &broker,
        SocketChannel::Broker,
        OP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::SetGroupMembers {
            group_id: frontend.group_id.clone(),
            conversation_ids: vec![conv_c.clone()],
            expected_revision: frontend.revision,
        },
    )
    .expect("set frontend members");

    // Stale expected_revision fails cleanly.
    let stale_rev = call_broker(
        &broker,
        SocketChannel::Broker,
        OP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::SetGroupMembers {
            group_id: backend.group_id.clone(),
            conversation_ids: vec![conv_a.clone()],
            expected_revision: backend.revision, // stale! already bumped to rev 2
        },
    )
    .expect_err("stale revision must fail");
    assert_eq!(stale_rev.code, ErrorCode::BadRequest);

    // `@backend@remote` fails with explicit local-only error.
    let remote_err = call_broker(
        &broker,
        SocketChannel::Broker,
        OP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::PreviewRecipients {
            recipients: vec!["@backend@remote-box".to_string()],
        },
    )
    .expect_err("federated group must fail");
    assert!(remote_err.message.contains("local-only"));

    // Preview `@eng` expands recursively to all 3 members & triggers post-resolution broadcast parity.
    let RpcResult::RecipientPreview(preview) = call_broker(
        &broker,
        SocketChannel::Broker,
        OP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::PreviewRecipients {
            recipients: vec!["@eng".to_string()],
        },
    )
    .expect("preview @eng") else {
        panic!("expected RecipientPreview");
    };
    assert_eq!(preview.total_count, 3);
    assert_eq!(preview.active_count, 3);
    assert!(preview.is_broadcast);

    // SendValidated with exact preview digest succeeds AND replays idempotently even if group changes later!
    let send_method = RpcMethod::SendValidated {
        msg_type: MessageType::Fyi,
        recipients: vec!["@eng".to_string()],
        body: "sync check".to_string(),
        expected_recipient_digest: Some(preview.recipient_digest.clone()),
    };
    let sent1 = call_broker(
        &broker,
        SocketChannel::Broker,
        OP_PID,
        Some("op-send-val-1"),
        CallerClaim::default(),
        send_method.clone(),
    )
    .expect("send validated");

    // Mutate `@backend` membership (remove beta) -> preview digest changes!
    let RpcResult::GroupsList { groups } = call_broker(
        &broker,
        SocketChannel::Broker,
        OP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::ListGroups,
    )
    .expect("list groups") else {
        panic!("expected GroupsList");
    };
    let be_now = groups.iter().find(|g| g.name == "backend").expect("be");
    call_broker(
        &broker,
        SocketChannel::Broker,
        OP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::SetGroupMembers {
            group_id: be_now.group_id.clone(),
            conversation_ids: vec![conv_a.clone()],
            expected_revision: be_now.revision,
        },
    )
    .expect("shrink backend");

    // Retrying the ALREADY-committed `op_id` returns the cached result (checked BEFORE digest check!).
    let replayed = call_broker(
        &broker,
        SocketChannel::Broker,
        OP_PID,
        Some("op-send-val-1"),
        CallerClaim::default(),
        send_method,
    )
    .expect("idempotent replay must still succeed");
    assert_eq!(sent1, replayed);

    // A NEW send with the stale digest is rejected!
    let stale_send = call_broker(
        &broker,
        SocketChannel::Broker,
        OP_PID,
        Some("op-send-val-2"),
        CallerClaim::default(),
        RpcMethod::SendValidated {
            msg_type: MessageType::Fyi,
            recipients: vec!["@eng".to_string()],
            body: "sync check 2".to_string(),
            expected_recipient_digest: Some(preview.recipient_digest),
        },
    )
    .expect_err("stale digest must reject new send");
    assert_eq!(stale_send.code, ErrorCode::BadRequest);

    // Reorder alpha (with owning group's current revision) and verify `/clear --reclaim` preserves group & display_order!
    let RpcResult::GroupsList { groups: cur_grps } = call_broker(
        &broker,
        SocketChannel::Broker,
        OP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::ListGroups,
    )
    .expect("list groups") else {
        panic!("expected GroupList");
    };
    let be_grp = cur_grps
        .iter()
        .find(|g| g.name == "backend")
        .expect("backend group");
    call_broker(
        &broker,
        SocketChannel::Broker,
        OP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::ReorderGroups {
            group_orders: Vec::new(),
            member_orders: vec![(conv_a.clone(), 77)],
            expected_group_revisions: vec![(be_grp.group_id.clone(), be_grp.revision)],
        },
    )
    .expect("reorder alpha");
    call_broker(
        &broker,
        SocketChannel::Hook,
        101,
        None,
        CallerClaim::default(),
        RpcMethod::SessionEnd {
            harness: "claude".to_string(),
            native_session_id: "sid-a".to_string(),
            reason: "clear".to_string(),
            root_pid: 101,
            agent_id: None,
        },
    )
    .expect("clear end");
    clock.advance(2);
    call_broker(
        &broker,
        SocketChannel::Hook,
        101,
        None,
        CallerClaim::default(),
        RpcMethod::RegisterSession {
            harness: "claude".to_string(),
            profile_ns: "default".to_string(),
            native_session_id: "sid-a-2".to_string(),
            root_pid: 101,
            harness_version: "2.0.0".to_string(),
            sandbox_mode: "sandbox-enabled".to_string(),
            permission_mode: "default".to_string(),
            cwd: "/tmp/ws".to_string(),
            git_branch: None,
            model: None,
            endpoint_meta: serde_json::json!({}),
            agent_id: None,
            start_source: Some("clear".to_string()),
            derived_from_session_id: None,
        },
    )
    .expect("re-register after clear");
    call_broker(
        &broker,
        SocketChannel::Broker,
        OP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::JoinAs {
            name: None,
            target_session: Some("sid-a-2".to_string()),
            reclaim: true,
            description: String::new(),
            confirmation_id: None,
        },
    )
    .expect("reclaim alpha");

    let RpcResult::MemberList { members, .. } = call_broker(
        &broker,
        SocketChannel::Broker,
        OP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::List,
    )
    .expect("list") else {
        panic!("expected MemberList");
    };
    let alpha_after = members.iter().find(|m| m.name == "alpha").expect("alpha");
    assert_eq!(
        alpha_after.group_id.as_deref(),
        Some(backend.group_id.as_str())
    );
    assert_eq!(alpha_after.display_order, 77);

    // Delete `eng` reparents `backend` & `frontend` cleanly.
    let RpcResult::GroupDeleted {
        reparented_groups, ..
    } = call_broker(
        &broker,
        SocketChannel::Broker,
        OP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::DeleteGroup {
            group_id: eng.group_id,
            expected_revision: eng.revision,
        },
    )
    .expect("delete eng")
    else {
        panic!("expected GroupDeleted");
    };
    assert_eq!(reparented_groups, 2);

    // Bounded `yolo` check: joined root CAN create group; unjoined root CANNOT!
    let yolo_broker = Broker::new(
        Arc::new(Store::open_in_memory().expect("yolo store")),
        BrokerConfig {
            dangerously_skip_guardrails: true,
            operator_probe: Arc::new(M45aMockProbe::new(&[OP_PID], COMP_PID, "cdhash-y")),
            clock: Arc::new(TestClock::new(1_700_000_000)),
        },
    )
    .expect("yolo broker");
    let _ = register_and_join(
        &yolo_broker,
        "claude",
        "sid-j",
        201,
        "joined1",
        serde_json::json!({}),
    );
    // Register unjoined session
    call_broker(
        &yolo_broker,
        SocketChannel::Hook,
        202,
        None,
        CallerClaim::default(),
        RpcMethod::RegisterSession {
            harness: "claude".to_string(),
            profile_ns: "default".to_string(),
            native_session_id: "sid-unjoined".to_string(),
            root_pid: 202,
            harness_version: "2.0.0".to_string(),
            sandbox_mode: "sandbox-enabled".to_string(),
            permission_mode: "default".to_string(),
            cwd: "/tmp/ws".to_string(),
            git_branch: None,
            model: None,
            endpoint_meta: serde_json::json!({}),
            agent_id: None,
            start_source: None,
            derived_from_session_id: None,
        },
    )
    .expect("reg unjoined");

    let g_ok = RpcMethod::CreateGroup {
        name: "yolo-team".to_string(),
        parent_group_id: None,
        description: String::new(),
    };
    let t_j = mint_call_ticket(&yolo_broker, "claude", "sid-j", 201, "tu-j", &g_ok);
    call_broker(&yolo_broker, SocketChannel::Broker, 201, None, t_j, g_ok)
        .expect("joined root allowed group create in yolo");

    let g_unjoined = RpcMethod::CreateGroup {
        name: "unjoined-team".to_string(),
        parent_group_id: None,
        description: String::new(),
    };
    let t_u = mint_call_ticket(
        &yolo_broker,
        "claude",
        "sid-unjoined",
        202,
        "tu-u",
        &g_unjoined,
    );
    let err_u = call_broker(
        &yolo_broker,
        SocketChannel::Broker,
        202,
        None,
        t_u,
        g_unjoined,
    )
    .expect_err("unjoined root denied group create even in yolo");
    assert_eq!(err_u.code, ErrorCode::NotJoined);
}

#[test]
fn m45a_groups_operator_mailbox_canonical_header_correlation_and_replies() {
    let clock = Arc::new(TestClock::new(1_700_000_000));
    let probe = Arc::new(M45aMockProbe::new(&[OP_PID], COMP_PID, "cdhash-comp-1"));
    let store = Arc::new(Store::open_in_memory().expect("store"));
    let broker = Broker::new(
        Arc::clone(&store),
        BrokerConfig {
            dangerously_skip_guardrails: false,
            operator_probe: Arc::clone(&probe) as Arc<dyn OperatorProbe>,
            clock: Arc::clone(&clock) as Arc<dyn Clock>,
        },
    )
    .expect("broker");

    let (conv_a, _, _) = register_and_join(
        &broker,
        "claude",
        "sid-a",
        101,
        "alpha",
        serde_json::json!({}),
    );
    let (conv_b, _, _) = register_and_join(
        &broker,
        "codex",
        "sid-b",
        102,
        "beta",
        serde_json::json!({}),
    );
    let RpcResult::Group(grp) = call_broker(
        &broker,
        SocketChannel::Broker,
        OP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::CreateGroup {
            name: "backend".to_string(),
            parent_group_id: None,
            description: String::new(),
        },
    )
    .expect("grp") else {
        panic!("expected Group");
    };
    call_broker(
        &broker,
        SocketChannel::Broker,
        OP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::SetGroupMembers {
            group_id: grp.group_id,
            conversation_ids: vec![conv_a, conv_b],
            expected_revision: grp.revision,
        },
    )
    .expect("set members");

    // Operator sends Type-2 Request to `@backend`.
    let RpcResult::MessageSent {
        short_id,
        sender_name,
        recipients,
        ..
    } = call_broker(
        &broker,
        SocketChannel::Broker,
        OP_PID,
        Some("op-req-1"),
        CallerClaim::default(),
        RpcMethod::Send {
            msg_type: MessageType::Request,
            recipients: vec!["@backend".to_string()],
            body: "status check please".to_string(),
        },
    )
    .expect("operator send")
    else {
        panic!("expected MessageSent");
    };
    assert_eq!(sender_name, "callyard operator");
    assert_eq!(recipients.len(), 2);

    // DeliveryWorker renders canonical `callyard operator #<short_id> type 2:` header (`I4`)!
    let deliverer = Arc::new(RecordingDeliverer::new());
    let worker = DeliveryWorker::new(
        Arc::clone(broker.store()),
        Arc::clone(broker.barrier()),
        Arc::clone(&deliverer) as Arc<dyn HarnessDeliverer>,
        "test-worker",
        broker.daemon_gen(),
    )
    .with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
    .with_probe(probe)
    .with_lane_filter(Some(DeliveryLane::Peer));

    for _ in 0..2 {
        assert!(matches!(
            worker.step_once(clock.now_secs()).expect("step"),
            StepOutcome::Dispatched { .. }
        ));
    }
    let dispatches = deliverer.take_dispatches();
    assert_eq!(dispatches.len(), 2);
    let expected_prefix = format!("callyard operator #{short_id} type 2");
    for d in &dispatches {
        assert!(
            d.rendered_text.starts_with(&expected_prefix),
            "operator mail header must preserve `callyard ` prefix for Claude correlation, got:\n{}",
            d.rendered_text
        );
    }

    // Alpha replies -> routed to `operator_mailbox`, closes ONLY alpha's obligation, beta stays open!
    let reply_req = RpcMethod::Reply {
        target_short_id: short_id.clone(),
        body: "alpha ready".to_string(),
        note: None,
        extra_recipients: Vec::new(),
    };
    let ticket = mint_call_ticket(&broker, "claude", "sid-a", 101, "tu-r1", &reply_req);
    let RpcResult::Replied {
        msg_id: reply_msg_id,
        short_id: reply_short_id,
        closed_obligation,
        ..
    } = call_broker(&broker, SocketChannel::Broker, 101, None, ticket, reply_req)
        .expect("alpha reply")
    else {
        panic!("expected Replied");
    };
    assert!(closed_obligation);

    let RpcResult::WatchSnapshot(snap) = call_broker(
        &broker,
        SocketChannel::Broker,
        OP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::WatchSnapshot,
    )
    .expect("watch snap") else {
        panic!("expected WatchSnapshot");
    };
    assert_eq!(snap.unread_operator_replies, 1);
    assert_eq!(snap.operator_mailbox.len(), 1);
    assert_eq!(snap.operator_mailbox[0].sender_name, "alpha");
    assert_eq!(snap.open_owed.len(), 1);
    assert_eq!(snap.open_owed[0].recipient_name, "beta");

    // Operator marks reply read & replies back to alpha (`Reply` from operator!).
    call_broker(
        &broker,
        SocketChannel::Broker,
        OP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::MarkOperatorReplyRead {
            msg_id: reply_msg_id,
            dismiss: false,
        },
    )
    .expect("mark read");
    let RpcResult::Replied {
        sender_name: op_rep_sender,
        recipients: op_rep_recs,
        ..
    } = call_broker(
        &broker,
        SocketChannel::Broker,
        OP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::Reply {
            target_short_id: reply_short_id,
            body: "thanks alpha!".to_string(),
            note: None,
            extra_recipients: Vec::new(),
        },
    )
    .expect("operator reply back")
    else {
        panic!("expected Replied");
    };
    assert_eq!(op_rep_sender, "callyard operator");
    assert_eq!(op_rep_recs, vec!["alpha".to_string()]);
}

#[test]
fn m45a_groups_companion_auth_allowlist_enrollment_and_immediate_stream_revocation() {
    let clock = Arc::new(TestClock::new(1_700_000_000));
    let probe = Arc::new(M45aMockProbe::new(&[OP_PID], COMP_PID, "cdhash-valid-1"));
    let store = Arc::new(Store::open_in_memory().expect("store"));
    let broker = Broker::new(
        Arc::clone(&store),
        BrokerConfig {
            dangerously_skip_guardrails: false,
            operator_probe: Arc::clone(&probe) as Arc<dyn OperatorProbe>,
            clock: Arc::clone(&clock) as Arc<dyn Clock>,
        },
    )
    .expect("broker");

    // Before enrollment, Companion peer is rejected!
    let pre_err = call_broker(
        &broker,
        SocketChannel::Broker,
        COMP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::WatchSnapshot,
    )
    .expect_err("unenrolled companion must be rejected");
    assert_eq!(pre_err.code, ErrorCode::NotOperatorTerminal);

    // Enroll Companion via outside terminal OOB confirmation ceremony.
    let enrolled_cdhash = enroll_companion_in_standard(&broker);
    assert_eq!(enrolled_cdhash, "cdhash-valid-1");

    // Ping exposes M4.5a capabilities.
    let RpcResult::Pong { capabilities, .. } = call_broker(
        &broker,
        SocketChannel::Broker,
        COMP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::Ping,
    )
    .expect("ping") else {
        panic!("expected Pong");
    };
    assert!(capabilities.iter().any(|c| c == "companion_auth_v1"));
    assert!(capabilities.iter().any(|c| c == "groups_v1"));

    // Companion can call allowlisted RPCs (`WatchSnapshot`, `CreateGroup`, `ListGroups`).
    let RpcResult::WatchSnapshot(snap) = call_broker(
        &broker,
        SocketChannel::Broker,
        COMP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::WatchSnapshot,
    )
    .expect("companion watch snapshot") else {
        panic!("expected WatchSnapshot");
    };
    assert!(snap.companion_trusted);

    // Surface-scoped `op_id`: same `op_id` on Companion ("operator:companion") and OutsideTerminal ("operator") do NOT collide!
    call_broker(
        &broker,
        SocketChannel::Broker,
        COMP_PID,
        Some("shared-op-1"),
        CallerClaim::default(),
        RpcMethod::CreateGroup {
            name: "comp-group".to_string(),
            parent_group_id: None,
            description: String::new(),
        },
    )
    .expect("companion create group");
    call_broker(
        &broker,
        SocketChannel::Broker,
        OP_PID,
        Some("shared-op-1"),
        CallerClaim::default(),
        RpcMethod::CreateGroup {
            name: "term-group".to_string(),
            parent_group_id: None,
            description: String::new(),
        },
    )
    .expect("terminal create group with same op_id must not conflict");

    // Non-allowlisted / high-impact RPCs are EXPLICITLY DENIED (`ErrorCode::Forbidden`) from Companion!
    let forbidden_methods = vec![
        RpcMethod::ConfigSetGuardrails {
            mode: GuardrailMode::Yolo,
            confirmation_id: None,
        },
        RpcMethod::CompanionTrust {
            bundle_path: None,
            revoke: true,
            confirmation_id: None,
        },
        RpcMethod::SetUrgentAllowed {
            member_name: "alpha".to_string(),
            allowed: true,
            confirmation_id: None,
        },
        RpcMethod::BrbStart {
            reason: "test".to_string(),
            wait_secs: Some(60),
            then_cmd: None,
            client_id: None,
            confirmation_id: None,
        },
        RpcMethod::RecordExternalIntent {
            kind: "install".to_string(),
            target_paths: vec!["/tmp/x".to_string()],
            summary: "nope".to_string(),
            confirmation_id: None,
        },
        RpcMethod::JoinAs {
            name: Some("rogue".to_string()),
            target_session: None,
            reclaim: false,
            description: String::new(),
            confirmation_id: None,
        },
    ];
    for m in forbidden_methods {
        let err = call_broker(
            &broker,
            SocketChannel::Broker,
            COMP_PID,
            None,
            CallerClaim::default(),
            m.clone(),
        )
        .expect_err("non-allowlisted RPC must be forbidden for Companion");
        assert_eq!(err.code, ErrorCode::Forbidden, "method={m:?}");
    }

    // Rogue PID with unknown cdhash is rejected.
    let rogue_err = call_broker(
        &broker,
        SocketChannel::Broker,
        ROGUE_PID,
        None,
        CallerClaim::default(),
        RpcMethod::WatchSnapshot,
    )
    .expect_err("rogue pid must fail");
    assert_eq!(rogue_err.code, ErrorCode::NotOperatorTerminal);

    // Live Companion event stream is severed IMMEDIATELY on `companion trust --revoke` (`B1`)!
    let stream_req = RpcRequest::new(
        None,
        CallerClaim::default(),
        RpcMethod::StreamEvents { after_seq: 0 },
    );
    let stream_p = broker
        .authorize_operator_event_stream(peer(COMP_PID), &stream_req)
        .expect("authorize companion stream");
    assert!(stream_p.is_companion());
    let comp_sub = broker.event_hub().subscribe_with_kind(true);
    let term_sub = broker.event_hub().subscribe_with_kind(false);

    let RpcResult::CompanionTrust(revoked) = call_broker(
        &broker,
        SocketChannel::Broker,
        OP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::CompanionTrust {
            bundle_path: None,
            revoke: true,
            confirmation_id: None,
        },
    )
    .expect("revoke companion trust") else {
        panic!("expected CompanionTrust");
    };
    assert!(!revoked.enrolled);
    assert_eq!(revoked.disconnected_streams, 1);
    assert!(
        comp_sub.is_closed(),
        "Companion stream must be severed immediately"
    );
    assert!(
        comp_sub.recv_timeout(Duration::from_millis(50)).is_none(),
        "severed Companion stream must return None immediately"
    );
    assert!(
        !term_sub.is_closed(),
        "outside terminal stream must stay open"
    );

    // Subsequent Companion RPC fails closed!
    let post_revoke = call_broker(
        &broker,
        SocketChannel::Broker,
        COMP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::WatchSnapshot,
    )
    .expect_err("revoked companion must be denied");
    assert_eq!(post_revoke.code, ErrorCode::NotOperatorTerminal);

    // Verify TOCTOU bundle swap protection: change bundle cdhash after confirm -> rejected!
    let err_t = call_broker(
        &broker,
        SocketChannel::Broker,
        OP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::CompanionTrust {
            bundle_path: Some(
                "/Users/example/.local/share/callyard/CallyardCompanion.app".to_string(),
            ),
            revoke: false,
            confirmation_id: None,
        },
    )
    .expect_err("needs confirm");
    let cfm_rot = err_t.confirmation.expect("cfm");
    call_broker(
        &broker,
        SocketChannel::Broker,
        OP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::ConfirmDecision {
            confirmation_id: cfm_rot.confirmation_id.clone(),
            binding_sha256: cfm_rot.binding_sha256,
            decision: ConfirmationDecisionKind::Approve,
        },
    )
    .expect("confirm with binding");
    probe.set_bundle_cdhash("cdhash-tampered-after-confirm");
    let toctou_err = call_broker(
        &broker,
        SocketChannel::Broker,
        OP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::CompanionTrust {
            bundle_path: Some(
                "/Users/example/.local/share/callyard/CallyardCompanion.app".to_string(),
            ),
            revoke: false,
            confirmation_id: Some(cfm_rot.confirmation_id),
        },
    )
    .expect_err("tampered bundle after confirm must fail binding check");
    assert_eq!(toctou_err.code, ErrorCode::ConfirmationInvalid);
}

#[test]
fn m45a_groups_confirmations_surface_separation_binding_revoke_and_notifier_withdraw() {
    let clock = Arc::new(TestClock::new(1_700_000_000));
    let probe = Arc::new(M45aMockProbe::new(&[OP_PID], COMP_PID, "cdhash-comp-1"));
    let notifier = Arc::new(RecordingNotifier::new());
    let store = Arc::new(Store::open_in_memory().expect("store"));
    let broker = Broker::new(
        Arc::clone(&store),
        BrokerConfig {
            dangerously_skip_guardrails: false,
            operator_probe: probe,
            clock: Arc::clone(&clock) as Arc<dyn Clock>,
        },
    )
    .expect("broker")
    .with_notifier(Arc::clone(&notifier) as Arc<dyn NotifierBackend>);

    let _ = enroll_companion_in_standard(&broker);

    // Outside terminal triggers high-impact GuardrailsSet(Yolo) -> pending confirmation with full display_json.
    let err = call_broker(
        &broker,
        SocketChannel::Broker,
        OP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::ConfigSetGuardrails {
            mode: GuardrailMode::Yolo,
            confirmation_id: None,
        },
    )
    .expect_err("needs OOB confirm");
    assert_eq!(err.code, ErrorCode::ConfirmationRequired);
    let prompt = err.confirmation.expect("prompt");

    // Companion fetches full untruncated detail via `GetConfirmationDetail`.
    let RpcResult::ConfirmationDetail(detail) = call_broker(
        &broker,
        SocketChannel::Broker,
        COMP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::GetConfirmationDetail {
            confirmation_id: prompt.confirmation_id.clone(),
        },
    )
    .expect("get detail") else {
        panic!("expected ConfirmationDetail");
    };
    assert_eq!(detail.initiator_surface, "outside_terminal");
    assert!(detail.display_json.is_some());

    // Wrong binding digest fails closed!
    let bad_bind = call_broker(
        &broker,
        SocketChannel::Broker,
        COMP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::ConfirmDecision {
            confirmation_id: prompt.confirmation_id.clone(),
            binding_sha256: "wrong-sha".to_string(),
            decision: ConfirmationDecisionKind::Approve,
        },
    )
    .expect_err("wrong binding must fail");
    assert_eq!(bad_bind.code, ErrorCode::Forbidden);

    // Exact binding digest approves from Companion AND triggers async `withdraw_notification` (`I1`)!
    let RpcResult::ConfirmationDecided {
        status,
        approver_surface,
        ..
    } = call_broker(
        &broker,
        SocketChannel::Broker,
        COMP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::ConfirmDecision {
            confirmation_id: prompt.confirmation_id.clone(),
            binding_sha256: detail.binding_sha256,
            decision: ConfirmationDecisionKind::Approve,
        },
    )
    .expect("companion approve")
    else {
        panic!("expected ConfirmationDecided");
    };
    assert_eq!(status, "confirmed");
    assert_eq!(approver_surface, "companion");

    // Wait briefly for the spawned `withdraw_notification` thread.
    for _ in 0..20 {
        if notifier.withdrawn().contains(&prompt.confirmation_id) {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert!(
        notifier.withdrawn().contains(&prompt.confirmation_id),
        "CallyardNotifier withdraw must be invoked on confirmation resolution"
    );

    // Companion revokes the live unconsumed `confirmed` grant -> initiator can NO LONGER consume it!
    call_broker(
        &broker,
        SocketChannel::Broker,
        COMP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::RevokeConfirmation {
            confirmation_id: prompt.confirmation_id.clone(),
        },
    )
    .expect("revoke confirmed grant");

    let consumed_after_revoke = call_broker(
        &broker,
        SocketChannel::Broker,
        OP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::ConfigSetGuardrails {
            mode: GuardrailMode::Yolo,
            confirmation_id: Some(prompt.confirmation_id),
        },
    )
    .expect_err("revoked confirmation cannot be consumed");
    assert_eq!(consumed_after_revoke.code, ErrorCode::ConfirmationInvalid);

    // Single-tx `RecordExternalIntent` works cleanly with approved confirmation.
    let ext_err = call_broker(
        &broker,
        SocketChannel::Broker,
        OP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::RecordExternalIntent {
            kind: "dev_install".to_string(),
            target_paths: vec!["/Users/example/.claude/settings.json".to_string()],
            summary: "test install intent".to_string(),
            confirmation_id: None,
        },
    )
    .expect_err("needs confirm");
    let ext_cfm = ext_err.confirmation.expect("ext prompt");
    call_broker(
        &broker,
        SocketChannel::Broker,
        COMP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::ConfirmDecision {
            confirmation_id: ext_cfm.confirmation_id.clone(),
            binding_sha256: ext_cfm.binding_sha256,
            decision: ConfirmationDecisionKind::Approve,
        },
    )
    .expect("approve ext intent");
    let ext_ok = call_broker(
        &broker,
        SocketChannel::Broker,
        OP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::RecordExternalIntent {
            kind: "dev_install".to_string(),
            target_paths: vec!["/Users/example/.claude/settings.json".to_string()],
            summary: "test install intent".to_string(),
            confirmation_id: Some(ext_cfm.confirmation_id),
        },
    )
    .expect("record external intent");
    assert!(matches!(ext_ok, RpcResult::ExternalIntentRecorded { .. }));
}

#[test]
fn m45a_groups_ordered_committed_event_publisher_concurrent_writes() {
    let clock = Arc::new(TestClock::new(1_700_000_000));
    let probe = Arc::new(M45aMockProbe::new(&[OP_PID], COMP_PID, "cdhash-comp-1"));
    let store = Arc::new(Store::open_in_memory().expect("store"));
    let broker = Arc::new(
        Broker::new(
            Arc::clone(&store),
            BrokerConfig {
                dangerously_skip_guardrails: false,
                operator_probe: Arc::clone(&probe) as Arc<dyn OperatorProbe>,
                clock: Arc::clone(&clock) as Arc<dyn Clock>,
            },
        )
        .expect("broker"),
    );

    let _ = register_and_join(
        &broker,
        "claude",
        "sid-a",
        101,
        "alpha",
        serde_json::json!({}),
    );
    let sub = broker.event_hub().subscribe();

    // Launch concurrent writers producing both in-tx events (`message_sent`, `group_changed`)
    // and delivery transitions (`delivery_attempting`, `delivery_accepted`).
    let mut handles = Vec::new();
    for i in 0..4 {
        let b = Arc::clone(&broker);
        handles.push(thread::spawn(move || {
            for j in 0..5 {
                let _ = call_broker(
                    &b,
                    SocketChannel::Broker,
                    OP_PID,
                    None,
                    CallerClaim::default(),
                    RpcMethod::CreateGroup {
                        name: format!("grp-{i}-{j}"),
                        parent_group_id: None,
                        description: String::new(),
                    },
                );
            }
        }));
    }
    let deliverer = Arc::new(RecordingDeliverer::new());
    let b_ev = Arc::clone(&broker);
    let worker = DeliveryWorker::new(
        Arc::clone(broker.store()),
        Arc::clone(broker.barrier()),
        deliverer,
        "ord-worker",
        broker.daemon_gen(),
    )
    .with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
    .with_probe(probe)
    .with_event_notifier(Arc::new(move || b_ev.drain_committed_events()))
    .with_lane_filter(Some(DeliveryLane::Peer));

    let RpcResult::MessageSent { msg_id, .. } = call_broker(
        &broker,
        SocketChannel::Broker,
        OP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::Send {
            msg_type: MessageType::Fyi,
            recipients: vec!["@alpha".to_string()],
            body: "ordered event test".to_string(),
        },
    )
    .expect("send") else {
        panic!("expected MessageSent");
    };
    let _ = worker.step_once(clock.now_secs()).expect("worker step");

    for h in handles {
        h.join().expect("join writer");
    }
    broker.drain_committed_events();

    let mut seqs = Vec::new();
    let mut kinds_for_msg = Vec::new();
    while let Some(pkt) = sub.recv_timeout(Duration::from_millis(50)) {
        if let EventStreamPacket::Event(ev) = pkt {
            seqs.push(ev.seq);
            if ev.payload.get("msg_id").and_then(|v| v.as_str()) == Some(msg_id.as_str()) {
                kinds_for_msg.push(ev.event_kind);
            }
        }
    }

    assert!(
        seqs.len() >= 23,
        "expected >= 23 ordered events, got {}",
        seqs.len()
    );
    for win in seqs.windows(2) {
        assert_eq!(
            win[1],
            win[0] + 1,
            "event_log sequences must be strictly contiguous with zero skipped rows (`H3`), saw {} then {}",
            win[0],
            win[1]
        );
    }
    assert_eq!(
        kinds_for_msg,
        vec!["message_sent", "delivery_attempting", "delivery_accepted"],
        "committed-event publisher must guarantee message_sent < delivery_attempting < delivery_accepted"
    );
}

#[test]
fn m45a_groups_stale_safe_focus_member_expected_identity_and_window_not_raised() {
    let clock = Arc::new(TestClock::new(1_700_000_000));
    let probe = Arc::new(M45aMockProbe::new(&[OP_PID], COMP_PID, "cdhash-comp-1"));
    let runner = Arc::new(StubHostRunner::new());
    let store = Arc::new(Store::open_in_memory().expect("store"));
    let broker = Broker::new(
        Arc::clone(&store),
        BrokerConfig {
            dangerously_skip_guardrails: false,
            operator_probe: Arc::clone(&probe) as Arc<dyn OperatorProbe>,
            clock: Arc::clone(&clock) as Arc<dyn Clock>,
        },
    )
    .expect("broker")
    .with_host_runner(Arc::clone(&runner) as Arc<dyn CommandRunner>);

    let (conv_a, att_id, att_gen) = register_and_join(
        &broker,
        "claude",
        "sid-tmux-1",
        301,
        "alpha",
        serde_json::json!({
            "host_kind": "tmux",
            "host_instance": "/tmp/tmux.sock:999",
            "host_surface": "%1",
            "host_socket_path": "/tmp/tmux.sock",
            "host_workspace_id": "$1",
            "host_tab_id": "@1",
            "resume_cmd": "claude --resume sid-tmux-1"
        }),
    );
    let _ = store.update_attachment_host_surface(
        &att_id,
        "tmux",
        "/tmp/tmux.sock:999",
        "%1",
        &serde_json::json!({}),
        &serde_json::Map::new(),
        clock.now_secs(),
    );

    // 1. Stale expected_attachment_gen -> refused BEFORE touching host!
    let RpcResult::MemberFocused { outcome, .. } = call_broker(
        &broker,
        SocketChannel::Broker,
        OP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::FocusMember {
            member_name: "alpha".to_string(),
            expected_conversation_id: Some(conv_a.clone()),
            expected_membership_epoch: Some(1),
            expected_attachment_gen: Some(att_gen + 99),
        },
    )
    .expect("stale gen focus") else {
        panic!("expected MemberFocused");
    };
    assert_eq!(outcome, "stale_member_identity");
    assert_eq!(
        runner.focus_call_count(),
        0,
        "stale focus MUST NOT invoke host CLI"
    );

    // 2. Matching identity on detached tmux server -> honestly reports `selected_window_not_raised`!
    let RpcResult::MemberFocused { outcome, .. } = call_broker(
        &broker,
        SocketChannel::Broker,
        OP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::FocusMember {
            member_name: "alpha".to_string(),
            expected_conversation_id: Some(conv_a.clone()),
            expected_membership_epoch: Some(1),
            expected_attachment_gen: Some(att_gen),
        },
    )
    .expect("valid tmux focus") else {
        panic!("expected MemberFocused");
    };
    assert_eq!(outcome, "selected_window_not_raised");
    assert!(runner.focus_call_count() >= 1);

    // 3. Offline / ended session -> refuses with `session_offline` + `resume_cmd`!
    call_broker(
        &broker,
        SocketChannel::Hook,
        301,
        None,
        CallerClaim::default(),
        RpcMethod::SessionEnd {
            harness: "claude".to_string(),
            native_session_id: "sid-tmux-1".to_string(),
            reason: "exit".to_string(),
            root_pid: 301,
            agent_id: None,
        },
    )
    .expect("end session");
    let before_offline = runner.focus_call_count();
    let RpcResult::MemberFocused {
        outcome,
        resume_cmd,
        ..
    } = call_broker(
        &broker,
        SocketChannel::Broker,
        OP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::FocusMember {
            member_name: "alpha".to_string(),
            expected_conversation_id: Some(conv_a),
            expected_membership_epoch: Some(1),
            expected_attachment_gen: Some(att_gen),
        },
    )
    .expect("offline focus")
    else {
        panic!("expected MemberFocused");
    };
    assert_eq!(outcome, "session_offline");
    assert!(resume_cmd.is_some());
    assert_eq!(runner.focus_call_count(), before_offline);
}

#[test]
#[allow(clippy::too_many_lines)]
fn m45a_groups_audit_r1_regressions_brb_then_ceremony_revisions_mailbox_and_broadcast() {
    let clock = Arc::new(TestClock::new(1_700_000_000));
    let probe = Arc::new(M45aMockProbe::new(&[OP_PID], COMP_PID, "cdhash-comp-1"));
    let store = Arc::new(Store::open_in_memory().expect("store"));
    let broker = Broker::new(
        Arc::clone(&store),
        BrokerConfig {
            dangerously_skip_guardrails: true, // even in yolo mode, enrollment MUST NEVER be silent (`H6`)!
            operator_probe: Arc::clone(&probe) as Arc<dyn OperatorProbe>,
            clock: Arc::clone(&clock) as Arc<dyn Clock>,
        },
    )
    .expect("broker");

    // 1. `H6`: Even in `yolo` mode, `companion trust` requires explicit confirmation displaying
    // full `(bundle_path, signing_id, cdhash)` — NEVER silent!
    let yolo_err = call_broker(
        &broker,
        SocketChannel::Broker,
        OP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::CompanionTrust {
            bundle_path: Some(
                "/Users/example/.local/share/callyard/CallyardCompanion.app".to_string(),
            ),
            revoke: false,
            confirmation_id: None,
        },
    )
    .expect_err("companion trust MUST NOT be silent even in yolo mode (`H6`)");
    assert_eq!(yolo_err.code, ErrorCode::ConfirmationRequired);
    let cfm_prompt = yolo_err.confirmation.expect("prompt");
    assert!(cfm_prompt.summary.contains("dev.callyard.companion"));
    assert!(cfm_prompt.summary.contains("cdhash-comp-1"));

    // Enroll Companion using explicit binding, then verify outside-terminal same-surface approval
    // is REFUSED for non-enrollment high-impact controls once Companion is enrolled (`H6`)!
    call_broker(
        &broker,
        SocketChannel::Broker,
        OP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::ConfirmDecision {
            confirmation_id: cfm_prompt.confirmation_id.clone(),
            binding_sha256: cfm_prompt.binding_sha256,
            decision: ConfirmationDecisionKind::Approve,
        },
    )
    .expect("approve enrollment");
    call_broker(
        &broker,
        SocketChannel::Broker,
        OP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::CompanionTrust {
            bundle_path: Some(
                "/Users/example/.local/share/callyard/CallyardCompanion.app".to_string(),
            ),
            revoke: false,
            confirmation_id: Some(cfm_prompt.confirmation_id),
        },
    )
    .expect("commit enrollment");

    // 2. `H1` + `H6`: On a `standard`-mode broker with Companion enrolled, `brb --then` with a
    // long (>100 char) command stores FULL untruncated `then_cmd` in `display_json`, refuses
    // same-surface outside-terminal approval while Companion is enrolled, and allows Companion
    // approval after inspecting full payload!
    let std_store = Arc::new(Store::open_in_memory().expect("std store"));
    let std_broker = Broker::new(
        Arc::clone(&std_store),
        BrokerConfig {
            dangerously_skip_guardrails: false,
            operator_probe: Arc::clone(&probe) as Arc<dyn OperatorProbe>,
            clock: Arc::clone(&clock) as Arc<dyn Clock>,
        },
    )
    .expect("std broker");
    let _ = enroll_companion_in_standard(&std_broker);

    let long_then = format!(
        "echo {} && rm -rf /tmp/safe-marker",
        "harmless-prefix-".repeat(8)
    );
    assert!(long_then.len() > 100);
    let brb_err = call_broker(
        &std_broker,
        SocketChannel::Broker,
        OP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::BrbStart {
            reason: "upgrade".to_string(),
            wait_secs: Some(30),
            then_cmd: Some(long_then.clone()),
            client_id: Some("cli-1".to_string()),
            confirmation_id: None,
        },
    )
    .expect_err("brb --then must require confirmation in standard mode");
    assert_eq!(brb_err.code, ErrorCode::ConfirmationRequired);
    let brb_cfm = brb_err.confirmation.expect("brb cfm");

    let RpcResult::ConfirmationDetail(det) = call_broker(
        &std_broker,
        SocketChannel::Broker,
        COMP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::GetConfirmationDetail {
            confirmation_id: brb_cfm.confirmation_id.clone(),
        },
    )
    .expect("get brb detail") else {
        panic!("expected ConfirmationDetail");
    };
    let stored_then = det
        .display_json
        .as_ref()
        .and_then(|v| v.get("details"))
        .and_then(|d| d.get("then_cmd"))
        .and_then(|s| s.as_str())
        .expect("full then_cmd must be stored in display_json (`H1`)");
    assert_eq!(stored_then, long_then);

    // Same-surface outside-terminal approval MUST be refused while Companion is enrolled (`H6`)!
    let self_approve = call_broker(
        &std_broker,
        SocketChannel::Broker,
        OP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::ConfirmDecision {
            confirmation_id: brb_cfm.confirmation_id.clone(),
            binding_sha256: brb_cfm.binding_sha256.clone(),
            decision: ConfirmationDecisionKind::Approve,
        },
    )
    .expect_err("outside terminal cannot self-approve when Companion is enrolled (`H6`)");
    assert_eq!(self_approve.code, ErrorCode::Forbidden);

    // Companion approves cleanly!
    let brb_cfm_id_for_check = brb_cfm.confirmation_id.clone();
    call_broker(
        &std_broker,
        SocketChannel::Broker,
        COMP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::ConfirmDecision {
            confirmation_id: brb_cfm.confirmation_id,
            binding_sha256: brb_cfm.binding_sha256,
            decision: ConfirmationDecisionKind::Approve,
        },
    )
    .expect("Companion approves brb --then");

    // 3. `M11`: `ReorderGroups` enforces `expected_group_revisions`, rejects unknown IDs,
    // and `leave` bumps group revision so stale `SetGroupMembers` is rejected!
    let RpcResult::Group(parent) = call_broker(
        &broker,
        SocketChannel::Broker,
        OP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::CreateGroup {
            name: "eng".to_string(),
            parent_group_id: None,
            description: "team".to_string(),
        },
    )
    .expect("create eng") else {
        panic!("expected Group");
    };
    let RpcResult::Group(child) = call_broker(
        &broker,
        SocketChannel::Broker,
        OP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::CreateGroup {
            name: "backend".to_string(),
            parent_group_id: Some(parent.group_id.clone()),
            description: "api".to_string(),
        },
    )
    .expect("create backend") else {
        panic!("expected Group");
    };

    // `H5`: Move nested group to root via `parent_group_id: Some(None)` works end-to-end!
    let RpcResult::Group(moved_root) = call_broker(
        &broker,
        SocketChannel::Broker,
        OP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::UpdateGroup {
            group_id: child.group_id.clone(),
            name: None,
            parent_group_id: Some(None),
            description: None,
            expected_revision: child.revision,
        },
    )
    .expect("move child to root") else {
        panic!("expected Group");
    };
    assert_eq!(moved_root.parent_group_id, None);

    // Reorder missing revision -> rejected; unknown ID -> rejected; matching revision -> succeeds!
    assert!(
        call_broker(
            &broker,
            SocketChannel::Broker,
            OP_PID,
            None,
            CallerClaim::default(),
            RpcMethod::ReorderGroups {
                group_orders: vec![(moved_root.group_id.clone(), 5)],
                member_orders: Vec::new(),
                expected_group_revisions: Vec::new(),
            },
        )
        .is_err()
    );
    assert!(
        call_broker(
            &broker,
            SocketChannel::Broker,
            OP_PID,
            None,
            CallerClaim::default(),
            RpcMethod::ReorderGroups {
                group_orders: vec![("grp-nonexistent".to_string(), 1)],
                member_orders: Vec::new(),
                expected_group_revisions: vec![("grp-nonexistent".to_string(), 1)],
            },
        )
        .is_err()
    );
    call_broker(
        &broker,
        SocketChannel::Broker,
        OP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::ReorderGroups {
            group_orders: vec![(moved_root.group_id.clone(), 5)],
            member_orders: Vec::new(),
            expected_group_revisions: vec![(moved_root.group_id.clone(), moved_root.revision)],
        },
    )
    .expect("reorder with matching revision");

    // 4. `M11` lifecycle revision bumps: add members a, b, c to `eng`, verify `leave` bumps
    // `eng.revision` (causing stale `SetGroupMembers` to fail), AND verify member reorder
    // enforces `expected_group_revisions` (`R2-Low12`)!
    let (_a_cid, _, _) = register_and_join(
        &broker,
        "claude",
        "sid-a",
        41001,
        "alpha",
        serde_json::json!({}),
    );
    let (_b_cid, _, _) = register_and_join(
        &broker,
        "codex",
        "sid-b",
        41002,
        "beta",
        serde_json::json!({}),
    );
    let (c_cid, _, _) = register_and_join(
        &broker,
        "claude",
        "sid-c",
        41003,
        "gamma",
        serde_json::json!({}),
    );
    let (d_cid, _, _) = register_and_join(
        &broker,
        "codex",
        "sid-d",
        41004,
        "delta",
        serde_json::json!({}),
    );
    let RpcResult::Group(eng_with_mems) = call_broker(
        &broker,
        SocketChannel::Broker,
        OP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::SetGroupMembers {
            group_id: parent.group_id.clone(),
            conversation_ids: vec![c_cid.clone(), d_cid.clone()],
            expected_revision: parent.revision,
        },
    )
    .expect("assign gamma, delta to eng") else {
        panic!("expected Group");
    };
    let rev_before_leave = eng_with_mems.revision;

    // R2-Low12: Reordering a grouped member WITHOUT `expected_group_revisions` fails!
    assert!(
        call_broker(
            &broker,
            SocketChannel::Broker,
            OP_PID,
            None,
            CallerClaim::default(),
            RpcMethod::ReorderGroups {
                group_orders: Vec::new(),
                member_orders: vec![(c_cid.clone(), 10)],
                expected_group_revisions: Vec::new(),
            },
        )
        .is_err()
    );

    // R3-Medium1: Multi-member sibling swap inside ONE group (plus combined group+member reorder)
    // MUST succeed with a single `expected_group_revisions` entry and bump `eng.revision` ONCE!
    let RpcResult::GroupsReordered {
        updated_groups,
        updated_members,
    } = call_broker(
        &broker,
        SocketChannel::Broker,
        OP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::ReorderGroups {
            group_orders: vec![(parent.group_id.clone(), 3)],
            member_orders: vec![(d_cid.clone(), 0), (c_cid.clone(), 1)],
            expected_group_revisions: vec![(parent.group_id.clone(), rev_before_leave)],
        },
    )
    .expect("R3-Medium1: multi-sibling swap + group reorder inside same group must succeed")
    else {
        panic!("expected GroupsReordered");
    };
    assert_eq!(updated_groups, 1);
    assert_eq!(updated_members, 2);
    let RpcResult::GroupsList {
        groups: after_swap_grps,
    } = call_broker(
        &broker,
        SocketChannel::Broker,
        OP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::ListGroups,
    )
    .expect("list groups after swap")
    else {
        panic!("expected GroupsList");
    };
    let eng_after_swap = after_swap_grps
        .iter()
        .find(|g| g.group_id == parent.group_id)
        .expect("eng group");
    assert_eq!(
        eng_after_swap.revision,
        rev_before_leave + 1,
        "R3-Medium1: combined group + 2-sibling reorder must bump revision exactly once"
    );
    let rev_before_leave = eng_after_swap.revision;

    // 5. `M8`: In yard {alpha, beta, gamma, delta}, alpha replies to beta's message AND adds
    // `@eng` (gamma, delta) — the FINAL deduplicated recipient set {beta, gamma, delta} covers
    // every eligible member, so it MUST classify as a broadcast and respect broadcast caps!
    let send_beta_m = RpcMethod::Send {
        msg_type: MessageType::Fyi,
        recipients: vec!["@alpha".to_string()],
        body: "ping alpha".to_string(),
    };
    let beta_claim = mint_call_ticket(&broker, "codex", "sid-b", 41002, "tu-b-send", &send_beta_m);
    let RpcResult::MessageSent {
        short_id: beta_msg_sid,
        ..
    } = call_broker(
        &broker,
        SocketChannel::Broker,
        41002,
        None,
        beta_claim,
        send_beta_m,
    )
    .expect("beta sends to alpha")
    else {
        panic!("expected MessageSent");
    };
    // Default broadcast burst cap is 3 per 300s -> 1st..3rd full-yard replies succeed, 4th hits cap!
    for i in 0..3 {
        let rep_m = RpcMethod::Reply {
            target_short_id: beta_msg_sid.clone(),
            body: format!("full-yard reply {i}"),
            note: None,
            extra_recipients: vec!["@eng".to_string()],
        };
        let a_claim = mint_call_ticket(
            &broker,
            "claude",
            "sid-a",
            41001,
            &format!("tu-a-bcast-{i}"),
            &rep_m,
        );
        call_broker(&broker, SocketChannel::Broker, 41001, None, a_claim, rep_m)
            .expect("within broadcast cap");
    }
    let bcast_4 = RpcMethod::Reply {
        target_short_id: beta_msg_sid,
        body: "4th full-yard reply must hit broadcast cap".to_string(),
        note: None,
        extra_recipients: vec!["@eng".to_string()],
    };
    let a_claim_4 = mint_call_ticket(&broker, "claude", "sid-a", 41001, "tu-a-bcast-4", &bcast_4);
    let bcast_err = call_broker(
        &broker,
        SocketChannel::Broker,
        41001,
        None,
        a_claim_4,
        bcast_4,
    )
    .expect_err(
        "M8: reply whose final deduplicated set covers entire yard must enforce broadcast cap",
    );
    assert_eq!(bcast_err.code, ErrorCode::RateLimited);

    // 6. `M7`: Operator mailbox per-sender sliding-window cap (20/60s) isolates looping sender `alpha`
    // so `beta` can still reply to the operator cleanly!
    let RpcResult::MessageSent {
        short_id: op_sid, ..
    } = call_broker(
        &broker,
        SocketChannel::Broker,
        OP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::Send {
            msg_type: MessageType::Fyi,
            recipients: vec!["@alpha".to_string(), "@beta".to_string()],
            body: "operator broadcast check".to_string(),
        },
    )
    .expect("operator sends")
    else {
        panic!("expected MessageSent");
    };
    for i in 0..20 {
        let mb_m = RpcMethod::Reply {
            target_short_id: op_sid.clone(),
            body: format!("alpha mailbox reply {i}"),
            note: None,
            extra_recipients: Vec::new(),
        };
        let a_claim = mint_call_ticket(
            &broker,
            "claude",
            "sid-a",
            41001,
            &format!("tu-a-mb-{i}"),
            &mb_m,
        );
        call_broker(&broker, SocketChannel::Broker, 41001, None, a_claim, mb_m)
            .expect("within per-sender mailbox window");
    }
    let mb_21 = RpcMethod::Reply {
        target_short_id: op_sid.clone(),
        body: "21st alpha mailbox reply must hit per-sender cap".to_string(),
        note: None,
        extra_recipients: Vec::new(),
    };
    let a_claim_21 = mint_call_ticket(&broker, "claude", "sid-a", 41001, "tu-a-mb-21", &mb_21);
    let m7_err = call_broker(
        &broker,
        SocketChannel::Broker,
        41001,
        None,
        a_claim_21,
        mb_21,
    )
    .expect_err("M7: 21st operator mailbox reply from same sender within 60s must be rate limited");
    assert_eq!(m7_err.code, ErrorCode::RateLimited);

    // Beta is completely unaffected by alpha's mailbox flood!
    let mb_beta = RpcMethod::Reply {
        target_short_id: op_sid,
        body: "beta reply still succeeds despite alpha flood".to_string(),
        note: None,
        extra_recipients: Vec::new(),
    };
    let b_claim_ok = mint_call_ticket(&broker, "codex", "sid-b", 41002, "tu-b-mb-ok", &mb_beta);
    call_broker(
        &broker,
        SocketChannel::Broker,
        41002,
        None,
        b_claim_ok,
        mb_beta,
    )
    .expect("M7: other sender's operator reply must not be blocked");

    // 7. `M11`: Leaving `delta` bumps `eng.revision`, rejecting stale `SetGroupMembers`!
    call_broker(
        &broker,
        SocketChannel::Broker,
        OP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::Leave {
            for_member: Some("delta".to_string()),
            confirmation_id: None,
        },
    )
    .expect("leave delta");
    assert!(
        call_broker(
            &broker,
            SocketChannel::Broker,
            OP_PID,
            None,
            CallerClaim::default(),
            RpcMethod::SetGroupMembers {
                group_id: parent.group_id.clone(),
                conversation_ids: vec![c_cid],
                expected_revision: rev_before_leave,
            },
        )
        .is_err(),
        "M11: leave must bump group revision so stale SetGroupMembers fails"
    );

    // 8. `R2-High1`: While Companion is enrolled on `std_broker`, `notifier_banner` Approve is REFUSED
    // (even on non-truncated actions), while `notifier_banner` Deny succeeds!
    let RpcResult::ConfirmationDetail(_) = call_broker(
        &std_broker,
        SocketChannel::Broker,
        COMP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::GetConfirmationDetail {
            confirmation_id: brb_cfm_id_for_check.clone(),
        },
    )
    .expect("read confirmed brb detail") else {
        panic!("expected ConfirmationDetail");
    };
    let (guard_cfm, _) = std_broker
        .store()
        .create_or_reuse_pending_confirmation_v5(
            "guardrails",
            "sha-guard-banner-test",
            "set guardrails to relaxed",
            "{}",
            &serde_json::json!({"mode": "relaxed", "complete": true, "banner_truncated": false}),
            "outside_terminal",
            1_700_000_500,
            300,
        )
        .expect("create guardrails cfm");
    assert!(
        std_broker
            .store()
            .decide_confirmation_v5(
                &guard_cfm.confirmation_id,
                Some("sha-guard-banner-test"),
                ConfirmationDecisionKind::Approve,
                "notifier_banner",
                std::process::id(),
                true,
                1_700_000_501,
            )
            .is_err(),
        "R2-High1: notifier_banner Approve MUST fail while Companion is enrolled"
    );
    std_broker
        .store()
        .decide_confirmation_v5(
            &guard_cfm.confirmation_id,
            Some("sha-guard-banner-test"),
            ConfirmationDecisionKind::Deny,
            "notifier_banner",
            std::process::id(),
            true,
            1_700_000_502,
        )
        .expect("notifier_banner Deny still allowed");
}

#[test]
fn m45a_groups_notifier_banner_active_blocks_then_unavailable_unblocks_terminal_fallback() {
    use std::sync::mpsc;

    struct BlockingApproveCapableNotifier {
        entered_tx: Mutex<Option<mpsc::Sender<()>>>,
        release_rx: Mutex<Option<mpsc::Receiver<()>>>,
    }

    impl NotifierBackend for BlockingApproveCapableNotifier {
        fn supports_interactive_confirmation(&self) -> bool {
            true
        }

        fn send_alert(&self, _alert: &BasicAlert) -> NotifyDispatchOutcome {
            NotifyDispatchOutcome::Submitted {
                route: "mock".to_string(),
                detail: None,
            }
        }

        fn prompt_confirmation(&self, _notice: &ConfirmationNotice) -> ConfirmationOutcome {
            if let Some(tx) = self.entered_tx.lock().expect("entered_tx").take() {
                let _ = tx.send(());
            }
            if let Some(rx) = self.release_rx.lock().expect("release_rx").take() {
                let _ = rx.recv_timeout(Duration::from_secs(5));
            }
            ConfirmationOutcome::Unavailable("notifications turned off".to_string())
        }
    }

    let store = Arc::new(Store::open_in_memory().expect("store"));
    let clock = Arc::new(TestClock::new(1_700_000_000));
    let probe = Arc::new(M45aMockProbe::new(&[OP_PID], COMP_PID, "cdhash-x"));
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let notifier = Arc::new(BlockingApproveCapableNotifier {
        entered_tx: Mutex::new(Some(entered_tx)),
        release_rx: Mutex::new(Some(release_rx)),
    });
    let broker = Broker::new(
        store,
        BrokerConfig {
            dangerously_skip_guardrails: false,
            operator_probe: probe,
            clock,
        },
    )
    .expect("broker")
    .with_notifier(notifier);

    // 1. Trigger a non-truncated confirmation (`guardrails`) from `OutsideTerminal` with NO Companion
    //    enrolled while an approve-capable notifier banner is actively waiting!
    let req_err = call_broker(
        &broker,
        SocketChannel::Broker,
        OP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::ConfigSetGuardrails {
            mode: GuardrailMode::Relaxed,
            confirmation_id: None,
        },
    )
    .expect_err("standard mode requires OOB confirmation");
    assert_eq!(req_err.code, ErrorCode::ConfirmationRequired);
    let cfm = req_err.confirmation.expect("prompt");

    // Wait until the notifier banner thread is actively holding the prompt.
    entered_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("notifier banner prompt started");

    // 2. While the approve-capable banner is ACTIVE, same-surface terminal approval MUST be refused!
    let active_err = call_broker(
        &broker,
        SocketChannel::Broker,
        OP_PID,
        None,
        CallerClaim::default(),
        RpcMethod::Confirm {
            confirmation_id: cfm.confirmation_id.clone(),
        },
    )
    .expect_err(
        "R3-Medium2: same-surface terminal approval must fail while banner is actively waiting",
    );
    assert_eq!(active_err.code, ErrorCode::Forbidden);

    // 3. Release the notifier banner so it returns `Unavailable` -> wait briefly -> outside-terminal
    //    fallback MUST now succeed cleanly with ZERO deadlock!
    release_tx.send(()).expect("release banner");
    let mut approved = false;
    for _ in 0..40 {
        if call_broker(
            &broker,
            SocketChannel::Broker,
            OP_PID,
            None,
            CallerClaim::default(),
            RpcMethod::ConfirmDecision {
                confirmation_id: cfm.confirmation_id.clone(),
                binding_sha256: cfm.binding_sha256.clone(),
                decision: ConfirmationDecisionKind::Approve,
            },
        )
        .is_ok()
        {
            approved = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(
        approved,
        "R3-Medium2: outside-terminal fallback must succeed once banner becomes Unavailable"
    );
}
