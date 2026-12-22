//! Milestone `M2a-05`: Deterministic fake-adapter failure, inbox-only, dispatch-barrier,
//! cold-start-YOLO, retention-sweep, channel-isolation, idempotent-retry, fast-fail, and
//! HTTP-over-UDS / WS-over-UDS tests (`ADR-0004`..`ADR-0009`).
//!
//! Zero ignored tests. Every test exercises the production `Broker`, `Store`, `DispatchBarrier`,
//! `DeliveryWorker`, `PluginHub`, and `CodexDeliverer` code paths.

#![allow(clippy::too_many_lines)]

use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use callyard_daemon::{
    Broker, BrokerConfig, Clock, DaemonServer, DeliveryWorker, OperatorProbe,
    OperatorTerminalVerdict, PeerCreds, ServerConfig, SocketChannel, StepOutcome, WorkerStepHooks,
    current_euid,
};
use callyard_harnesses::{DeliveryAttemptOutcome, DeliveryDispatch, HarnessDeliverer};
use callyard_protocol::{
    CallerClaim, DeliveryStatus, ErrorCode, GuardrailMode, HoldFlags, MessageType,
    PluginAckRequest, PluginCmdRequest, PluginCmdResponse, PluginHelloRequest, PluginHelloResponse,
    PluginOutboundEvent, RpcMethod, RpcRequest, RpcResult, canonical_request_digest,
};
use callyard_store::{ClaimedDelivery, DeliveryLane, Store, StoreError};

// ---------------------------------------------------------------------------
// Deterministic test harness primitives
// ---------------------------------------------------------------------------

struct ManualClock {
    now: AtomicI64,
}

impl ManualClock {
    fn new(start: i64) -> Self {
        Self {
            now: AtomicI64::new(start),
        }
    }

    fn advance(&self, delta_secs: i64) -> i64 {
        self.now.fetch_add(delta_secs, Ordering::SeqCst) + delta_secs
    }
}

impl Clock for ManualClock {
    fn now_secs(&self) -> i64 {
        self.now.load(Ordering::SeqCst)
    }
}

struct MockProbe {
    current: OperatorTerminalVerdict,
    operator_pids: Vec<u32>,
    ancestry: HashMap<u32, u32>, // child -> parent
    invalid_harness_pids: HashSet<u32>,
    non_callyard_pids: HashSet<u32>,
    dead_pids: Arc<Mutex<HashSet<u32>>>,
}

impl MockProbe {
    fn standard_operator(op_pid: u32) -> Self {
        Self {
            current: OperatorTerminalVerdict::allowed(100, "/dev/ttys001"),
            operator_pids: vec![op_pid],
            ancestry: HashMap::new(),
            invalid_harness_pids: HashSet::new(),
            non_callyard_pids: HashSet::new(),
            dead_pids: Arc::new(Mutex::new(HashSet::new())),
        }
    }

    fn with_current(mut self, verdict: OperatorTerminalVerdict) -> Self {
        self.current = verdict;
        self
    }

    fn with_child(mut self, child_pid: u32, parent_pid: u32) -> Self {
        self.ancestry.insert(child_pid, parent_pid);
        self
    }

    fn with_invalid_harness_pid(mut self, pid: u32) -> Self {
        self.invalid_harness_pids.insert(pid);
        self
    }

    fn with_non_callyard_pid(mut self, pid: u32) -> Self {
        self.non_callyard_pids.insert(pid);
        self
    }

    fn with_dead_pids(mut self, dead: Arc<Mutex<HashSet<u32>>>) -> Self {
        self.dead_pids = dead;
        self
    }
}

impl OperatorProbe for MockProbe {
    fn check_current_process(&self) -> OperatorTerminalVerdict {
        self.current.clone()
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

    fn is_self_callyard_binary(&self, pid: u32) -> bool {
        !self.non_callyard_pids.contains(&pid)
    }

    fn is_pid_alive(&self, pid: u32) -> bool {
        !self
            .dead_pids
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(&pid)
    }
}

type DeliverFn = Box<dyn Fn(&DeliveryDispatch) -> DeliveryAttemptOutcome + Send>;

#[derive(Clone)]
struct FakeDeliverer {
    writes: Arc<Mutex<Vec<DeliveryDispatch>>>,
    behavior: Arc<Mutex<DeliverFn>>,
}

impl FakeDeliverer {
    fn accepting() -> Self {
        Self::with_fn(|d| DeliveryAttemptOutcome::Accepted {
            native_corr_id: Some(format!("fake-corr:{}", d.attempt_id)),
            guidance_delivered: d.restore_guidance,
        })
    }

    fn with_fn<F>(f: F) -> Self
    where
        F: Fn(&DeliveryDispatch) -> DeliveryAttemptOutcome + Send + 'static,
    {
        Self {
            writes: Arc::new(Mutex::new(Vec::new())),
            behavior: Arc::new(Mutex::new(Box::new(f))),
        }
    }

    fn recorded_writes(&self) -> Vec<DeliveryDispatch> {
        self.writes.lock().expect("writes lock").clone()
    }
}

impl HarnessDeliverer for FakeDeliverer {
    fn deliver(&self, dispatch: &DeliveryDispatch) -> DeliveryAttemptOutcome {
        self.writes
            .lock()
            .expect("writes lock")
            .push(dispatch.clone());
        let f = self.behavior.lock().expect("behavior lock");
        f(dispatch)
    }
}

struct SessionCreds {
    conversation_id: String,
    attachment_id: String,
    hook_token: String,
    native_sid: String,
    harness: String,
    pid: u32,
    tool_seq: Arc<AtomicUsize>,
}

impl Clone for SessionCreds {
    fn clone(&self) -> Self {
        Self {
            conversation_id: self.conversation_id.clone(),
            attachment_id: self.attachment_id.clone(),
            hook_token: self.hook_token.clone(),
            native_sid: self.native_sid.clone(),
            harness: self.harness.clone(),
            pid: self.pid,
            tool_seq: Arc::clone(&self.tool_seq),
        }
    }
}

impl SessionCreds {
    fn peer(&self) -> PeerCreds {
        PeerCreds {
            uid: current_euid(),
            pid: self.pid,
        }
    }

    fn next_tool_use_id(&self) -> String {
        let n = self.tool_seq.fetch_add(1, Ordering::SeqCst);
        format!("tu-{}-{n}", self.native_sid)
    }

    /// Executes a member RPC using the exact real production auth path for this harness:
    /// - Claude: mints single-use `call_ticket` on `hook.sock`, then executes on `broker.sock`.
    /// - Codex: executes outside-sandbox relay on `hook.sock` with single-use `tool_use_id`.
    fn call(
        &self,
        broker: &Broker,
        op_id: Option<&str>,
        method: RpcMethod,
    ) -> Result<RpcResult, callyard_protocol::RpcError> {
        if self.harness == "claude" {
            let digest = canonical_request_digest(&method).expect("digest");
            let minted = broker
                .handle_request_on(
                    SocketChannel::Hook,
                    self.peer(),
                    &RpcRequest::new(
                        None,
                        CallerClaim {
                            harness: Some("claude".to_string()),
                            native_session_id: Some(self.native_sid.clone()),
                            attachment_id: Some(self.attachment_id.clone()),
                            ..CallerClaim::default()
                        },
                        RpcMethod::AuthorizeCall {
                            harness: "claude".to_string(),
                            native_session_id: self.native_sid.clone(),
                            attachment_id: Some(self.attachment_id.clone()),
                            tool_use_id: self.next_tool_use_id(),
                            command_sha256: digest,
                            agent_id: None,
                            ttl_secs: Some(60),
                        },
                    ),
                )
                .into_result()?;
            let RpcResult::CallTicket { ticket, .. } = minted else {
                panic!("expected CallTicket");
            };
            broker
                .handle_request_on(
                    SocketChannel::Broker,
                    self.peer(),
                    &RpcRequest::new(
                        op_id.map(ToString::to_string),
                        CallerClaim {
                            call_ticket: Some(ticket),
                            ..CallerClaim::default()
                        },
                        method,
                    ),
                )
                .into_result()
        } else {
            broker
                .handle_request_on(
                    SocketChannel::Hook,
                    self.peer(),
                    &RpcRequest::new(
                        op_id.map(ToString::to_string),
                        CallerClaim {
                            harness: Some("codex".to_string()),
                            native_session_id: Some(self.native_sid.clone()),
                            attachment_id: Some(self.attachment_id.clone()),
                            tool_use_id: Some(self.next_tool_use_id()),
                            ..CallerClaim::default()
                        },
                        method,
                    ),
                )
                .into_result()
        }
    }
}

fn op_peer(pid: u32) -> PeerCreds {
    PeerCreds {
        uid: current_euid(),
        pid,
    }
}

fn register_and_join(
    broker: &Broker,
    op_pid: u32,
    harness: &str,
    native_sid: &str,
    member_name: &str,
    root_pid: u32,
) -> SessionCreds {
    let reg = broker
        .handle_request_on(
            SocketChannel::Hook,
            PeerCreds {
                uid: current_euid(),
                pid: root_pid,
            },
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::RegisterSession {
                    harness: harness.to_string(),
                    profile_ns: "default".to_string(),
                    native_session_id: native_sid.to_string(),
                    root_pid,
                    harness_version: "2.1.0".to_string(),
                    sandbox_mode: "sandbox-enabled".to_string(),
                    permission_mode: "default".to_string(),
                    cwd: "/tmp/ws".to_string(),
                    git_branch: Some("main".to_string()),
                    model: None,
                    endpoint_meta: serde_json::json!({}),
                    agent_id: None,
                    start_source: None,
                    derived_from_session_id: None,
                },
            ),
        )
        .into_result()
        .expect("register session");

    let RpcResult::RegisteredSession {
        conversation_id,
        attachment_id,
        hook_token,
        ..
    } = reg
    else {
        panic!("expected RegisteredSession");
    };

    broker
        .handle_request(
            op_peer(op_pid),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::JoinAs {
                    name: Some(member_name.to_string()),
                    target_session: Some(native_sid.to_string()),
                    reclaim: false,
                    description: format!("member {member_name}"),
                    confirmation_id: None,
                },
            ),
        )
        .into_result()
        .expect("operator join");

    SessionCreds {
        conversation_id,
        attachment_id,
        hook_token,
        native_sid: native_sid.to_string(),
        harness: harness.to_string(),
        pid: root_pid,
        tool_seq: Arc::new(AtomicUsize::new(1)),
    }
}

// ---------------------------------------------------------------------------
// 1. m2a_idempotency_lost_ack_and_op_lookup
// ---------------------------------------------------------------------------

#[test]
fn m2a_idempotency_lost_ack_and_op_lookup() {
    let store = Arc::new(Store::open_in_memory().expect("store"));
    let clock = Arc::new(ManualClock::new(1_700_000_000));
    let op_pid = 9001;
    let broker = Broker::new(
        Arc::clone(&store),
        BrokerConfig {
            dangerously_skip_guardrails: false,
            operator_probe: Arc::new(MockProbe::standard_operator(op_pid)),
            clock: Arc::clone(&clock) as Arc<dyn Clock>,
        },
    )
    .expect("broker");

    let alpha = register_and_join(&broker, op_pid, "claude", "sid-alpha", "alpha", 1001);
    let beta = register_and_join(&broker, op_pid, "codex", "sid-beta", "beta", 1002);

    // 1. Initial send to `@all` with `op_id = "op-send-1"` commits; simulate client losing the ack.
    let send_method = RpcMethod::Send {
        msg_type: MessageType::Fyi,
        recipients: vec!["@all".to_string()],
        body: "status update 1".to_string(),
    };
    let first = alpha
        .call(&broker, Some("op-send-1"), send_method.clone())
        .expect("first send");
    let RpcResult::MessageSent {
        msg_id: first_msg_id,
        short_id: first_short_id,
        recipients: first_recipients,
        delivery_ids: first_dlvs,
        ..
    } = first.clone()
    else {
        panic!("expected MessageSent");
    };
    assert_eq!(first_recipients, vec!["beta".to_string()]);
    assert_eq!(first_dlvs.len(), 1);

    // 2. A new member `@gamma` joins BEFORE the client retries the lost-ack `op_id`.
    let _gamma = register_and_join(&broker, op_pid, "codex", "sid-gamma", "gamma", 1003);

    // 3. Retry with the SAME `op_id` and SAME request -> MUST return original frozen result
    //    (recipients = ["beta"], NOT including "@gamma")!
    let replayed = alpha
        .call(&broker, Some("op-send-1"), send_method.clone())
        .expect("replayed send");
    assert_eq!(replayed, first);

    // 4. Reusing `op-send-1` with a DIFFERENT body (mismatched digest) -> MUST FAIL!
    let conflict_err = alpha
        .call(
            &broker,
            Some("op-send-1"),
            RpcMethod::Send {
                msg_type: MessageType::Fyi,
                recipients: vec!["@all".to_string()],
                body: "tampered different body".to_string(),
            },
        )
        .expect_err("mismatched digest must fail");
    assert_eq!(conflict_err.code, ErrorCode::IdempotencyConflict);

    // 5. Fresh `op_id` creates a brand-new message reaching BOTH `@beta` and `@gamma`!
    let second = alpha
        .call(&broker, Some("op-send-2"), send_method)
        .expect("fresh op_id send");
    let RpcResult::MessageSent {
        msg_id: second_msg_id,
        short_id: second_short_id,
        recipients: second_recipients,
        ..
    } = second
    else {
        panic!("expected MessageSent");
    };
    assert_ne!(second_msg_id, first_msg_id);
    assert_ne!(second_short_id, first_short_id);
    assert_eq!(
        second_recipients,
        vec!["beta".to_string(), "gamma".to_string()]
    );

    // 6. `callyard op <op_id>` recovers original result for `@alpha`, and is invisible to `@beta`!
    let lookup_alpha = alpha
        .call(
            &broker,
            None,
            RpcMethod::OpLookup {
                op_id: "op-send-1".to_string(),
            },
        )
        .expect("alpha op lookup");
    assert_eq!(
        lookup_alpha,
        RpcResult::OpResult {
            op_id: "op-send-1".to_string(),
            found: true,
            cached_result: Some(Box::new(first)),
        }
    );

    let lookup_beta = beta
        .call(
            &broker,
            None,
            RpcMethod::OpLookup {
                op_id: "op-send-1".to_string(),
            },
        )
        .expect("beta op lookup");
    assert_eq!(
        lookup_beta,
        RpcResult::OpResult {
            op_id: "op-send-1".to_string(),
            found: false,
            cached_result: None,
        }
    );
}

// ---------------------------------------------------------------------------
// 2. m2a_crash_claimed_recovers_to_stored
// ---------------------------------------------------------------------------

struct CrashInClaimedHook;

impl WorkerStepHooks for CrashInClaimedHook {
    fn after_claim(&self, _claimed: &ClaimedDelivery) -> bool {
        false
    }
}

#[test]
fn m2a_crash_claimed_recovers_to_stored() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("callyard.db");
    let clock = Arc::new(ManualClock::new(1_700_000_000));
    let op_pid = 9002;

    let store1 = Arc::new(Store::open(&db_path).expect("store1"));
    let broker1 = Broker::new(
        Arc::clone(&store1),
        BrokerConfig {
            dangerously_skip_guardrails: false,
            operator_probe: Arc::new(MockProbe::standard_operator(op_pid)),
            clock: Arc::clone(&clock) as Arc<dyn Clock>,
        },
    )
    .expect("broker1");

    let alpha = register_and_join(&broker1, op_pid, "claude", "sid-a", "alpha", 1011);
    let _beta = register_and_join(&broker1, op_pid, "codex", "sid-b", "beta", 1012);

    let m1 = alpha
        .call(
            &broker1,
            Some("op-1"),
            RpcMethod::Send {
                msg_type: MessageType::Fyi,
                recipients: vec!["@beta".to_string()],
                body: "ordered message 1".to_string(),
            },
        )
        .expect("send 1");
    clock.advance(1);
    let m2 = alpha
        .call(
            &broker1,
            Some("op-2"),
            RpcMethod::Send {
                msg_type: MessageType::Fyi,
                recipients: vec!["@beta".to_string()],
                body: "ordered message 2".to_string(),
            },
        )
        .expect("send 2");

    let (
        RpcResult::MessageSent {
            delivery_ids: d1, ..
        },
        RpcResult::MessageSent {
            delivery_ids: d2, ..
        },
    ) = (m1, m2)
    else {
        panic!("expected MessageSent");
    };

    let fake1 = Arc::new(FakeDeliverer::accepting());
    let worker1 = DeliveryWorker::new(
        Arc::clone(&store1),
        Arc::clone(broker1.barrier()),
        Arc::clone(&fake1) as Arc<dyn HarnessDeliverer>,
        "worker-gen-1",
        broker1.daemon_gen(),
    )
    .with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
    .with_probe(Arc::clone(broker1.probe()))
    .with_hooks(Arc::new(CrashInClaimedHook));

    let step = worker1.step_once(clock.now_secs()).expect("step1");
    assert_eq!(
        step,
        StepOutcome::SimulatedCrashInClaimed {
            delivery_id: d1[0].clone()
        }
    );
    assert_eq!(fake1.recorded_writes().len(), 0);
    assert_eq!(
        store1
            .get_delivery(&d1[0])
            .expect("get d1")
            .expect("exists")
            .status,
        DeliveryStatus::Claimed
    );

    drop(worker1);
    drop(broker1);
    drop(store1);

    clock.advance(5);
    let store2 = Arc::new(Store::open(&db_path).expect("store2"));
    let broker2 = Broker::new(
        Arc::clone(&store2),
        BrokerConfig {
            dangerously_skip_guardrails: false,
            operator_probe: Arc::new(MockProbe::standard_operator(op_pid)),
            clock: Arc::clone(&clock) as Arc<dyn Clock>,
        },
    )
    .expect("broker2");

    assert_eq!(
        store2
            .get_delivery(&d1[0])
            .expect("get d1 after recovery")
            .expect("exists")
            .status,
        DeliveryStatus::Stored
    );

    let fake2 = Arc::new(FakeDeliverer::accepting());
    let worker2 = DeliveryWorker::new(
        Arc::clone(&store2),
        Arc::clone(broker2.barrier()),
        Arc::clone(&fake2) as Arc<dyn HarnessDeliverer>,
        "worker-gen-2",
        broker2.daemon_gen(),
    )
    .with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
    .with_probe(Arc::clone(broker2.probe()));

    let s1 = worker2.step_once(clock.now_secs()).expect("drain 1");
    let s2 = worker2.step_once(clock.now_secs()).expect("drain 2");
    let s3 = worker2.step_once(clock.now_secs()).expect("idle");
    assert!(matches!(
        s1,
        StepOutcome::Dispatched {
            final_status: DeliveryStatus::Accepted,
            ..
        }
    ));
    assert!(matches!(
        s2,
        StepOutcome::Dispatched {
            final_status: DeliveryStatus::Accepted,
            ..
        }
    ));
    assert_eq!(s3, StepOutcome::Idle);

    let writes = fake2.recorded_writes();
    assert_eq!(writes.len(), 2);
    assert_eq!(writes[0].delivery_id, d1[0]);
    assert_eq!(writes[1].delivery_id, d2[0]);
}

// ---------------------------------------------------------------------------
// 3. m2a_crash_attempting_commit_fails_no_write (`M2` revert check included!)
// ---------------------------------------------------------------------------

#[test]
fn m2a_crash_attempting_commit_fails_no_write() {
    let store = Arc::new(Store::open_in_memory().expect("store"));
    let clock = Arc::new(ManualClock::new(1_700_000_000));
    let op_pid = 9003;
    let broker = Broker::new(
        Arc::clone(&store),
        BrokerConfig {
            dangerously_skip_guardrails: false,
            operator_probe: Arc::new(MockProbe::standard_operator(op_pid)),
            clock: Arc::clone(&clock) as Arc<dyn Clock>,
        },
    )
    .expect("broker");

    let alpha = register_and_join(&broker, op_pid, "claude", "sid-a", "alpha", 1021);
    let _beta = register_and_join(&broker, op_pid, "codex", "sid-b", "beta", 1022);

    let sent = alpha
        .call(
            &broker,
            None,
            RpcMethod::Send {
                msg_type: MessageType::Fyi,
                recipients: vec!["@beta".to_string()],
                body: "do not write if attempting fails".to_string(),
            },
        )
        .expect("send");
    let RpcResult::MessageSent { delivery_ids, .. } = sent else {
        panic!("expected MessageSent");
    };

    // Inject SQLite commit failure for `Claimed -> Attempting`.
    store.set_fail_next_attempting_commit(true);
    let fake = Arc::new(FakeDeliverer::accepting());
    let worker = DeliveryWorker::new(
        Arc::clone(&store),
        Arc::clone(broker.barrier()),
        Arc::clone(&fake) as Arc<dyn HarnessDeliverer>,
        "worker-1",
        broker.daemon_gen(),
    )
    .with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
    .with_probe(Arc::clone(broker.probe()));

    let err = worker
        .step_once(clock.now_secs())
        .expect_err("attempting commit must fail");
    assert!(matches!(err, StoreError::InjectedFault(_)));

    // Strict commit-before-I/O invariant: ZERO native submissions occurred AND delivery is
    // IMMEDIATELY reverted `Claimed -> Stored` so the lane is never stranded (`M2`)!
    assert!(
        fake.recorded_writes().is_empty(),
        "failed attempting commit MUST result in ZERO native writes"
    );
    let dlv = store
        .get_delivery(&delivery_ids[0])
        .expect("get")
        .expect("exists");
    assert_eq!(dlv.status, DeliveryStatus::Stored);
    assert_eq!(dlv.attempt_count, 0);

    // Subsequent step immediately succeeds without needing a daemon restart!
    let next = worker.step_once(clock.now_secs()).expect("recover step");
    assert!(matches!(
        next,
        StepOutcome::Dispatched {
            final_status: DeliveryStatus::Accepted,
            ..
        }
    ));
}

// ---------------------------------------------------------------------------
// 4. m2a_crash_after_attempting_becomes_unknown
// ---------------------------------------------------------------------------

struct CrashAfterAttemptingHook;

impl WorkerStepHooks for CrashAfterAttemptingHook {
    fn after_attempting_commit(&self, _dispatch: &DeliveryDispatch) -> bool {
        false
    }
}

#[test]
fn m2a_crash_after_attempting_becomes_unknown() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("callyard.db");
    let clock = Arc::new(ManualClock::new(1_700_000_000));
    let op_pid = 9004;

    let store1 = Arc::new(Store::open(&db_path).expect("store1"));
    let broker1 = Broker::new(
        Arc::clone(&store1),
        BrokerConfig {
            dangerously_skip_guardrails: false,
            operator_probe: Arc::new(MockProbe::standard_operator(op_pid)),
            clock: Arc::clone(&clock) as Arc<dyn Clock>,
        },
    )
    .expect("broker1");

    let alpha = register_and_join(&broker1, op_pid, "claude", "sid-a", "alpha", 1031);
    let _beta = register_and_join(&broker1, op_pid, "codex", "sid-b", "beta", 1032);
    let gamma = register_and_join(&broker1, op_pid, "codex", "sid-g", "gamma", 1033);

    let m1 = alpha
        .call(
            &broker1,
            None,
            RpcMethod::Send {
                msg_type: MessageType::Request,
                recipients: vec!["@beta".to_string()],
                body: "first msg crashes after attempting".to_string(),
            },
        )
        .expect("m1");
    clock.advance(1);
    let m2 = alpha
        .call(
            &broker1,
            None,
            RpcMethod::Send {
                msg_type: MessageType::Fyi,
                recipients: vec!["@beta".to_string()],
                body: "second msg advances past unknown".to_string(),
            },
        )
        .expect("m2");

    let (
        RpcResult::MessageSent {
            short_id: s1,
            delivery_ids: d1,
            ..
        },
        RpcResult::MessageSent {
            delivery_ids: d2, ..
        },
    ) = (m1, m2)
    else {
        panic!("expected MessageSent");
    };

    let fake1 = Arc::new(FakeDeliverer::accepting());
    let worker1 = DeliveryWorker::new(
        Arc::clone(&store1),
        Arc::clone(broker1.barrier()),
        Arc::clone(&fake1) as Arc<dyn HarnessDeliverer>,
        "worker-1",
        broker1.daemon_gen(),
    )
    .with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
    .with_probe(Arc::clone(broker1.probe()))
    .with_hooks(Arc::new(CrashAfterAttemptingHook));

    let step = worker1.step_once(clock.now_secs()).expect("step");
    assert!(matches!(
        step,
        StepOutcome::SimulatedCrashAfterAttempting { .. }
    ));
    assert_eq!(fake1.recorded_writes().len(), 0);

    drop(worker1);
    drop(broker1);
    drop(store1);

    clock.advance(5);
    let store2 = Arc::new(Store::open(&db_path).expect("store2"));
    let broker2 = Broker::new(
        Arc::clone(&store2),
        BrokerConfig {
            dangerously_skip_guardrails: false,
            operator_probe: Arc::new(MockProbe::standard_operator(op_pid)),
            clock: Arc::clone(&clock) as Arc<dyn Clock>,
        },
    )
    .expect("broker2");

    let dlv1 = store2
        .get_delivery(&d1[0])
        .expect("get d1")
        .expect("exists");
    assert_eq!(dlv1.status, DeliveryStatus::Unknown);
    assert!(dlv1.uncertain_attempt_id.is_some());

    let fake2 = Arc::new(FakeDeliverer::accepting());
    let worker2 = DeliveryWorker::new(
        Arc::clone(&store2),
        Arc::clone(broker2.barrier()),
        Arc::clone(&fake2) as Arc<dyn HarnessDeliverer>,
        "worker-2",
        broker2.daemon_gen(),
    )
    .with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
    .with_probe(Arc::clone(broker2.probe()));

    let r1 = worker2.step_once(clock.now_secs()).expect("drain m2");
    let r2 = worker2.step_once(clock.now_secs()).expect("idle");
    assert!(matches!(
        r1,
        StepOutcome::Dispatched {
            ref delivery_id,
            final_status: DeliveryStatus::Accepted,
            ..
        } if delivery_id == &d2[0]
    ));
    assert_eq!(r2, StepOutcome::Idle);
    assert_eq!(fake2.recorded_writes().len(), 1);
    assert_eq!(fake2.recorded_writes()[0].delivery_id, d2[0]);

    let shown = alpha
        .call(
            &broker2,
            None,
            RpcMethod::Show {
                short_id: s1.clone(),
            },
        )
        .expect("sender show");
    let RpcResult::ShownMessage { deliveries, .. } = shown else {
        panic!("expected ShownMessage");
    };
    let views = deliveries.expect("sender sees per-recipient deliveries");
    assert_eq!(views.len(), 1);
    assert_eq!(views[0].status, DeliveryStatus::Unknown);
    assert!(views[0].uncertain_attempt_id.is_some());

    let forbidden = gamma
        .call(&broker2, None, RpcMethod::Show { short_id: s1 })
        .expect_err("non-participant show must fail");
    assert_eq!(forbidden.code, ErrorCode::Forbidden);
}

// ---------------------------------------------------------------------------
// 5. m2a_crash_native_ack_lost_no_retry
// ---------------------------------------------------------------------------

#[test]
fn m2a_crash_native_ack_lost_no_retry() {
    let store = Arc::new(Store::open_in_memory().expect("store"));
    let clock = Arc::new(ManualClock::new(1_700_000_000));
    let op_pid = 9005;
    let probe = Arc::new(MockProbe::standard_operator(op_pid).with_non_callyard_pid(7777));
    let broker = Broker::new(
        Arc::clone(&store),
        BrokerConfig {
            dangerously_skip_guardrails: false,
            operator_probe: probe,
            clock: Arc::clone(&clock) as Arc<dyn Clock>,
        },
    )
    .expect("broker");

    let alpha = register_and_join(&broker, op_pid, "claude", "sid-a", "alpha", 1041);
    let beta = register_and_join(&broker, op_pid, "codex", "sid-b", "beta", 1042);

    let sent = alpha
        .call(
            &broker,
            None,
            RpcMethod::Send {
                msg_type: MessageType::Fyi,
                recipients: vec!["@beta".to_string()],
                body: "native write succeeds then ack drops".to_string(),
            },
        )
        .expect("send");
    let RpcResult::MessageSent {
        short_id,
        delivery_ids,
        ..
    } = sent
    else {
        panic!("expected MessageSent");
    };

    let fake = Arc::new(FakeDeliverer::with_fn(|_d| {
        DeliveryAttemptOutcome::Uncertain {
            reason: "socket closed before native ack".to_string(),
        }
    }));
    let worker = DeliveryWorker::new(
        Arc::clone(&store),
        Arc::clone(broker.barrier()),
        Arc::clone(&fake) as Arc<dyn HarnessDeliverer>,
        "worker-1",
        broker.daemon_gen(),
    )
    .with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
    .with_probe(Arc::clone(broker.probe()));

    let step1 = worker.step_once(clock.now_secs()).expect("step1");
    let StepOutcome::Dispatched {
        delivery_id,
        attempt_id,
        final_status,
    } = step1
    else {
        panic!("expected Dispatched");
    };
    assert_eq!(delivery_id, delivery_ids[0]);
    assert_eq!(final_status, DeliveryStatus::Unknown);

    clock.advance(120);
    assert_eq!(
        worker.step_once(clock.now_secs()).expect("step2"),
        StepOutcome::Idle
    );
    assert_eq!(fake.recorded_writes().len(), 1);
    let env_sha = fake.recorded_writes()[0].rendered_envelope_sha256.clone();

    // Reject ObserveDelivery sent on `broker.sock` instead of `hook.sock`!
    let wrong_chan = broker
        .handle_request_on(
            SocketChannel::Broker,
            beta.peer(),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::ObserveDelivery {
                    delivery_id: delivery_id.clone(),
                    attempt_id: attempt_id.clone(),
                    recipient_epoch: 1,
                    native_corr_id: "codex-item-99".to_string(),
                    envelope_sha256: env_sha.clone(),
                    harness: "codex".to_string(),
                    native_session_id: "sid-b".to_string(),
                    attachment_id: beta.attachment_id.clone(),
                },
            ),
        )
        .into_result()
        .expect_err("broker.sock must refuse ObserveDelivery");
    assert_eq!(wrong_chan.code, ErrorCode::Forbidden);

    // Reject non-callyard binary on `hook.sock`!
    let fake_bin = broker
        .handle_request_on(
            SocketChannel::Hook,
            PeerCreds {
                uid: current_euid(),
                pid: 7777,
            },
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::ObserveDelivery {
                    delivery_id: delivery_id.clone(),
                    attempt_id: attempt_id.clone(),
                    recipient_epoch: 1,
                    native_corr_id: "codex-item-99".to_string(),
                    envelope_sha256: env_sha.clone(),
                    harness: "codex".to_string(),
                    native_session_id: "sid-b".to_string(),
                    attachment_id: beta.attachment_id.clone(),
                },
            ),
        )
        .into_result()
        .expect_err("non-callyard binary on hook.sock must fail");
    assert_eq!(fake_bin.code, ErrorCode::Forbidden);

    // Reject bare copied short ID as attempt_id!
    let bad_attempt = broker
        .handle_request_on(
            SocketChannel::Hook,
            beta.peer(),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::ObserveDelivery {
                    delivery_id: delivery_id.clone(),
                    attempt_id: short_id.clone(),
                    recipient_epoch: 1,
                    native_corr_id: "codex-item-99".to_string(),
                    envelope_sha256: env_sha.clone(),
                    harness: "codex".to_string(),
                    native_session_id: "sid-b".to_string(),
                    attachment_id: beta.attachment_id.clone(),
                },
            ),
        )
        .into_result()
        .expect_err("bare copied short ID must be rejected");
    assert_eq!(bad_attempt.code, ErrorCode::Forbidden);

    // Reject mismatched envelope_sha256!
    let bad_sha = broker
        .handle_request_on(
            SocketChannel::Hook,
            beta.peer(),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::ObserveDelivery {
                    delivery_id: delivery_id.clone(),
                    attempt_id: attempt_id.clone(),
                    recipient_epoch: 1,
                    native_corr_id: "codex-item-99".to_string(),
                    envelope_sha256: "0000".repeat(16),
                    harness: "codex".to_string(),
                    native_session_id: "sid-b".to_string(),
                    attachment_id: beta.attachment_id.clone(),
                },
            ),
        )
        .into_result()
        .expect_err("wrong envelope hash must be rejected");
    assert_eq!(bad_sha.code, ErrorCode::Forbidden);

    // Authenticated attempt-bound observation on `hook.sock` transitions `Unknown -> Accepted`
    // while PRESERVING original `uncertain_attempt_id` and `uncertain_at`!
    let obs = broker
        .handle_request_on(
            SocketChannel::Hook,
            beta.peer(),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::ObserveDelivery {
                    delivery_id: delivery_id.clone(),
                    attempt_id: attempt_id.clone(),
                    recipient_epoch: 1,
                    native_corr_id: "codex-item-99".to_string(),
                    envelope_sha256: env_sha,
                    harness: "codex".to_string(),
                    native_session_id: "sid-b".to_string(),
                    attachment_id: beta.attachment_id.clone(),
                },
            ),
        )
        .into_result()
        .expect("attempt-bound observation succeeds");
    assert_eq!(
        obs,
        RpcResult::DeliveryObserved {
            delivery_id: delivery_id.clone(),
            status: DeliveryStatus::Accepted,
            preserved_uncertain_attempt_id: Some(attempt_id.clone()),
        }
    );

    let dlv = store
        .get_delivery(&delivery_id)
        .expect("get")
        .expect("exists");
    assert_eq!(dlv.status, DeliveryStatus::Accepted);
    assert_eq!(
        dlv.uncertain_attempt_id.as_deref(),
        Some(attempt_id.as_str())
    );
    assert!(dlv.uncertain_at.is_some());
    assert!(dlv.observed_at.is_some());
    assert_eq!(
        dlv.observed_native_corr_id.as_deref(),
        Some("codex-item-99")
    );
}

// ---------------------------------------------------------------------------
// 6. m2a_reply_beats_worker_and_preserves_evidence
// ---------------------------------------------------------------------------

struct ReplyDuringNativeWriteHook {
    broker: Arc<Broker>,
    beta: SessionCreds,
    req_short_id: String,
    req_msg_id: String,
}

impl WorkerStepHooks for ReplyDuringNativeWriteHook {
    fn after_native_write(&self, _dispatch: &DeliveryDispatch, _outcome: &DeliveryAttemptOutcome) {
        self.beta
            .call(
                &self.broker,
                None,
                RpcMethod::Send {
                    msg_type: MessageType::Reply,
                    recipients: vec!["@alpha".to_string()],
                    body: "free-standing type 3 does not close request".to_string(),
                },
            )
            .expect("send type 3");

        let (state_after_send, _) = self
            .broker
            .store()
            .get_request_obligation_state(&self.req_msg_id, &self.beta.conversation_id, 1)
            .expect("get obligation")
            .expect("exists");
        assert_eq!(state_after_send, "open");

        let rep = self
            .beta
            .call(
                &self.broker,
                None,
                RpcMethod::Reply {
                    target_short_id: self.req_short_id.clone(),
                    body: "handled before worker callback".to_string(),
                    note: None,
                    extra_recipients: Vec::new(),
                },
            )
            .expect("reply beats worker");
        assert!(matches!(
            rep,
            RpcResult::Replied {
                closed_obligation: true,
                ..
            }
        ));
    }
}

#[test]
fn m2a_reply_beats_worker_and_preserves_evidence() {
    let store = Arc::new(Store::open_in_memory().expect("store"));
    let clock = Arc::new(ManualClock::new(1_700_000_000));
    let op_pid = 9006;
    let broker = Arc::new(
        Broker::new(
            Arc::clone(&store),
            BrokerConfig {
                dangerously_skip_guardrails: false,
                operator_probe: Arc::new(MockProbe::standard_operator(op_pid)),
                clock: Arc::clone(&clock) as Arc<dyn Clock>,
            },
        )
        .expect("broker"),
    );

    let alpha = register_and_join(&broker, op_pid, "claude", "sid-a", "alpha", 1051);
    let beta = register_and_join(&broker, op_pid, "codex", "sid-b", "beta", 1052);

    let sent1 = alpha
        .call(
            &broker,
            None,
            RpcMethod::Send {
                msg_type: MessageType::Request,
                recipients: vec!["@beta".to_string()],
                body: "please review PR #1".to_string(),
            },
        )
        .expect("send req1");
    let RpcResult::MessageSent {
        msg_id: msg1_id,
        short_id: req1_short,
        delivery_ids: dlv1_ids,
        ..
    } = sent1
    else {
        panic!("expected MessageSent");
    };

    let fake_uncertain = Arc::new(FakeDeliverer::with_fn(|_d| {
        DeliveryAttemptOutcome::Uncertain {
            reason: "late uncertain ack after reply".to_string(),
        }
    }));
    let hook = Arc::new(ReplyDuringNativeWriteHook {
        broker: Arc::clone(&broker),
        beta: beta.clone(),
        req_short_id: req1_short,
        req_msg_id: msg1_id.clone(),
    });
    let worker = DeliveryWorker::new(
        Arc::clone(&store),
        Arc::clone(broker.barrier()),
        Arc::clone(&fake_uncertain) as Arc<dyn HarnessDeliverer>,
        "worker-1",
        broker.daemon_gen(),
    )
    .with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
    .with_probe(Arc::clone(broker.probe()))
    .with_hooks(hook);

    let res = worker.step_once(clock.now_secs()).expect("step");
    assert!(matches!(
        res,
        StepOutcome::Dispatched {
            final_status: DeliveryStatus::Replied,
            ..
        }
    ));

    let dlv1 = store
        .get_delivery(&dlv1_ids[0])
        .expect("get")
        .expect("exists");
    assert_eq!(dlv1.status, DeliveryStatus::Replied);
    assert!(dlv1.replied_at.is_some());
    assert!(dlv1.reply_msg_id.is_some());
    assert!(dlv1.uncertain_attempt_id.is_some());
    let (ob_state, ob_reply) = store
        .get_request_obligation_state(&msg1_id, &beta.conversation_id, 1)
        .expect("ob")
        .expect("exists");
    assert_eq!(ob_state, "replied");
    assert!(ob_reply.is_some());

    // Part B: reply arrives AFTER delivery already settled as `Unknown` (quoted `#id` form too!).
    let sent2 = alpha
        .call(
            &broker,
            None,
            RpcMethod::Send {
                msg_type: MessageType::Request,
                recipients: vec!["@beta".to_string()],
                body: "please review PR #2".to_string(),
            },
        )
        .expect("send req2");
    let RpcResult::MessageSent {
        short_id: req2_short,
        delivery_ids: dlv2_ids,
        ..
    } = sent2
    else {
        panic!("expected MessageSent");
    };

    let worker_plain = DeliveryWorker::new(
        Arc::clone(&store),
        Arc::clone(broker.barrier()),
        Arc::clone(&fake_uncertain) as Arc<dyn HarnessDeliverer>,
        "worker-2",
        broker.daemon_gen(),
    )
    .with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
    .with_probe(Arc::clone(broker.probe()));
    for _ in 0..4 {
        let _ = worker_plain.step_once(clock.now_secs()).expect("step");
    }
    let dlv2_before = store
        .get_delivery(&dlv2_ids[0])
        .expect("get")
        .expect("exists");
    assert_eq!(dlv2_before.status, DeliveryStatus::Unknown);
    let saved_uncertain = dlv2_before.uncertain_attempt_id.clone().expect("uncertain");

    beta.call(
        &broker,
        None,
        RpcMethod::Reply {
            target_short_id: format!("#{req2_short}"),
            body: "replied after unknown".to_string(),
            note: None,
            extra_recipients: Vec::new(),
        },
    )
    .expect("reply after unknown");

    let dlv2_after = store
        .get_delivery(&dlv2_ids[0])
        .expect("get")
        .expect("exists");
    assert_eq!(dlv2_after.status, DeliveryStatus::Replied);
    assert_eq!(
        dlv2_after.uncertain_attempt_id.as_deref(),
        Some(saved_uncertain.as_str())
    );
    assert!(dlv2_after.replied_at.is_some());
}

// ---------------------------------------------------------------------------
// 7. m2a_inbox_only_handoff_and_reply (`M1`: inbox-fetched NOT pushed even before reply!)
// ---------------------------------------------------------------------------

#[test]
fn m2a_inbox_only_handoff_and_reply() {
    let store = Arc::new(Store::open_in_memory().expect("store"));
    let clock = Arc::new(ManualClock::new(1_700_000_000));
    let op_pid = 9007;
    let broker = Broker::new(
        Arc::clone(&store),
        BrokerConfig {
            dangerously_skip_guardrails: false,
            operator_probe: Arc::new(MockProbe::standard_operator(op_pid)),
            clock: Arc::clone(&clock) as Arc<dyn Clock>,
        },
    )
    .expect("broker");

    let alpha = register_and_join(&broker, op_pid, "claude", "sid-a", "alpha", 1061);
    let beta = register_and_join(&broker, op_pid, "codex", "sid-b", "beta", 1062);

    let m_open = alpha
        .call(
            &broker,
            None,
            RpcMethod::Send {
                msg_type: MessageType::Request,
                recipients: vec!["@beta".to_string()],
                body: "retrieve via inbox only".to_string(),
            },
        )
        .expect("m_open");
    let m_held = alpha
        .call(
            &broker,
            None,
            RpcMethod::Send {
                msg_type: MessageType::Fyi,
                recipients: vec!["@beta".to_string()],
                body: "secret held mail".to_string(),
            },
        )
        .expect("m_held");

    let (
        RpcResult::MessageSent {
            short_id: open_short,
            delivery_ids: open_dlvs,
            ..
        },
        RpcResult::MessageSent {
            short_id: held_short,
            delivery_ids: held_dlvs,
            ..
        },
    ) = (m_open, m_held)
    else {
        panic!("expected MessageSent");
    };

    store
        .set_delivery_holds(
            &held_dlvs[0],
            HoldFlags {
                paused: true,
                dnd: true,
            },
            clock.now_secs(),
        )
        .expect("set holds");

    // 1. Unified held-mail visibility: `inbox` AND `show` BOTH hide `m_held` while revealing `m_open`!
    let inbox = beta
        .call(&broker, None, RpcMethod::Inbox { cursor: None })
        .expect("inbox");
    let RpcResult::Inbox { items, .. } = inbox else {
        panic!("expected Inbox");
    };
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].short_id, open_short);
    assert!(
        store
            .get_delivery(&open_dlvs[0])
            .expect("get")
            .expect("exists")
            .inbox_fetched_at
            .is_some()
    );

    // M1: Even BEFORE `@beta` replies, worker MUST NOT redundantly push inbox-fetched `m_open`!
    let fake_pre = Arc::new(FakeDeliverer::accepting());
    let worker_pre = DeliveryWorker::new(
        Arc::clone(&store),
        Arc::clone(broker.barrier()),
        Arc::clone(&fake_pre) as Arc<dyn HarnessDeliverer>,
        "worker-pre",
        broker.daemon_gen(),
    )
    .with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
    .with_probe(Arc::clone(broker.probe()));
    assert_eq!(
        worker_pre.step_once(clock.now_secs()).expect("pre step"),
        StepOutcome::Idle,
        "inbox-fetched mail MUST NOT be pushed even before reply (M1)"
    );
    assert_eq!(fake_pre.recorded_writes().len(), 0);

    let show_held_err = beta
        .call(
            &broker,
            None,
            RpcMethod::Show {
                short_id: held_short.clone(),
            },
        )
        .expect_err("held mail must be hidden in show identically to inbox");
    assert_eq!(show_held_err.code, ErrorCode::Forbidden);

    // 2. `@beta` replies to `m_open` directly from `Stored` -> `Stored -> Replied`!
    beta.call(
        &broker,
        None,
        RpcMethod::Reply {
            target_short_id: open_short,
            body: "answered from inbox".to_string(),
            note: None,
            extra_recipients: Vec::new(),
        },
    )
    .expect("inbox reply");

    assert_eq!(
        store
            .get_delivery(&open_dlvs[0])
            .expect("get")
            .expect("exists")
            .status,
        DeliveryStatus::Replied
    );

    // 3. Clearing ONLY `paused` leaves `dnd` active -> `m_held` stays unclaimable & hidden!
    store
        .set_delivery_holds(
            &held_dlvs[0],
            HoldFlags {
                paused: false,
                dnd: true,
            },
            clock.now_secs(),
        )
        .expect("clear pause only");

    let fake = Arc::new(FakeDeliverer::accepting());
    let worker = DeliveryWorker::new(
        Arc::clone(&store),
        Arc::clone(broker.barrier()),
        Arc::clone(&fake) as Arc<dyn HarnessDeliverer>,
        "worker-1",
        broker.daemon_gen(),
    )
    .with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
    .with_probe(Arc::clone(broker.probe()));
    while !matches!(
        worker.step_once(clock.now_secs()).expect("step"),
        StepOutcome::Idle
    ) {}
    let beta_writes: Vec<_> = fake
        .recorded_writes()
        .into_iter()
        .filter(|w| w.recipient_name == "beta")
        .collect();
    assert_eq!(beta_writes.len(), 0);

    // 4. Once DND clears too, `m_held` becomes visible in `show` AND dispatches cleanly!
    store
        .set_delivery_holds(&held_dlvs[0], HoldFlags::default(), clock.now_secs())
        .expect("clear dnd");
    beta.call(
        &broker,
        None,
        RpcMethod::Show {
            short_id: held_short,
        },
    )
    .expect("unheld mail now visible in show");
    let step = worker.step_once(clock.now_secs()).expect("deliver unheld");
    assert!(matches!(
        step,
        StepOutcome::Dispatched {
            ref delivery_id,
            final_status: DeliveryStatus::Accepted,
            ..
        } if delivery_id == &held_dlvs[0]
    ));
}

// ---------------------------------------------------------------------------
// 8. m2a_dispatch_barrier_leave_and_reattach (`H11` handoff initiation hold included!)
// ---------------------------------------------------------------------------

struct ActionAfterClaimHook {
    action: Box<dyn Fn() + Send + Sync>,
    fired: AtomicUsize,
}

impl WorkerStepHooks for ActionAfterClaimHook {
    fn after_claim(&self, _claimed: &ClaimedDelivery) -> bool {
        if self.fired.fetch_add(1, Ordering::SeqCst) == 0 {
            (self.action)();
        }
        true
    }
}

/// Custom deliverer that pauses BEFORE invoking `on_handoff_initiated` so we can prove
/// a concurrent `leave` is blocked by the dispatch barrier through native handoff initiation (`H11`).
struct GatedHandoffDeliverer {
    entered_handoff: Arc<(Mutex<bool>, Condvar)>,
    allow_release: Arc<(Mutex<bool>, Condvar)>,
}

impl HarnessDeliverer for GatedHandoffDeliverer {
    fn deliver(&self, _dispatch: &DeliveryDispatch) -> DeliveryAttemptOutcome {
        unreachable!("worker must call deliver_with_handoff")
    }

    fn deliver_with_handoff(
        &self,
        dispatch: &DeliveryDispatch,
        on_handoff_initiated: Box<dyn FnOnce() + Send>,
    ) -> DeliveryAttemptOutcome {
        {
            let (lock, cv) = &*self.entered_handoff;
            *lock.lock().expect("enter lock") = true;
            cv.notify_all();
        }
        {
            let (lock, cv) = &*self.allow_release;
            let mut go = lock.lock().expect("release lock");
            while !*go {
                go = cv.wait(go).expect("wait");
            }
        }
        on_handoff_initiated();
        DeliveryAttemptOutcome::Accepted {
            native_corr_id: Some(format!("gated:{}", dispatch.attempt_id)),
            guidance_delivered: false,
        }
    }
}

#[test]
fn m2a_dispatch_barrier_leave_and_reattach() {
    let store = Arc::new(Store::open_in_memory().expect("store"));
    let clock = Arc::new(ManualClock::new(1_700_000_000));
    let op_pid = 9008;
    let dead_pids = Arc::new(Mutex::new(HashSet::new()));
    let broker = Arc::new(
        Broker::new(
            Arc::clone(&store),
            BrokerConfig {
                dangerously_skip_guardrails: false,
                operator_probe: Arc::new(
                    MockProbe::standard_operator(op_pid).with_dead_pids(Arc::clone(&dead_pids)),
                ),
                clock: Arc::clone(&clock) as Arc<dyn Clock>,
            },
        )
        .expect("broker"),
    );

    let alpha = register_and_join(&broker, op_pid, "claude", "sid-a", "alpha", 1071);
    let _beta = register_and_join(&broker, op_pid, "codex", "sid-b", "beta", 1072);
    let gamma = register_and_join(&broker, op_pid, "codex", "sid-g", "gamma", 1073);
    let _delta = register_and_join(&broker, op_pid, "codex", "sid-d", "delta", 1075);

    // Case A: `leave --for @beta` races right after worker claims `m1`, before `commit_attempting`.
    let m1 = alpha
        .call(
            &broker,
            None,
            RpcMethod::Send {
                msg_type: MessageType::Fyi,
                recipients: vec!["@beta".to_string()],
                body: "raced by leave".to_string(),
            },
        )
        .expect("m1");
    let RpcResult::MessageSent {
        delivery_ids: d1, ..
    } = m1
    else {
        panic!("expected MessageSent");
    };

    let fake_a = Arc::new(FakeDeliverer::accepting());
    let broker_for_leave = Arc::clone(&broker);
    let worker_a = DeliveryWorker::new(
        Arc::clone(&store),
        Arc::clone(broker.barrier()),
        Arc::clone(&fake_a) as Arc<dyn HarnessDeliverer>,
        "worker-a",
        broker.daemon_gen(),
    )
    .with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
    .with_probe(Arc::clone(broker.probe()))
    .with_hooks(Arc::new(ActionAfterClaimHook {
        action: Box::new(move || {
            broker_for_leave
                .handle_request(
                    op_peer(op_pid),
                    &RpcRequest::new(
                        None,
                        CallerClaim::default(),
                        RpcMethod::Leave {
                            for_member: Some("@beta".to_string()),
                            confirmation_id: None,
                        },
                    ),
                )
                .into_result()
                .expect("operator leave");
        }),
        fired: AtomicUsize::new(0),
    }));

    let res_a = worker_a.step_once(clock.now_secs()).expect("step a");
    assert_eq!(
        res_a,
        StepOutcome::FencedOutBeforeAttempting {
            delivery_id: d1[0].clone()
        }
    );
    assert_eq!(fake_a.recorded_writes().len(), 0);
    assert_eq!(
        store
            .get_delivery(&d1[0])
            .expect("get")
            .expect("exists")
            .status,
        DeliveryStatus::Dropped
    );

    // Case B: Attachment replacement (`attachment_gen` 1 -> 2 after old PID exited) races after claim.
    let m2 = alpha
        .call(
            &broker,
            None,
            RpcMethod::Send {
                msg_type: MessageType::Fyi,
                recipients: vec!["@gamma".to_string()],
                body: "raced by reattach".to_string(),
            },
        )
        .expect("m2");
    let RpcResult::MessageSent {
        delivery_ids: d2, ..
    } = m2
    else {
        panic!("expected MessageSent");
    };

    let fake_b = Arc::new(FakeDeliverer::accepting());
    let broker_for_reattach = Arc::clone(&broker);
    let dead_for_reattach = Arc::clone(&dead_pids);
    let worker_b = DeliveryWorker::new(
        Arc::clone(&store),
        Arc::clone(broker.barrier()),
        Arc::clone(&fake_b) as Arc<dyn HarnessDeliverer>,
        "worker-b",
        broker.daemon_gen(),
    )
    .with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
    .with_probe(Arc::clone(broker.probe()))
    .with_hooks(Arc::new(ActionAfterClaimHook {
        action: Box::new(move || {
            // Mark old PID 1073 dead so legitimate new PID 1074 reattachment is allowed (`C2`).
            dead_for_reattach.lock().expect("dead").insert(1073);
            broker_for_reattach
                .handle_request_on(
                    SocketChannel::Hook,
                    PeerCreds {
                        uid: current_euid(),
                        pid: 1074,
                    },
                    &RpcRequest::new(
                        None,
                        CallerClaim::default(),
                        RpcMethod::RegisterSession {
                            harness: "codex".to_string(),
                            profile_ns: "default".to_string(),
                            native_session_id: "sid-g".to_string(),
                            root_pid: 1074,
                            harness_version: "2.1.0".to_string(),
                            sandbox_mode: "workspace-write".to_string(),
                            permission_mode: "never".to_string(),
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
                .expect("reattach gamma gen 2");
        }),
        fired: AtomicUsize::new(0),
    }));

    let res_b1 = worker_b.step_once(clock.now_secs()).expect("step b1");
    assert_eq!(
        res_b1,
        StepOutcome::FencedOutBeforeAttempting {
            delivery_id: d2[0].clone()
        }
    );
    assert_eq!(fake_b.recorded_writes().len(), 0);

    // Old attachment gen 1 is now stale and refused (`ADR-0008`).
    let stale_err = gamma
        .call(&broker, None, RpcMethod::Inbox { cursor: None })
        .expect_err("stale attachment must be refused");
    assert_eq!(stale_err.code, ErrorCode::StaleAttachment);

    let res_b2 = worker_b.step_once(clock.now_secs()).expect("step b2");
    assert!(matches!(
        res_b2,
        StepOutcome::Dispatched {
            final_status: DeliveryStatus::Accepted,
            ..
        }
    ));
    assert_eq!(fake_b.recorded_writes()[0].expected_attachment_gen, 2);

    // Case C (`H11`): Barrier stays held INTO native handoff initiation so a concurrent `leave`
    // cannot complete until `on_handoff_initiated()` fires!
    alpha
        .call(
            &broker,
            None,
            RpcMethod::Send {
                msg_type: MessageType::Fyi,
                recipients: vec!["@delta".to_string()],
                body: "barrier held into handoff".to_string(),
            },
        )
        .expect("m3");

    let entered = Arc::new((Mutex::new(false), Condvar::new()));
    let release = Arc::new((Mutex::new(false), Condvar::new()));
    let gated = Arc::new(GatedHandoffDeliverer {
        entered_handoff: Arc::clone(&entered),
        allow_release: Arc::clone(&release),
    });

    let worker_c = DeliveryWorker::new(
        Arc::clone(&store),
        Arc::clone(broker.barrier()),
        gated,
        "worker-c",
        broker.daemon_gen(),
    )
    .with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
    .with_probe(Arc::clone(broker.probe()));
    let now_c = clock.now_secs();
    let worker_thread = thread::spawn(move || worker_c.step_once(now_c).expect("step c"));

    // Wait until worker has committed `attempting` and entered `deliver_with_handoff` holding the barrier.
    {
        let (lock, cv) = &*entered;
        let mut started = lock.lock().expect("lock");
        while !*started {
            started = cv.wait(started).expect("wait");
        }
    }

    let leave_done = Arc::new(AtomicBool::new(false));
    let leave_done_c = Arc::clone(&leave_done);
    let broker_c = Arc::clone(&broker);
    let leave_thread = thread::spawn(move || {
        broker_c
            .handle_request(
                op_peer(op_pid),
                &RpcRequest::new(
                    None,
                    CallerClaim::default(),
                    RpcMethod::Leave {
                        for_member: Some("@delta".to_string()),
                        confirmation_id: None,
                    },
                ),
            )
            .into_result()
            .expect("leave delta");
        leave_done_c.store(true, Ordering::SeqCst);
    });

    // Give `leave_thread` 80 ms: it MUST still be blocked on the dispatch barrier!
    thread::sleep(Duration::from_millis(80));
    assert!(
        !leave_done.load(Ordering::SeqCst),
        "leave MUST remain blocked until native handoff initiation releases the barrier (H11)"
    );

    // H-C regression: while `leave --for @delta` is waiting on `@delta`'s barrier, global
    // `Ping`, `List`, and `ConfigSetGuardrails(Standard)` MUST NOT be stalled!
    let t_hc = Instant::now();
    broker
        .handle_request(
            op_peer(op_pid),
            &RpcRequest::new(None, CallerClaim::default(), RpcMethod::Ping),
        )
        .into_result()
        .expect("Ping must not stall while another conversation's leave waits on barrier (H-C)");
    broker
        .handle_request(
            op_peer(op_pid),
            &RpcRequest::new(None, CallerClaim::default(), RpcMethod::List),
        )
        .into_result()
        .expect("List must not stall while another conversation's leave waits on barrier (H-C)");
    broker
        .handle_request(
            op_peer(op_pid),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::ConfigSetGuardrails {
                    mode: GuardrailMode::Standard,
                    confirmation_id: None,
                },
            ),
        )
        .into_result()
        .expect("ConfigSetGuardrails must not stall while leave waits on barrier (H-C)");
    assert!(
        t_hc.elapsed() < Duration::from_millis(200),
        "global guardrail controls must not block on per-conversation barrier (H-C)"
    );

    // Release handoff -> both worker and leave complete cleanly!
    {
        let (lock, cv) = &*release;
        *lock.lock().expect("rel") = true;
        cv.notify_all();
    }
    assert!(matches!(
        worker_thread.join().expect("worker join"),
        StepOutcome::Dispatched {
            final_status: DeliveryStatus::Accepted,
            ..
        }
    ));
    leave_thread.join().expect("leave join");
    assert!(leave_done.load(Ordering::SeqCst));
}

// ---------------------------------------------------------------------------
// 9. m2a_yolo_cold_start_and_mode_auth (`M3`: yolo -> relaxed clears override!)
// ---------------------------------------------------------------------------

#[test]
fn m2a_yolo_cold_start_and_mode_auth() {
    let clock = Arc::new(ManualClock::new(1_700_000_000));
    let op_pid = 9009;

    // 1. Agent shell cold-starting `--dangerously-skip-guardrails` -> REFUSED, falls back to `standard`!
    let store_agent = Arc::new(Store::open_in_memory().expect("store"));
    let broker_agent = Broker::new(
        Arc::clone(&store_agent),
        BrokerConfig {
            dangerously_skip_guardrails: true,
            operator_probe: Arc::new(MockProbe::standard_operator(op_pid).with_current(
                OperatorTerminalVerdict::denied(500, "agent ancestor `codex` detected"),
            )),
            clock: Arc::clone(&clock) as Arc<dyn Clock>,
        },
    )
    .expect("broker");
    let (eff, persisted, override_active, warn) = broker_agent.guardrail_snapshot();
    assert_eq!(eff, GuardrailMode::Standard);
    assert_eq!(persisted, GuardrailMode::Standard);
    assert!(!override_active);
    assert!(warn.is_some());

    // 2. Detached `ppid == 1` cold-starting `--dangerously-skip-guardrails` -> REFUSED!
    let store_detached = Arc::new(Store::open_in_memory().expect("store"));
    let broker_detached = Broker::new(
        Arc::clone(&store_detached),
        BrokerConfig {
            dangerously_skip_guardrails: true,
            operator_probe: Arc::new(MockProbe::standard_operator(op_pid).with_current(
                OperatorTerminalVerdict::denied(1, "detached process (ppid == 1) refused"),
            )),
            clock: Arc::clone(&clock) as Arc<dyn Clock>,
        },
    )
    .expect("broker");
    assert_eq!(
        broker_detached.guardrail_snapshot().0,
        GuardrailMode::Standard
    );

    // 3. Verified operator terminal cold-starting `--dangerously-skip-guardrails` -> ALLOWED (process-only)!
    let store_yolo = Arc::new(Store::open_in_memory().expect("store"));
    let broker_yolo = Broker::new(
        Arc::clone(&store_yolo),
        BrokerConfig {
            dangerously_skip_guardrails: true,
            operator_probe: Arc::new(MockProbe::standard_operator(op_pid).with_child(2001, 2000)),
            clock: Arc::clone(&clock) as Arc<dyn Clock>,
        },
    )
    .expect("broker");
    let (eff_y, persisted_y, override_y, warn_y) = broker_yolo.guardrail_snapshot();
    assert_eq!(eff_y, GuardrailMode::Yolo);
    assert_eq!(persisted_y, GuardrailMode::Standard);
    assert!(override_y);
    assert!(warn_y.is_none());

    // Subagent is STILL denied even in `yolo`!
    let sub_err = broker_yolo
        .handle_request_on(
            SocketChannel::Hook,
            PeerCreds {
                uid: current_euid(),
                pid: 2001,
            },
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::RegisterSession {
                    harness: "codex".to_string(),
                    profile_ns: "default".to_string(),
                    native_session_id: "sid-root".to_string(),
                    root_pid: 2000,
                    harness_version: "0.179.0".to_string(),
                    sandbox_mode: "workspace-write".to_string(),
                    permission_mode: "never".to_string(),
                    cwd: "/tmp/ws".to_string(),
                    git_branch: None,
                    model: None,
                    endpoint_meta: serde_json::json!({}),
                    agent_id: Some("subagent-42".to_string()),
                    start_source: None,
                    derived_from_session_id: None,
                },
            ),
        )
        .into_result()
        .expect_err("subagent must be denied even in yolo");
    assert_eq!(sub_err.code, ErrorCode::SubagentDenied);

    // Register root session on `hook.sock` and self-join under `yolo`!
    let reg = broker_yolo
        .handle_request_on(
            SocketChannel::Hook,
            PeerCreds {
                uid: current_euid(),
                pid: 2000,
            },
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::RegisterSession {
                    harness: "codex".to_string(),
                    profile_ns: "default".to_string(),
                    native_session_id: "sid-root".to_string(),
                    root_pid: 2000,
                    harness_version: "0.179.0".to_string(),
                    sandbox_mode: "workspace-write".to_string(),
                    permission_mode: "never".to_string(),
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
        .expect("register root");
    let RpcResult::RegisteredSession {
        conversation_id,
        attachment_id,
        hook_token,
        ..
    } = reg
    else {
        panic!("expected RegisteredSession");
    };
    let root_session = SessionCreds {
        conversation_id,
        attachment_id,
        hook_token,
        native_sid: "sid-root".to_string(),
        harness: "codex".to_string(),
        pid: 2001,
        tool_seq: Arc::new(AtomicUsize::new(1)),
    };

    root_session
        .call(
            &broker_yolo,
            Some("op-self-join"),
            RpcMethod::JoinAs {
                name: Some("agent-self".to_string()),
                target_session: None,
                reclaim: false,
                description: "self joined under yolo".to_string(),
                confirmation_id: None,
            },
        )
        .expect("local root self-join allowed in yolo");

    // Host-impacting controls remain STRICTLY OPERATOR-ONLY even in `yolo`!
    for method in [
        RpcMethod::ConfigSetRetentionDays {
            days: 7,
            confirmation_id: None,
        },
        RpcMethod::RecordExternalIntent {
            kind: "dev-install".to_string(),
            target_paths: vec!["/tmp/x".to_string()],
            summary: "agent trying to edit hooks".to_string(),
            confirmation_id: None,
        },
        RpcMethod::ConfigSetGuardrails {
            mode: GuardrailMode::Yolo,
            confirmation_id: None,
        },
    ] {
        let denied = root_session
            .call(&broker_yolo, None, method)
            .expect_err("agent must NEVER execute host-impacting controls even in yolo");
        assert_eq!(denied.code, ErrorCode::NotOperatorTerminal);
    }

    // M3: Switching process-only YOLO -> `relaxed` MUST clear `process_yolo_override`!
    broker_yolo
        .handle_request(
            op_peer(op_pid),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::ConfigSetGuardrails {
                    mode: GuardrailMode::Relaxed,
                    confirmation_id: None,
                },
            ),
        )
        .into_result()
        .expect("switch yolo -> relaxed");
    let (eff_r, persisted_r, override_r, _) = broker_yolo.guardrail_snapshot();
    assert_eq!(
        eff_r,
        GuardrailMode::Relaxed,
        "effective mode must now be relaxed (M3)"
    );
    assert_eq!(persisted_r, GuardrailMode::Relaxed);
    assert!(
        !override_r,
        "process_yolo_override must be cleared on switch to relaxed (M3)"
    );

    // Create a non-standard operator pass; then operator switches back to `standard` -> revokes grants immediately!
    let pass_id = store_yolo
        .create_operator_pass("yolo-pass", GuardrailMode::Yolo, clock.now_secs(), 600)
        .expect("create pass");
    assert!(
        store_yolo
            .is_operator_pass_valid(&pass_id, clock.now_secs())
            .expect("valid")
    );

    broker_yolo
        .handle_request(
            op_peer(op_pid),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::ConfigSetGuardrails {
                    mode: GuardrailMode::Standard,
                    confirmation_id: None,
                },
            ),
        )
        .into_result()
        .expect("returning to standard allowed directly");

    assert_eq!(broker_yolo.guardrail_snapshot().0, GuardrailMode::Standard);
    assert!(!broker_yolo.guardrail_snapshot().2);
    assert!(
        !store_yolo
            .is_operator_pass_valid(&pass_id, clock.now_secs())
            .expect("revoked")
    );

    // Agent can no longer self-leave now that `standard` is active!
    let leave_denied = root_session
        .call(
            &broker_yolo,
            None,
            RpcMethod::Leave {
                for_member: None,
                confirmation_id: None,
            },
        )
        .expect_err("agent leave denied in standard");
    assert_eq!(leave_denied.code, ErrorCode::GuardrailsDenied);

    // In `standard` mode, switching to `yolo` requires atomically bound OOB confirmation!
    let need_cfm = broker_yolo
        .handle_request(
            op_peer(op_pid),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::ConfigSetGuardrails {
                    mode: GuardrailMode::Yolo,
                    confirmation_id: None,
                },
            ),
        )
        .into_result()
        .expect_err("needs OOB confirm");
    assert_eq!(need_cfm.code, ErrorCode::ConfirmationRequired);
    let cfm_id = need_cfm.confirmation.expect("prompt").confirmation_id;

    let agent_cfm = root_session
        .call(
            &broker_yolo,
            None,
            RpcMethod::Confirm {
                confirmation_id: cfm_id.clone(),
            },
        )
        .expect_err("agent cannot confirm");
    assert_eq!(agent_cfm.code, ErrorCode::NotOperatorTerminal);

    broker_yolo
        .handle_request(
            op_peer(op_pid),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::Confirm {
                    confirmation_id: cfm_id.clone(),
                },
            ),
        )
        .into_result()
        .expect("operator confirm");

    let wrong_target = broker_yolo
        .handle_request(
            op_peer(op_pid),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::ConfigSetGuardrails {
                    mode: GuardrailMode::Relaxed,
                    confirmation_id: Some(cfm_id.clone()),
                },
            ),
        )
        .into_result()
        .expect_err("mismatched confirmation binding must fail");
    assert_eq!(wrong_target.code, ErrorCode::ConfirmationInvalid);

    broker_yolo
        .handle_request(
            op_peer(op_pid),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::ConfigSetGuardrails {
                    mode: GuardrailMode::Yolo,
                    confirmation_id: Some(cfm_id),
                },
            ),
        )
        .into_result()
        .expect("confirmed switch to yolo");
    assert_eq!(broker_yolo.guardrail_snapshot().0, GuardrailMode::Yolo);
}

// ---------------------------------------------------------------------------
// 10. m2a_retention_sweep_preserves_tombstones
// ---------------------------------------------------------------------------

#[test]
fn m2a_retention_sweep_preserves_tombstones() {
    let store = Arc::new(Store::open_in_memory().expect("store"));
    let t0 = 1_700_000_000i64;
    let clock = Arc::new(ManualClock::new(t0));
    let op_pid = 9010;
    let broker = Broker::new(
        Arc::clone(&store),
        BrokerConfig {
            dangerously_skip_guardrails: false,
            operator_probe: Arc::new(MockProbe::standard_operator(op_pid)),
            clock: Arc::clone(&clock) as Arc<dyn Clock>,
        },
    )
    .expect("broker");

    let alpha = register_and_join(&broker, op_pid, "claude", "sid-a", "alpha", 1091);
    let beta = register_and_join(&broker, op_pid, "codex", "sid-b", "beta", 1092);
    let gamma = register_and_join(&broker, op_pid, "codex", "sid-g", "gamma", 1093);
    store
        .mark_attachment_offline(&gamma.attachment_id, clock.now_secs())
        .expect("mark gamma offline");

    let old_sent = alpha
        .call(
            &broker,
            Some("op-old-30d"),
            RpcMethod::Send {
                msg_type: MessageType::Fyi,
                recipients: vec!["@beta".to_string()],
                body: "old secret message body".to_string(),
            },
        )
        .expect("old send");
    let RpcResult::MessageSent {
        short_id: old_short,
        ..
    } = old_sent
    else {
        panic!("expected MessageSent");
    };

    let fake = Arc::new(FakeDeliverer::accepting());
    let worker = DeliveryWorker::new(
        Arc::clone(&store),
        Arc::clone(broker.barrier()),
        Arc::clone(&fake) as Arc<dyn HarnessDeliverer>,
        "worker-1",
        broker.daemon_gen(),
    )
    .with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
    .with_probe(Arc::clone(broker.probe()));
    worker.step_once(clock.now_secs()).expect("deliver old");

    // Medium 10: an FYI fetched via `inbox` (remains `stored` with `inbox_fetched_at IS NOT NULL`)
    // MUST also be purged after 30 days, while an un-fetched offline `stored` FYI survives!
    let old_inbox_sent = alpha
        .call(
            &broker,
            None,
            RpcMethod::Send {
                msg_type: MessageType::Fyi,
                recipients: vec!["@beta".to_string()],
                body: "old inbox-fetched fyi must purge after 30d".to_string(),
            },
        )
        .expect("old inbox send");
    let RpcResult::MessageSent {
        short_id: old_inbox_short,
        ..
    } = old_inbox_sent
    else {
        panic!("expected MessageSent");
    };
    let fetched = beta
        .call(&broker, None, RpcMethod::Inbox { cursor: None })
        .expect("inbox");
    assert!(
        matches!(fetched, RpcResult::Inbox { ref items, .. } if items.iter().any(|i| i.short_id == old_inbox_short))
    );

    let old_unfetched_sent = alpha
        .call(
            &broker,
            None,
            RpcMethod::Send {
                msg_type: MessageType::Fyi,
                recipients: vec!["@gamma".to_string()],
                body: "old unfetched offline fyi survives until fetched".to_string(),
            },
        )
        .expect("old unfetched send");
    let RpcResult::MessageSent {
        short_id: old_unfetched_short,
        ..
    } = old_unfetched_sent
    else {
        panic!("expected MessageSent");
    };

    clock.advance(25 * 86_400);
    let recent_sent = alpha
        .call(
            &broker,
            Some("op-recent"),
            RpcMethod::Send {
                msg_type: MessageType::Fyi,
                recipients: vec!["@beta".to_string()],
                body: "recent message must survive".to_string(),
            },
        )
        .expect("recent send");
    let RpcResult::MessageSent {
        short_id: recent_short,
        ..
    } = recent_sent
    else {
        panic!("expected MessageSent");
    };
    worker.step_once(clock.now_secs()).expect("deliver recent");

    clock.advance(6 * 86_400);
    let agent_sweep = alpha
        .call(&broker, None, RpcMethod::RunRetentionSweep)
        .expect_err("agent sweep denied");
    assert_eq!(agent_sweep.code, ErrorCode::NotOperatorTerminal);

    let sweep = broker
        .handle_request(
            op_peer(op_pid),
            &RpcRequest::new(None, CallerClaim::default(), RpcMethod::RunRetentionSweep),
        )
        .into_result()
        .expect("operator sweep");
    let RpcResult::RetentionSweep(summary) = sweep else {
        panic!("expected RetentionSweep");
    };
    assert_eq!(summary.retention_days, 30);
    // 2 expired messages (`old_sent` + `old_inbox_sent`) + 3 atomic `join` events created at `t0`.
    assert_eq!(summary.bodies_purged, 5);
    assert_eq!(summary.tombstones_marked, 5);

    let shown_old = alpha
        .call(
            &broker,
            None,
            RpcMethod::Show {
                short_id: old_short.clone(),
            },
        )
        .expect("show old");
    let RpcResult::ShownMessage {
        body, body_purged, ..
    } = shown_old
    else {
        panic!("expected ShownMessage");
    };
    assert!(body.is_none());
    assert!(body_purged);
    assert!(
        store
            .short_id_registry_status(&old_short)
            .expect("reg")
            .expect("present")
            .is_some()
    );

    // Medium 10: expired inbox-fetched FYI body MUST be purged too.
    let shown_old_inbox = alpha
        .call(
            &broker,
            None,
            RpcMethod::Show {
                short_id: old_inbox_short.clone(),
            },
        )
        .expect("show old inbox-fetched");
    assert!(matches!(
        shown_old_inbox,
        RpcResult::ShownMessage {
            body: None,
            body_purged: true,
            ..
        }
    ));

    // Un-fetched offline FYI MUST survive until fetched/delivered.
    let shown_old_unfetched = alpha
        .call(
            &broker,
            None,
            RpcMethod::Show {
                short_id: old_unfetched_short,
            },
        )
        .expect("show old unfetched offline");
    assert!(matches!(
        shown_old_unfetched,
        RpcResult::ShownMessage {
            body: Some(ref b),
            body_purged: false,
            ..
        } if b == "old unfetched offline fyi survives until fetched"
    ));

    let op_old = alpha
        .call(
            &broker,
            None,
            RpcMethod::OpLookup {
                op_id: "op-old-30d".to_string(),
            },
        )
        .expect("op lookup");
    assert!(matches!(op_old, RpcResult::OpResult { found: false, .. }));

    let shown_recent = alpha
        .call(
            &broker,
            None,
            RpcMethod::Show {
                short_id: recent_short,
            },
        )
        .expect("show recent");
    assert!(matches!(
        shown_recent,
        RpcResult::ShownMessage {
            body: Some(ref b),
            body_purged: false,
            ..
        } if b == "recent message must survive"
    ));

    store
        .reserve_short_id_for_test("tmb9", "message", "deleted-msg-id", t0, Some(t0 + 100))
        .expect("reserve tombstone");
    let tomb_err = broker
        .handle_request(
            op_peer(op_pid),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::Show {
                    short_id: "tmb9".to_string(),
                },
            ),
        )
        .into_result()
        .expect_err("tombstoned id must report TombstonedId");
    assert_eq!(tomb_err.code, ErrorCode::TombstonedId);
}

// ---------------------------------------------------------------------------
// 11. m2a_plugin_http_uds_auth_and_delivery (`C2`, `C3`, `H2`, `H12`, `M18`)
// ---------------------------------------------------------------------------

#[test]
fn m2a_plugin_http_uds_auth_and_delivery() {
    let rt = tempfile::Builder::new()
        .prefix("cyrd-")
        .tempdir_in("/tmp")
        .expect("short /tmp runtime dir");
    let st = tempfile::tempdir().expect("state dir");

    let self_pid = std::process::id();
    let mut cfg = ServerConfig::with_dirs(rt.path().join("s"), st.path().to_path_buf());
    cfg.broker_config.operator_probe = Arc::new(MockProbe::standard_operator(self_pid));
    let server = DaemonServer::start(cfg).expect("start server");
    let plugin_sock = server.plugin_sock().to_path_buf();

    // 1. Unauthenticated GET /events MUST return 401!
    let mut s_unauth = UnixStream::connect(&plugin_sock).expect("connect");
    s_unauth
        .write_all(b"GET /events?sid=s1&att=a1 HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .expect("write");
    let mut resp_unauth = String::new();
    s_unauth.read_to_string(&mut resp_unauth).expect("read");
    assert!(resp_unauth.starts_with("HTTP/1.1 401"));

    // 2. Subagent POST /hello (`agent_id` set) MUST return 403 (`C2`)!
    let sub_body = serde_json::to_vec(&PluginHelloRequest {
        sid: "claude-sid-sub".to_string(),
        att: "nonce-sub".to_string(),
        agent_id: Some("subagent-9".to_string()),
        cwd: Some("/tmp/ws".to_string()),
        transcript_path: None,
        harness_version: Some("2.1.354".to_string()),
        sandbox_mode: Some("sandbox-enabled".to_string()),
        permission_mode: Some("default".to_string()),
    })
    .expect("json");
    let mut s_sub = UnixStream::connect(&plugin_sock).expect("connect sub");
    write!(
        s_sub,
        "POST /hello HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n",
        sub_body.len()
    )
    .expect("head");
    s_sub.write_all(&sub_body).expect("body");
    let mut raw_sub = String::new();
    s_sub.read_to_string(&mut raw_sub).expect("read sub");
    assert!(
        raw_sub.starts_with("HTTP/1.1 403"),
        "subagent /hello must fail: {raw_sub}"
    );

    // 3. Valid POST /hello registers Claude attachment and returns plugin token.
    let hello_body = serde_json::to_vec(&PluginHelloRequest {
        sid: "claude-sid-1".to_string(),
        att: "plugin-nonce-1".to_string(),
        agent_id: None,
        cwd: Some("/tmp/ws".to_string()),
        transcript_path: None,
        harness_version: Some("2.1.354".to_string()),
        sandbox_mode: Some("sandbox-enabled".to_string()),
        permission_mode: Some("default".to_string()),
    })
    .expect("json");
    let mut s_hello = UnixStream::connect(&plugin_sock).expect("connect hello");
    write!(
        s_hello,
        "POST /hello HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n",
        hello_body.len()
    )
    .expect("head");
    s_hello.write_all(&hello_body).expect("body");
    let mut raw_hello = String::new();
    s_hello.read_to_string(&mut raw_hello).expect("read hello");
    assert!(raw_hello.starts_with("HTTP/1.1 200"));
    let json_body = raw_hello.split("\r\n\r\n").nth(1).expect("body");
    let hello_resp: PluginHelloResponse = serde_json::from_str(json_body).expect("parse hello");

    // 4. `POST /cmd` with `origin_kind == "composer"` succeeds ONLY via authenticated `plugin.sock` (`C3`)!
    let cmd_body = serde_json::to_vec(&PluginCmdRequest {
        sid: "claude-sid-1".to_string(),
        att: hello_resp.attachment_id.clone(),
        origin_kind: "composer".to_string(),
        args: vec!["joinas".to_string(), "claude-host".to_string()],
        op_id: Some("op-composer-join".to_string()),
    })
    .expect("cmd json");
    let mut s_cmd = UnixStream::connect(&plugin_sock).expect("connect cmd");
    write!(
        s_cmd,
        "POST /cmd HTTP/1.1\r\nHost: localhost\r\nX-Callyard-Hook-Token: {}\r\nContent-Length: {}\r\n\r\n",
        hello_resp.hook_token,
        cmd_body.len()
    )
    .expect("cmd head");
    s_cmd.write_all(&cmd_body).expect("cmd body");
    let mut raw_cmd = String::new();
    s_cmd.read_to_string(&mut raw_cmd).expect("cmd resp");
    assert!(
        raw_cmd.starts_with("HTTP/1.1 200"),
        "composer /cmd must succeed: {raw_cmd}"
    );
    let cmd_resp: PluginCmdResponse =
        serde_json::from_str(raw_cmd.split("\r\n\r\n").nth(1).expect("body")).expect("parse cmd");
    assert!(cmd_resp.ok);

    // 5. Wrong token on GET /events MUST return 403!
    let mut s_bad = UnixStream::connect(&plugin_sock).expect("connect bad");
    write!(
        s_bad,
        "GET /events?sid=claude-sid-1&att={} HTTP/1.1\r\nHost: localhost\r\nX-Callyard-Hook-Token: wrong\r\n\r\n",
        hello_resp.attachment_id
    )
    .expect("write bad");
    let mut resp_bad = String::new();
    s_bad.read_to_string(&mut resp_bad).expect("read bad");
    assert!(resp_bad.starts_with("HTTP/1.1 403"));

    // Create a REAL delivery for `claude-host` so `/ack` ownership (`M18`) and late-ack resolution (`H12`) are verified!
    let codex_sender = register_and_join(
        server.broker(),
        self_pid,
        "codex",
        "codex-sid-s",
        "sender",
        4100,
    );
    let sent = codex_sender
        .call(
            server.broker(),
            None,
            RpcMethod::Send {
                msg_type: MessageType::Request,
                recipients: vec!["@claude-host".to_string()],
                body: "hello claude via plugin.sock".to_string(),
            },
        )
        .expect("send to claude-host");
    let RpcResult::MessageSent {
        short_id,
        delivery_ids,
        ..
    } = sent
    else {
        panic!("expected MessageSent");
    };

    // 6. `/ack` referencing an UNOWNED / nonexistent delivery MUST return 403 (`M18`)!
    let bad_ack_body = serde_json::to_vec(&PluginAckRequest {
        delivery_id: "dlv-belongs-to-nobody".to_string(),
        attempt_id: "atm-x".to_string(),
        sid: "claude-sid-1".to_string(),
        att: hello_resp.attachment_id.clone(),
        ok: true,
        submit_rejected_before_enqueue: false,
        native_corr_id: Some("x".to_string()),
        error: None,
        guidance_included: false,
        compaction_epoch: 0,
    })
    .expect("bad ack json");
    let mut s_foreign_ack = UnixStream::connect(&plugin_sock).expect("connect bad ack");
    write!(
        s_foreign_ack,
        "POST /ack HTTP/1.1\r\nHost: localhost\r\nX-Callyard-Hook-Token: {}\r\nContent-Length: {}\r\n\r\n",
        hello_resp.hook_token,
        bad_ack_body.len()
    )
    .expect("head");
    s_foreign_ack.write_all(&bad_ack_body).expect("body");
    let mut raw_back = String::new();
    s_foreign_ack.read_to_string(&mut raw_back).expect("read");
    assert!(
        raw_back.starts_with("HTTP/1.1 403"),
        "foreign delivery /ack must return 403 (M18): {raw_back}"
    );

    // 7. Authenticated GET /events receives pushed event from the daemon's real worker and POST /ack accepts it!
    let sock_reader = plugin_sock.clone();
    let att_id = hello_resp.attachment_id.clone();
    let tok = hello_resp.hook_token.clone();
    let reader_handle = thread::spawn(move || {
        let mut s = UnixStream::connect(&sock_reader).expect("connect events");
        s.set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        write!(
            s,
            "GET /events?sid=claude-sid-1&att={att_id} HTTP/1.1\r\nHost: localhost\r\nX-Callyard-Hook-Token: {tok}\r\n\r\n"
        )
        .expect("write events");
        let mut reader = BufReader::new(s);
        loop {
            let mut h = String::new();
            reader.read_line(&mut h).expect("header");
            if h == "\r\n" || h.is_empty() {
                break;
            }
        }
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).expect("event line");
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                let ev: PluginOutboundEvent = serde_json::from_str(trimmed).expect("parse event");
                let ack_body = serde_json::to_vec(&PluginAckRequest {
                    delivery_id: ev.delivery_id.clone(),
                    attempt_id: ev.attempt_id.clone(),
                    sid: "claude-sid-1".to_string(),
                    att: att_id.clone(),
                    ok: true,
                    submit_rejected_before_enqueue: false,
                    native_corr_id: Some("claude-submit-1".to_string()),
                    error: None,
                    guidance_included: false,
                    compaction_epoch: 0,
                })
                .expect("ack json");
                let mut s_ack = UnixStream::connect(&sock_reader).expect("connect ack");
                write!(
                    s_ack,
                    "POST /ack HTTP/1.1\r\nHost: localhost\r\nX-Callyard-Hook-Token: {tok}\r\nContent-Length: {}\r\n\r\n",
                    ack_body.len()
                )
                .expect("ack head");
                s_ack.write_all(&ack_body).expect("ack body");
                let mut ack_raw = String::new();
                s_ack.read_to_string(&mut ack_raw).expect("ack resp");
                assert!(ack_raw.starts_with("HTTP/1.1 200"));
                return ev;
            }
        }
    });

    let received = reader_handle.join().expect("reader thread");
    assert_eq!(received.short_id, short_id);

    // Wait briefly for daemon worker to record `Accepted`.
    let mut accepted = false;
    for _ in 0..40 {
        if let Some(d) = server
            .broker()
            .store()
            .get_delivery(&delivery_ids[0])
            .expect("get")
            && d.status == DeliveryStatus::Accepted
        {
            accepted = true;
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert!(accepted, "delivery must reach Accepted via plugin.sock");

    // Wait for the disconnected `/events` stream handler to notice EOF (keeps test fast!).
    for _ in 0..60 {
        if server
            .plugin_hub()
            .connected_stream_count(&hello_resp.attachment_id)
            == 0
        {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }

    // 8. Late `/ack` resolution (`H12`): simulate an Unknown delivery receiving a late positive `/ack`!
    let sent2 = codex_sender
        .call(
            server.broker(),
            None,
            RpcMethod::Send {
                msg_type: MessageType::Fyi,
                recipients: vec!["@claude-host".to_string()],
                body: "late ack recovery test".to_string(),
            },
        )
        .expect("send 2");
    let RpcResult::MessageSent {
        delivery_ids: dlv2_ids,
        ..
    } = sent2
    else {
        panic!("expected MessageSent");
    };
    // Wait briefly for worker to fast-fail delivery 2 into `failed_retryable` (<1ms, H3),
    // then transition it into `Unknown` and POST late `/ack` to `plugin.sock`!
    let mut dlv2_cur = server
        .broker()
        .store()
        .get_delivery(&dlv2_ids[0])
        .expect("get")
        .expect("exists");
    for _ in 0..40 {
        if dlv2_cur.status == DeliveryStatus::FailedRetryable {
            break;
        }
        thread::sleep(Duration::from_millis(50));
        dlv2_cur = server
            .broker()
            .store()
            .get_delivery(&dlv2_ids[0])
            .expect("get")
            .expect("exists");
    }
    assert_eq!(
        dlv2_cur.status,
        DeliveryStatus::FailedRetryable,
        "disconnected stream must fast-fail delivery 2 into FailedRetryable"
    );
    {
        let now = server.broker().now_secs();
        let claimed = server
            .broker()
            .store()
            .claim_next_delivery(
                "test-late",
                server.broker().daemon_gen(),
                now + 100,
                Some(DeliveryLane::Peer),
            )
            .expect("claim")
            .expect("claimed");
        let sha = callyard_protocol::sha256_hex(b"late-ack-sha");
        assert!(
            server
                .broker()
                .store()
                .commit_attempting(
                    &claimed.delivery_id,
                    "test-late",
                    server.broker().daemon_gen(),
                    claimed.expected_attachment_gen,
                    "atm-late-1",
                    &sha,
                    now + 100
                )
                .expect("attempting")
        );
        server
            .broker()
            .store()
            .record_attempt_unknown(&claimed.delivery_id, "atm-late-1", "ack timeout", now + 101)
            .expect("unknown");

        // Now send late positive `/ack` over real `plugin.sock`!
        let late_ack = serde_json::to_vec(&PluginAckRequest {
            delivery_id: claimed.delivery_id.clone(),
            attempt_id: "atm-late-1".to_string(),
            sid: "claude-sid-1".to_string(),
            att: hello_resp.attachment_id.clone(),
            ok: true,
            submit_rejected_before_enqueue: false,
            native_corr_id: Some("claude-late-corr-99".to_string()),
            error: None,
            guidance_included: false,
            compaction_epoch: 0,
        })
        .expect("late ack json");
        let mut s_late = UnixStream::connect(&plugin_sock).expect("connect late");
        write!(
            s_late,
            "POST /ack HTTP/1.1\r\nHost: localhost\r\nX-Callyard-Hook-Token: {}\r\nContent-Length: {}\r\n\r\n",
            hello_resp.hook_token,
            late_ack.len()
        )
        .expect("head");
        s_late.write_all(&late_ack).expect("body");
        let mut raw_late = String::new();
        s_late.read_to_string(&mut raw_late).expect("read late");
        assert!(
            raw_late.contains("\"resolved_unknown\":true"),
            "late ack must resolve unknown (H12): {raw_late}"
        );

        let resolved = server
            .broker()
            .store()
            .get_delivery(&claimed.delivery_id)
            .expect("get")
            .expect("exists");
        assert_eq!(resolved.status, DeliveryStatus::Accepted);
        assert_eq!(resolved.uncertain_attempt_id.as_deref(), Some("atm-late-1"));
        assert_eq!(
            resolved.observed_native_corr_id.as_deref(),
            Some("claude-late-corr-99")
        );
    }

    server.shutdown();
}

// ---------------------------------------------------------------------------
// 12. m2a_call_ticket_server_side_digest_blocks_tampering_and_replay (`H6`, `M17`)
// ---------------------------------------------------------------------------

#[test]
fn m2a_call_ticket_server_side_digest_blocks_tampering_and_replay() {
    let store = Arc::new(Store::open_in_memory().expect("store"));
    let clock = Arc::new(ManualClock::new(1_700_000_000));
    let op_pid = 9099;
    let broker = Broker::new(
        Arc::clone(&store),
        BrokerConfig {
            dangerously_skip_guardrails: false,
            operator_probe: Arc::new(
                MockProbe::standard_operator(op_pid)
                    .with_child(3001, 3000)
                    .with_child(3002, 3000),
            ),
            clock: Arc::clone(&clock) as Arc<dyn Clock>,
        },
    )
    .expect("broker");

    let alpha = register_and_join(&broker, op_pid, "claude", "sid-a", "alpha", 3000);
    let _beta = register_and_join(&broker, op_pid, "codex", "sid-b", "beta", 4000);

    let authorized_method = RpcMethod::Send {
        msg_type: MessageType::Fyi,
        recipients: vec!["@beta".to_string()],
        body: "authorized body".to_string(),
    };
    let digest = canonical_request_digest(&authorized_method).expect("digest");

    let minted = broker
        .handle_request_on(
            SocketChannel::Hook,
            PeerCreds {
                uid: current_euid(),
                pid: 3001,
            },
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::AuthorizeCall {
                    harness: "claude".to_string(),
                    native_session_id: "sid-a".to_string(),
                    attachment_id: Some(alpha.attachment_id.clone()),
                    tool_use_id: "toolu_1".to_string(),
                    command_sha256: digest.clone(),
                    agent_id: None,
                    ttl_secs: Some(60),
                },
            ),
        )
        .into_result()
        .expect("mint ticket");
    let RpcResult::CallTicket { ticket, .. } = minted else {
        panic!("expected CallTicket");
    };

    // 1. M17: Wrong-PID process presenting stolen ticket fails PeerPidMismatch WITHOUT burning the ticket!
    let wrong_pid_err = broker
        .handle_request_on(
            SocketChannel::Broker,
            PeerCreds {
                uid: current_euid(),
                pid: 4000,
            },
            &RpcRequest::new(
                Some("op-ticket-retry".to_string()),
                CallerClaim {
                    call_ticket: Some(ticket.clone()),
                    ..CallerClaim::default()
                },
                authorized_method.clone(),
            ),
        )
        .into_result()
        .expect_err("wrong PID must fail");
    assert_eq!(wrong_pid_err.code, ErrorCode::PeerPidMismatch);

    // 2. Tampered body with spoofed `command_sha256` fails CommandHashMismatch WITHOUT burning the ticket!
    let tampered_err = broker
        .handle_request_on(
            SocketChannel::Broker,
            PeerCreds {
                uid: current_euid(),
                pid: 3002,
            },
            &RpcRequest::new(
                Some("op-ticket-retry".to_string()),
                CallerClaim {
                    call_ticket: Some(ticket.clone()),
                    command_sha256: Some(digest),
                    ..CallerClaim::default()
                },
                RpcMethod::Send {
                    msg_type: MessageType::Fyi,
                    recipients: vec!["@beta".to_string()],
                    body: "TAMPERED EVIL BODY".to_string(),
                },
            ),
        )
        .into_result()
        .expect_err("tampered body must fail");
    assert_eq!(tampered_err.code, ErrorCode::CommandHashMismatch);

    // 3. Legitimate descendant PID 3002 still succeeds because neither wrong PID nor bad hash burned the ticket!
    let first = broker
        .handle_request_on(
            SocketChannel::Broker,
            PeerCreds {
                uid: current_euid(),
                pid: 3002,
            },
            &RpcRequest::new(
                Some("op-ticket-retry".to_string()),
                CallerClaim {
                    call_ticket: Some(ticket.clone()),
                    ..CallerClaim::default()
                },
                authorized_method.clone(),
            ),
        )
        .into_result()
        .expect("authorized call succeeds");

    // 4. H6: Retrying the EXACT SAME `op_id` + ticket (lost response) replays the cached result read-only!
    let replayed = broker
        .handle_request_on(
            SocketChannel::Broker,
            PeerCreds {
                uid: current_euid(),
                pid: 3002,
            },
            &RpcRequest::new(
                Some("op-ticket-retry".to_string()),
                CallerClaim {
                    call_ticket: Some(ticket.clone()),
                    ..CallerClaim::default()
                },
                authorized_method.clone(),
            ),
        )
        .into_result()
        .expect("retried ticket with same op_id must replay cached result (H6)");
    assert_eq!(replayed, first);

    // 5. Replaying consumed ticket with a NEW `op_id` or NO `op_id` MUST fail closed (`InvalidOrReplayedTicket`)!
    let replay_new_op = broker
        .handle_request_on(
            SocketChannel::Broker,
            PeerCreds {
                uid: current_euid(),
                pid: 3002,
            },
            &RpcRequest::new(
                Some("op-brand-new".to_string()),
                CallerClaim {
                    call_ticket: Some(ticket.clone()),
                    ..CallerClaim::default()
                },
                authorized_method.clone(),
            ),
        )
        .into_result()
        .expect_err("consumed ticket with fresh op_id must fail");
    assert_eq!(replay_new_op.code, ErrorCode::InvalidOrReplayedTicket);

    let replay_no_op = broker
        .handle_request_on(
            SocketChannel::Broker,
            PeerCreds {
                uid: current_euid(),
                pid: 3002,
            },
            &RpcRequest::new(
                None,
                CallerClaim {
                    call_ticket: Some(ticket),
                    ..CallerClaim::default()
                },
                authorized_method,
            ),
        )
        .into_result()
        .expect_err("consumed ticket without op_id must fail");
    assert_eq!(replay_no_op.code, ErrorCode::InvalidOrReplayedTicket);
}

// ---------------------------------------------------------------------------
// 13. m2a_security_channel_isolation_and_takeover_rejection (`C2`, `C3`, `H1`, `H7`)
// ---------------------------------------------------------------------------

#[test]
fn m2a_security_channel_isolation_and_takeover_rejection() {
    let store = Arc::new(Store::open_in_memory().expect("store"));
    let clock = Arc::new(ManualClock::new(1_700_000_000));
    let op_pid = 9050;
    let dead_pids = Arc::new(Mutex::new(HashSet::new()));
    let probe = Arc::new(
        MockProbe::standard_operator(op_pid)
            .with_invalid_harness_pid(6666)
            .with_dead_pids(Arc::clone(&dead_pids)),
    );
    let broker = Broker::new(
        Arc::clone(&store),
        BrokerConfig {
            dangerously_skip_guardrails: true,
            operator_probe: probe,
            clock: Arc::clone(&clock) as Arc<dyn Clock>,
        },
    )
    .expect("broker");

    let alpha = register_and_join(&broker, op_pid, "claude", "sid-victim", "alpha", 5001);
    let codex = register_and_join(&broker, op_pid, "codex", "sid-codex", "beta", 5002);

    // 1. C2: Non-harness executable PID 6666 cannot register a session!
    let bad_exe = broker
        .handle_request_on(
            SocketChannel::Hook,
            PeerCreds {
                uid: current_euid(),
                pid: 6666,
            },
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::RegisterSession {
                    harness: "claude".to_string(),
                    profile_ns: "default".to_string(),
                    native_session_id: "sid-spoof".to_string(),
                    root_pid: 6666,
                    harness_version: "2.1.0".to_string(),
                    sandbox_mode: "default".to_string(),
                    permission_mode: "default".to_string(),
                    cwd: "/tmp".to_string(),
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
        .expect_err("non-harness PID must be refused (C2)");
    assert_eq!(bad_exe.code, ErrorCode::Forbidden);

    // 2. C2: Another live PID (5099) cannot hijack `sid-victim` while PID 5001 is still alive!
    let hijack_err = broker
        .handle_request_on(
            SocketChannel::Hook,
            PeerCreds {
                uid: current_euid(),
                pid: 5099,
            },
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::RegisterSession {
                    harness: "claude".to_string(),
                    profile_ns: "default".to_string(),
                    native_session_id: "sid-victim".to_string(),
                    root_pid: 5099,
                    harness_version: "2.1.0".to_string(),
                    sandbox_mode: "default".to_string(),
                    permission_mode: "default".to_string(),
                    cwd: "/tmp".to_string(),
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
        .expect_err("live-PID takeover MUST be refused (C2)");
    assert_eq!(hijack_err.code, ErrorCode::Forbidden);

    // 3. H1: Reusable `hook_token` is REJECTED on `broker.sock`!
    let hook_tok_err = broker
        .handle_request_on(
            SocketChannel::Broker,
            alpha.peer(),
            &RpcRequest::new(
                None,
                CallerClaim {
                    harness: Some("claude".to_string()),
                    native_session_id: Some("sid-victim".to_string()),
                    attachment_id: Some(alpha.attachment_id.clone()),
                    hook_token: Some(alpha.hook_token.clone()),
                    ..CallerClaim::default()
                },
                RpcMethod::List,
            ),
        )
        .into_result()
        .expect_err("reusable hook_token on broker.sock MUST fail (H1)");
    assert_eq!(hook_tok_err.code, ErrorCode::Unauthorized);

    // 4. H1: Replaying the same Codex `tool_use_id` on `hook.sock` fails `InvalidOrReplayedTicket`!
    let relay_req = RpcRequest::new(
        None,
        CallerClaim {
            harness: Some("codex".to_string()),
            native_session_id: Some("sid-codex".to_string()),
            attachment_id: Some(codex.attachment_id.clone()),
            tool_use_id: Some("tu-fixed-replay".to_string()),
            ..CallerClaim::default()
        },
        RpcMethod::List,
    );
    broker
        .handle_request_on(SocketChannel::Hook, codex.peer(), &relay_req)
        .into_result()
        .expect("first relay succeeds");
    let replay_tu = broker
        .handle_request_on(SocketChannel::Hook, codex.peer(), &relay_req)
        .into_result()
        .expect_err("replayed Codex tool_use_id must fail (H1)");
    assert_eq!(replay_tu.code, ErrorCode::InvalidOrReplayedTicket);

    // 5. H7: `leave` AND `joinas` are strictly idempotent when retried with the same `op_id`!
    let leave_1 = codex
        .call(
            &broker,
            Some("op-idemp-leave"),
            RpcMethod::Leave {
                for_member: None,
                confirmation_id: None,
            },
        )
        .expect("first leave");
    let leave_2 = codex
        .call(
            &broker,
            Some("op-idemp-leave"),
            RpcMethod::Leave {
                for_member: None,
                confirmation_id: None,
            },
        )
        .expect("retried leave must replay Left instead of NotJoined (H7)");
    assert_eq!(leave_1, leave_2);

    let join_1 = codex
        .call(
            &broker,
            Some("op-idemp-join"),
            RpcMethod::JoinAs {
                name: Some("beta-rejoined".to_string()),
                target_session: None,
                reclaim: false,
                description: "back again".to_string(),
                confirmation_id: None,
            },
        )
        .expect("first join");
    let join_2 = codex
        .call(
            &broker,
            Some("op-idemp-join"),
            RpcMethod::JoinAs {
                name: Some("beta-rejoined".to_string()),
                target_session: None,
                reclaim: false,
                description: "back again".to_string(),
                confirmation_id: None,
            },
        )
        .expect("retried joinas must replay Joined (H7)");
    assert_eq!(join_1, join_2);
}

// ---------------------------------------------------------------------------
// 14. m2a_disconnected_claude_fast_fails_and_observe_prompt_resolves_unknown (`H2`, `H3`, `H12`)
// ---------------------------------------------------------------------------

#[test]
fn m2a_disconnected_claude_fast_fails_and_observe_prompt_resolves_unknown() {
    let store = Arc::new(Store::open_in_memory().expect("store"));
    let clock = Arc::new(ManualClock::new(1_700_000_000));
    let op_pid = 9060;
    let dead_pids = Arc::new(Mutex::new(HashSet::new()));
    let probe =
        Arc::new(MockProbe::standard_operator(op_pid).with_dead_pids(Arc::clone(&dead_pids)));
    let broker = Broker::new(
        Arc::clone(&store),
        BrokerConfig {
            dangerously_skip_guardrails: false,
            operator_probe: Arc::clone(&probe) as Arc<dyn OperatorProbe>,
            clock: Arc::clone(&clock) as Arc<dyn Clock>,
        },
    )
    .expect("broker");

    let alpha = register_and_join(&broker, op_pid, "codex", "sid-a", "alpha", 6001);
    let disconnected = register_and_join(&broker, op_pid, "claude", "sid-dead", "ghost", 6002);
    let _healthy = register_and_join(&broker, op_pid, "claude", "sid-ok", "live", 6003);

    // Send 1 message to disconnected Claude session (with NO `/events` stream connected).
    let sent = alpha
        .call(
            &broker,
            None,
            RpcMethod::Send {
                msg_type: MessageType::Fyi,
                recipients: vec!["@ghost".to_string()],
                body: "hello ghost".to_string(),
            },
        )
        .expect("send ghost");
    let RpcResult::MessageSent {
        short_id,
        delivery_ids,
        ..
    } = sent
    else {
        panic!("expected MessageSent");
    };

    // H3: PluginHub with 20s default ack timeout MUST fast-fail disconnected attachment in < 500 ms!
    let hub = Arc::new(callyard_daemon::PluginHub::default());
    let worker = DeliveryWorker::new(
        Arc::clone(&store),
        Arc::clone(broker.barrier()),
        Arc::clone(&hub) as Arc<dyn HarnessDeliverer>,
        "worker-h3",
        broker.daemon_gen(),
    )
    .with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
    .with_probe(Arc::clone(&probe) as Arc<dyn OperatorProbe>);

    // H3: Alive disconnected Claude attachment MUST fast-fail in < 500 ms without waiting 20s!
    let t0 = Instant::now();
    let step_alive = worker
        .step_once(clock.now_secs())
        .expect("step alive ghost");
    let elapsed = t0.elapsed();
    assert!(
        elapsed < Duration::from_millis(500),
        "disconnected Claude MUST fast-fail without waiting 20s (took {elapsed:?}, H3)"
    );
    assert!(matches!(
        step_alive,
        StepOutcome::Dispatched {
            final_status: DeliveryStatus::FailedRetryable,
            ..
        }
    ));

    // Medium 6: Once ghost PID exits, next step fences out BEFORE attempting and marks `@ghost` offline!
    dead_pids.lock().expect("dead").insert(6002);
    clock.advance(60);
    let step_dead = worker.step_once(clock.now_secs()).expect("step dead ghost");
    assert_eq!(
        step_dead,
        StepOutcome::FencedOutBeforeAttempting {
            delivery_id: delivery_ids[0].clone()
        }
    );
    assert_eq!(
        store
            .get_live_membership(&disconnected.conversation_id)
            .expect("mem")
            .expect("exists")
            .status,
        "offline",
        "exited root PID must automatically transition membership offline (H3, Medium 6)"
    );

    // H12: Verify Claude `ObservePrompt` (`UserPromptSubmit` hook path) resolves `Unknown -> Accepted`!
    // Re-register ghost as alive so we can test `ObservePrompt` cleanly on `sid-dead`:
    dead_pids.lock().expect("dead").remove(&6002);
    let _re = register_and_join(&broker, op_pid, "claude", "sid-dead", "ghost", 6002);
    let claimed = store
        .claim_next_delivery(
            "w-obs",
            broker.daemon_gen(),
            clock.now_secs() + 120,
            Some(DeliveryLane::Peer),
        )
        .expect("claim")
        .expect("claimed");
    let dispatch = callyard_daemon::build_dispatch(&claimed);
    assert!(
        store
            .commit_attempting(
                &dispatch.delivery_id,
                "w-obs",
                broker.daemon_gen(),
                dispatch.expected_attachment_gen,
                &dispatch.attempt_id,
                &dispatch.rendered_envelope_sha256,
                clock.now_secs() + 120,
            )
            .expect("attempting")
    );
    store
        .record_attempt_unknown(
            &dispatch.delivery_id,
            &dispatch.attempt_id,
            "simulated timeout",
            clock.now_secs() + 121,
        )
        .expect("unknown");

    let (parsed_id, parsed_sha) =
        callyard_harnesses::claude::extract_incoming_envelope_sha256(&dispatch.rendered_text)
            .expect("extract envelope sha");
    assert_eq!(parsed_id, short_id);

    let obs_prompt = broker
        .handle_request_on(
            SocketChannel::Hook,
            PeerCreds {
                uid: current_euid(),
                pid: 6002,
            },
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::ObservePrompt {
                    harness: "claude".to_string(),
                    native_session_id: "sid-dead".to_string(),
                    short_id: parsed_id,
                    envelope_sha256: parsed_sha,
                    native_corr_id: "ups-prompt-1".to_string(),
                },
            ),
        )
        .into_result()
        .expect("ObservePrompt succeeds");
    assert_eq!(
        obs_prompt,
        RpcResult::PromptObserved {
            resolved_delivery_id: Some(delivery_ids[0].clone()),
            status: Some(DeliveryStatus::Accepted),
            preserved_uncertain_attempt_id: Some(dispatch.attempt_id),
        }
    );
}

#[test]
fn m2a_plugin_error_after_wire_sent_without_pre_enqueue_becomes_unknown() {
    let rt = tempfile::Builder::new()
        .prefix("cyrd-")
        .tempdir_in("/tmp")
        .expect("rt");
    let st = tempfile::tempdir().expect("st");
    let self_pid = std::process::id();
    let mut cfg = ServerConfig::with_dirs(rt.path().join("s"), st.path().to_path_buf());
    cfg.broker_config.operator_probe = Arc::new(MockProbe::standard_operator(self_pid));
    let server = DaemonServer::start(cfg).expect("server");
    let plugin_sock = server.plugin_sock().to_path_buf();

    // Register Claude plugin over `/hello` and join via composer `/cmd`.
    let hello_body = serde_json::to_vec(&PluginHelloRequest {
        sid: "claude-h2".to_string(),
        att: "n1".to_string(),
        agent_id: None,
        cwd: Some("/tmp".to_string()),
        transcript_path: None,
        harness_version: Some("2.1.354".to_string()),
        sandbox_mode: Some("sandbox-enabled".to_string()),
        permission_mode: Some("default".to_string()),
    })
    .expect("json");
    let mut s = UnixStream::connect(&plugin_sock).expect("conn");
    write!(
        s,
        "POST /hello HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n",
        hello_body.len()
    )
    .expect("w");
    s.write_all(&hello_body).expect("w");
    let mut raw = String::new();
    s.read_to_string(&mut raw).expect("r");
    let hello_resp: PluginHelloResponse =
        serde_json::from_str(raw.split("\r\n\r\n").nth(1).expect("body")).expect("parse");

    // Join claude-h2 and sender
    server
        .broker()
        .handle_request(
            op_peer(self_pid),
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::JoinAs {
                    name: Some("h2-target".to_string()),
                    target_session: Some("claude-h2".to_string()),
                    reclaim: false,
                    description: "h2".to_string(),
                    confirmation_id: None,
                },
            ),
        )
        .into_result()
        .expect("join");
    let sender = register_and_join(
        server.broker(),
        self_pid,
        "codex",
        "codex-h2",
        "h2-sender",
        6100,
    );

    // Connect `/events` BEFORE sending so `wire_sent` transitions to true immediately!
    let sock_c = plugin_sock.clone();
    let att_c = hello_resp.attachment_id.clone();
    let tok_c = hello_resp.hook_token.clone();
    let reader = thread::spawn(move || {
        let mut s = UnixStream::connect(&sock_c).expect("events");
        s.set_read_timeout(Some(Duration::from_secs(5)))
            .expect("to");
        write!(
            s,
            "GET /events?sid=claude-h2&att={att_c} HTTP/1.1\r\nHost: localhost\r\nX-Callyard-Hook-Token: {tok_c}\r\n\r\n"
        )
        .expect("w");
        let mut br = BufReader::new(s);
        loop {
            let mut h = String::new();
            br.read_line(&mut h).expect("h");
            if h == "\r\n" || h.is_empty() {
                break;
            }
        }
        loop {
            let mut line = String::new();
            br.read_line(&mut line).expect("line");
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                let ev: PluginOutboundEvent = serde_json::from_str(trimmed).expect("ev");
                // Report `ok: false` WITHOUT `submit_rejected_before_enqueue: true` (e.g. ambiguous post-submit failure, H2)!
                let ack = serde_json::to_vec(&PluginAckRequest {
                    delivery_id: ev.delivery_id.clone(),
                    attempt_id: ev.attempt_id.clone(),
                    sid: "claude-h2".to_string(),
                    att: att_c.clone(),
                    ok: false,
                    submit_rejected_before_enqueue: false,
                    native_corr_id: None,
                    error: Some("post-submit ambiguous failure".to_string()),
                    guidance_included: false,
                    compaction_epoch: 0,
                })
                .expect("ack");
                let mut sa = UnixStream::connect(&sock_c).expect("ack conn");
                write!(
                    sa,
                    "POST /ack HTTP/1.1\r\nHost: localhost\r\nX-Callyard-Hook-Token: {tok_c}\r\nContent-Length: {}\r\n\r\n",
                    ack.len()
                )
                .expect("w");
                sa.write_all(&ack).expect("w");
                let mut resp = String::new();
                sa.read_to_string(&mut resp).expect("r");
                assert!(resp.starts_with("HTTP/1.1 200"));
                return ev;
            }
        }
    });

    for _ in 0..40 {
        if server
            .plugin_hub()
            .connected_stream_count(&hello_resp.attachment_id)
            > 0
        {
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }

    let sent = sender
        .call(
            server.broker(),
            None,
            RpcMethod::Send {
                msg_type: MessageType::Fyi,
                recipients: vec!["@h2-target".to_string()],
                body: "ambiguous ack must become Unknown (H2)".to_string(),
            },
        )
        .expect("send");
    let RpcResult::MessageSent { delivery_ids, .. } = sent else {
        panic!("expected MessageSent");
    };

    let _ = reader.join().expect("reader join");
    let mut final_status = DeliveryStatus::Stored;
    for _ in 0..40 {
        final_status = server
            .broker()
            .store()
            .get_delivery(&delivery_ids[0])
            .expect("get")
            .expect("exists")
            .status;
        if final_status == DeliveryStatus::Unknown {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(
        final_status,
        DeliveryStatus::Unknown,
        "ok:false without submit_rejected_before_enqueue after wire_sent MUST become Unknown (H2)"
    );
    server.shutdown();
}

// ---------------------------------------------------------------------------
// 16. m2a_dispatch_barrier_codex_resume_respects_leave (Round 4 Blocking #1)
// ---------------------------------------------------------------------------

fn read_masked_ws_text_frame(stream: &mut UnixStream) -> Option<String> {
    let mut head = [0u8; 2];
    stream.read_exact(&mut head).ok()?;
    let masked = (head[1] & 0x80) != 0;
    let len_code = head[1] & 0x7f;
    let payload_len: usize = match len_code {
        0..=125 => usize::from(len_code),
        126 => {
            let mut ext = [0u8; 2];
            stream.read_exact(&mut ext).ok()?;
            usize::from(u16::from_be_bytes(ext))
        }
        127 => {
            let mut ext = [0u8; 8];
            stream.read_exact(&mut ext).ok()?;
            usize::try_from(u64::from_be_bytes(ext)).ok()?
        }
        _ => return None,
    };
    let mut mask = [0u8; 4];
    if masked {
        stream.read_exact(&mut mask).ok()?;
    }
    let mut payload = vec![0u8; payload_len];
    stream.read_exact(&mut payload).ok()?;
    if masked {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i % 4];
        }
    }
    String::from_utf8(payload).ok()
}

fn write_unmasked_ws_text_frame(stream: &mut UnixStream, payload: &[u8]) {
    let mut out = Vec::with_capacity(payload.len() + 10);
    out.push(0x81);
    if payload.len() < 126 {
        out.push(u8::try_from(payload.len()).expect("len < 126"));
    } else {
        out.push(126);
        out.extend_from_slice(&u16::try_from(payload.len()).expect("len u16").to_be_bytes());
    }
    out.extend_from_slice(payload);
    stream.write_all(&out).expect("write ws frame");
    stream.flush().expect("flush ws frame");
}

fn accept_ws_handshake(stream: &mut UnixStream) {
    use base64::Engine as _;
    use sha1::{Digest as _, Sha1};

    let mut raw = Vec::new();
    let mut byte = [0u8; 1];
    while !raw.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte).expect("handshake read");
        raw.push(byte[0]);
    }
    let headers = String::from_utf8_lossy(&raw);
    let key = headers
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case("sec-websocket-key")
                .then(|| v.trim().to_string())
        })
        .expect("ws key");
    let mut sha = Sha1::new();
    sha.update(key.as_bytes());
    sha.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    let accept = base64::engine::general_purpose::STANDARD.encode(sha.finalize());
    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    stream.write_all(resp.as_bytes()).expect("handshake write");
    stream.flush().expect("handshake flush");
}

#[test]
fn m2a_dispatch_barrier_codex_resume_respects_leave() {
    use std::os::unix::net::UnixListener;

    let tmp = tempfile::Builder::new()
        .prefix("cycdx-r4-")
        .tempdir_in("/tmp")
        .expect("tmp");
    let sock_leave = tmp.path().join("codex-leave.sock");
    let sock_stay = tmp.path().join("codex-stay.sock");

    let store = Arc::new(Store::open_in_memory().expect("store"));
    let clock = Arc::new(ManualClock::new(1_700_000_000));
    let op_pid = 9016;
    let broker = Arc::new(
        Broker::new(
            Arc::clone(&store),
            BrokerConfig {
                dangerously_skip_guardrails: false,
                operator_probe: Arc::new(MockProbe::standard_operator(op_pid)),
                clock: Arc::clone(&clock) as Arc<dyn Clock>,
            },
        )
        .expect("broker"),
    );

    let alpha = register_and_join(&broker, op_pid, "claude", "sid-a", "alpha", 1161);

    // Helper to register a Codex member pointing at a specific mock `app_server_sock`.
    let register_codex_with_sock = |sid: &str, name: &str, pid: u32, sock: &std::path::Path| {
        broker
            .handle_request_on(
                SocketChannel::Hook,
                PeerCreds {
                    uid: current_euid(),
                    pid,
                },
                &RpcRequest::new(
                    None,
                    CallerClaim::default(),
                    RpcMethod::RegisterSession {
                        harness: "codex".to_string(),
                        profile_ns: "default".to_string(),
                        native_session_id: sid.to_string(),
                        root_pid: pid,
                        harness_version: "0.179.0".to_string(),
                        sandbox_mode: "workspace-write".to_string(),
                        permission_mode: "never".to_string(),
                        cwd: "/tmp/ws".to_string(),
                        git_branch: None,
                        model: None,
                        endpoint_meta: serde_json::json!({
                            "app_server_sock": sock.to_string_lossy()
                        }),
                        agent_id: None,
                        start_source: None,
                        derived_from_session_id: None,
                    },
                ),
            )
            .into_result()
            .expect("register codex");
        broker
            .handle_request(
                op_peer(op_pid),
                &RpcRequest::new(
                    None,
                    CallerClaim::default(),
                    RpcMethod::JoinAs {
                        name: Some(name.to_string()),
                        target_session: Some(sid.to_string()),
                        reclaim: false,
                        description: format!("codex {name}"),
                        confirmation_id: None,
                    },
                ),
            )
            .into_result()
            .expect("join codex");
    };

    register_codex_with_sock("thr-leave", "codex-leaving", 1162, &sock_leave);
    register_codex_with_sock("thr-stay", "codex-staying", 1163, &sock_stay);

    // Case 1 (Round 4 Blocking #1):
    // First `thread/queue/add` is rejected as `"thread not loaded"`; during `thread/resume`,
    // operator runs `callyard leave --for @codex-leaving`. CodexDeliverer MUST NOT resend inline
    // without re-acquiring the dispatch barrier & re-checking membership!
    let methods_leave = Arc::new(Mutex::new(Vec::<String>::new()));
    let methods_leave_c = Arc::clone(&methods_leave);
    let broker_for_srv = Arc::clone(&broker);
    let listener_leave = UnixListener::bind(&sock_leave).expect("bind leave sock");
    let srv_leave = thread::spawn(move || {
        let (mut stream, _) = listener_leave.accept().expect("accept");
        accept_ws_handshake(&mut stream);
        while let Some(txt) = read_masked_ws_text_frame(&mut stream) {
            let msg: serde_json::Value = serde_json::from_str(&txt).expect("json");
            let method = msg["method"].as_str().unwrap_or("").to_string();
            methods_leave_c.lock().expect("lock").push(method.clone());
            let Some(id) = msg.get("id").cloned() else {
                continue;
            };
            let resp = match method.as_str() {
                "initialize" => serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": { "serverInfo": { "name": "mock-codex" } }
                }),
                "thread/queue/add" => serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": -32602, "message": "thread not loaded" }
                }),
                "thread/resume" => {
                    // Simulate operator running `callyard leave --for @codex-leaving` during resume!
                    broker_for_srv
                        .handle_request(
                            op_peer(op_pid),
                            &RpcRequest::new(
                                None,
                                CallerClaim::default(),
                                RpcMethod::Leave {
                                    for_member: Some("@codex-leaving".to_string()),
                                    confirmation_id: None,
                                },
                            ),
                        )
                        .into_result()
                        .expect("operator leave during thread/resume");
                    serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": { "resumed": true }
                    })
                }
                _ => serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": {} }),
            };
            let raw = serde_json::to_vec(&resp).expect("resp");
            write_unmasked_ws_text_frame(&mut stream, &raw);
        }
    });

    let sent_leave = alpha
        .call(
            &broker,
            None,
            RpcMethod::Send {
                msg_type: MessageType::Fyi,
                recipients: vec!["@codex-leaving".to_string()],
                body: "must never deliver after leave during thread/resume".to_string(),
            },
        )
        .expect("send leaving");
    let RpcResult::MessageSent {
        delivery_ids: d_leave,
        ..
    } = sent_leave
    else {
        panic!("expected MessageSent");
    };

    let codex_deliverer = Arc::new(callyard_harnesses::codex::CodexDeliverer::default());
    let worker = DeliveryWorker::new(
        Arc::clone(&store),
        Arc::clone(broker.barrier()),
        Arc::clone(&codex_deliverer) as Arc<dyn HarnessDeliverer>,
        "worker-r4",
        broker.daemon_gen(),
    )
    .with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
    .with_probe(Arc::clone(broker.probe()));

    let step_leave = worker.step_once(clock.now_secs()).expect("step leave");
    assert!(
        matches!(
            step_leave,
            StepOutcome::Dispatched {
                ref delivery_id,
                final_status: DeliveryStatus::Dropped,
                ..
            } if delivery_id == &d_leave[0]
        ),
        "delivery rejected before queue while recipient left MUST drop cleanly, got {step_leave:?}"
    );
    assert_eq!(
        worker.step_once(clock.now_secs()).expect("idle after drop"),
        StepOutcome::Idle
    );
    srv_leave.join().expect("join leave server");
    let recorded_leave = methods_leave.lock().expect("lock").clone();
    assert_eq!(
        recorded_leave,
        vec![
            "initialize".to_string(),
            "initialized".to_string(),
            "thread/queue/add".to_string(),
            "thread/resume".to_string(),
        ],
        "MUST NOT issue an inline second thread/queue/add after releasing dispatch barrier!"
    );

    // Case 2 (positive control): when `@codex-staying` remains joined, attempt 1 reloads via
    // `thread/resume` -> `FailedRetryable (retry_after_secs = 0)`, and attempt 2 goes cleanly
    // through claim + dispatch barrier + `commit_attempting` and delivers as `Accepted`!
    let listener_stay = UnixListener::bind(&sock_stay).expect("bind stay sock");
    let queue_adds_stay = Arc::new(AtomicUsize::new(0));
    let queue_adds_stay_c = Arc::clone(&queue_adds_stay);
    let srv_stay = thread::spawn(move || {
        for conn_idx in 0..2 {
            let (mut stream, _) = listener_stay.accept().expect("accept stay");
            accept_ws_handshake(&mut stream);
            while let Some(txt) = read_masked_ws_text_frame(&mut stream) {
                let msg: serde_json::Value = serde_json::from_str(&txt).expect("json");
                let method = msg["method"].as_str().unwrap_or("");
                let Some(id) = msg.get("id").cloned() else {
                    continue;
                };
                let resp = match method {
                    "initialize" => serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": { "serverInfo": { "name": "mock-codex" } }
                    }),
                    "thread/queue/add" => {
                        let n = queue_adds_stay_c.fetch_add(1, Ordering::SeqCst);
                        if conn_idx == 0 && n == 0 {
                            serde_json::json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "error": { "code": -32602, "message": "thread not loaded" }
                            })
                        } else {
                            serde_json::json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "queuedSubmission": {
                                        "id": "qsub-after-barrier",
                                        "clientUserMessageId": msg["params"]["clientUserMessageId"]
                                    }
                                }
                            })
                        }
                    }
                    "thread/resume" => serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": { "resumed": true }
                    }),
                    _ => serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": {} }),
                };
                let raw = serde_json::to_vec(&resp).expect("resp");
                write_unmasked_ws_text_frame(&mut stream, &raw);
            }
        }
    });

    let sent_stay = alpha
        .call(
            &broker,
            None,
            RpcMethod::Send {
                msg_type: MessageType::Fyi,
                recipients: vec!["@codex-staying".to_string()],
                body: "delivers on retry through dispatch barrier after resume".to_string(),
            },
        )
        .expect("send staying");
    let RpcResult::MessageSent {
        delivery_ids: d_stay,
        ..
    } = sent_stay
    else {
        panic!("expected MessageSent");
    };

    let s1 = worker.step_once(clock.now_secs()).expect("stay step 1");
    assert!(matches!(
        s1,
        StepOutcome::Dispatched {
            ref delivery_id,
            final_status: DeliveryStatus::FailedRetryable,
            ..
        } if delivery_id == &d_stay[0]
    ));
    clock.advance(2);
    let s2 = worker.step_once(clock.now_secs()).expect("stay step 2");
    assert!(matches!(
        s2,
        StepOutcome::Dispatched {
            ref delivery_id,
            final_status: DeliveryStatus::Accepted,
            ..
        } if delivery_id == &d_stay[0]
    ));
    srv_stay.join().expect("join stay server");
    assert_eq!(queue_adds_stay.load(Ordering::SeqCst), 2);
}
