//! Milestone `M6` daemon integration tests:
//! - `m6_migration_*`: interrupted schema migration containing `stored`, `claimed`, `attempting`,
//!   and `unknown` mail + zero-loss recovery + `N-1` wire protocol client compatibility.
//! - `m6_retention_*`: 30-day offline -> `gone` transition (excluded from `@all`, never displaces
//!   reassigned name), configurable `meta.retention_days` sweep across all 4 data classes (bodies,
//!   events, resume notes, log files) preserving `short_id_registry` tombstones, operator-gated
//!   `callyard purge` (denied to agents even in `yolo`, OOB-confirmed in `standard`), and
//!   operator-gated `OTel` telemetry config.

use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use callyard_daemon::{
    Broker, BrokerConfig, Clock, OperatorProbe, OperatorTerminalVerdict, PeerCreds, SocketChannel,
};
use callyard_protocol::{
    CallerClaim, ErrorCode, GuardrailMode, MessageType, PROTOCOL_VERSION, RpcMethod, RpcRequest,
    RpcResult,
};
use callyard_store::Store;

struct FixedClock(AtomicI64);
impl FixedClock {
    fn new(t: i64) -> Self {
        Self(AtomicI64::new(t))
    }
    fn set(&self, t: i64) {
        self.0.store(t, Ordering::SeqCst);
    }
}
impl Clock for FixedClock {
    fn now_secs(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

struct MockProbe {
    op_pid: u32,
}
impl OperatorProbe for MockProbe {
    fn check_current_process(&self) -> OperatorTerminalVerdict {
        OperatorTerminalVerdict::allowed(100, "/dev/ttys001")
    }
    fn check_peer_pid(&self, pid: u32) -> OperatorTerminalVerdict {
        if pid == self.op_pid {
            OperatorTerminalVerdict::allowed(100, "/dev/ttys001")
        } else {
            OperatorTerminalVerdict::denied(pid, "agent process")
        }
    }
    fn is_pid_descendant_of(&self, ancestor: u32, desc: u32) -> bool {
        ancestor == desc || desc == ancestor + 1
    }
    fn verify_harness_executable(&self, _pid: u32, _harness: &str) -> bool {
        true
    }
    fn is_self_callyard_binary(&self, _pid: u32) -> bool {
        true
    }
    fn is_pid_alive(&self, _pid: u32) -> bool {
        true
    }
}

fn register_and_join(
    broker: &Broker,
    op_peer: PeerCreds,
    harness: &str,
    sid: &str,
    root_pid: u32,
    name: &str,
    desc: &str,
) -> (String, String) {
    let hook_peer = PeerCreds::new(callyard_daemon::current_euid(), root_pid + 1);
    let reg = broker.handle_request_on(
        SocketChannel::Hook,
        hook_peer,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::RegisterSession {
                harness: harness.to_string(),
                profile_ns: "default".to_string(),
                native_session_id: sid.to_string(),
                root_pid,
                harness_version: "2.1.358".to_string(),
                sandbox_mode: "sandbox-enabled".to_string(),
                permission_mode: "default".to_string(),
                cwd: "/tmp/ws".to_string(),
                git_branch: None,
                model: None,
                endpoint_meta: serde_json::json!({}),
                start_source: Some("startup".to_string()),
                derived_from_session_id: None,
                agent_id: None,
            },
        ),
    );
    let (conv_id, att_id) = match reg.ok {
        Some(RpcResult::RegisteredSession {
            conversation_id,
            attachment_id,
            ..
        }) => (conversation_id, attachment_id),
        other => panic!("register failed: {other:?} / {:?}", reg.error),
    };
    let join = broker.handle_request_on(
        SocketChannel::Broker,
        op_peer,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::JoinAs {
                name: Some(name.to_string()),
                description: desc.to_string(),
                target_session: Some(sid.to_string()),
                reclaim: false,
                confirmation_id: None,
            },
        ),
    );
    assert!(join.ok.is_some(), "join failed: {:?}", join.error);
    (conv_id, att_id)
}

#[test]
#[allow(clippy::too_many_lines)]
fn m6_migration_interrupted_upgrade_preserves_all_delivery_states_and_n_minus_1_wire_compat() {
    let tmp = tempfile::tempdir().expect("tmp");
    let db_path = tmp.path().join("callyard.db");
    let now = 1_798_500_000i64;
    let op_peer = PeerCreds::new(callyard_daemon::current_euid(), 9001);

    // 1. Seed a real SQLite DB with an active member and 4 messages.
    {
        let store = Arc::new(Store::open(&db_path).expect("open"));
        let clock = Arc::new(FixedClock::new(now));
        let broker = Broker::new(
            Arc::clone(&store),
            BrokerConfig {
                dangerously_skip_guardrails: false,
                operator_probe: Arc::new(MockProbe { op_pid: 9001 }),
                clock,
            },
        )
        .expect("broker");
        register_and_join(
            &broker,
            op_peer,
            "claude",
            "mig-sid-a",
            4100,
            "alpha",
            "root alpha",
        );
        for label in [
            "MAIL_STORED",
            "MAIL_CLAIMED",
            "MAIL_ATTEMPTING",
            "MAIL_UNKNOWN",
        ] {
            let s = broker.handle_request_on(
                SocketChannel::Broker,
                op_peer,
                &RpcRequest::new(
                    None,
                    CallerClaim::default(),
                    RpcMethod::Send {
                        recipients: vec!["@alpha".to_string()],
                        msg_type: MessageType::Fyi,
                        body: label.to_string(),
                    },
                ),
            );
            assert!(s.ok.is_some(), "send {label} failed: {:?}", s.error);
        }
    }

    // 2. Downgrade `meta.schema_version` back to `5`, place the 4 deliveries into `stored`,
    //    `claimed`, `attempting`, and `unknown`, insert a legacy `operator` idempotency row,
    //    AND simulate an interrupted/rolled-back V5->V6 migration transaction!
    {
        let conn = rusqlite::Connection::open(&db_path).expect("raw open");
        let mut stmt = conn
            .prepare("SELECT d.delivery_id, m.body FROM deliveries d JOIN messages m ON m.msg_id = d.msg_id")
            .expect("prep");
        let rows: Vec<(String, String)> = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .expect("q")
            .collect::<Result<Vec<_>, _>>()
            .expect("collect");
        drop(stmt);
        for (dlv_id, body) in rows {
            match body.as_str() {
                "MAIL_CLAIMED" => {
                    conn.execute(
                        "UPDATE deliveries SET status='claimed', claim_owner='old-worker', daemon_gen=1 WHERE delivery_id=?1",
                        [&dlv_id],
                    )
                    .expect("set claimed");
                }
                "MAIL_ATTEMPTING" => {
                    conn.execute(
                        "UPDATE deliveries SET status='attempting', attempt_id='att-inflight-1', claim_owner='old-worker', daemon_gen=1 WHERE delivery_id=?1",
                        [&dlv_id],
                    )
                    .expect("set attempting");
                }
                "MAIL_UNKNOWN" => {
                    conn.execute(
                        "UPDATE deliveries SET status='unknown', uncertain_attempt_id='att-unk-1', uncertain_at=?2 WHERE delivery_id=?1",
                        rusqlite::params![&dlv_id, now],
                    )
                    .expect("set unknown");
                }
                _ => {}
            }
        }
        // `M16`: Construct a GENUINE V5 schema (drop `attachments.location_rev` by rebuilding
        // `attachments` without `location_rev`, set `schema_version = 5`), AND inject a real
        // mid-migration fault via a SQLite BEFORE UPDATE trigger on `idempotency_ops` so the
        // REAL `Store::open` V5->V6 migration fails halfway (after `ALTER TABLE attachments ADD
        // COLUMN location_rev`) and atomically rolls back back to V5!
        conn.execute_batch(
            "PRAGMA foreign_keys = OFF;
             CREATE TABLE attachments_v5 AS SELECT
                 attachment_id, conversation_id, attachment_gen, auth_cap_hash, plugin_cap_hash,
                 root_pid, root_pid_start_time, harness, harness_version, sandbox_mode,
                 permission_mode, host_kind, host_instance, host_surface, os_window_meta_json,
                 state, endpoint_meta_json, active, created_at, updated_at
             FROM attachments;
             DROP TABLE attachments;
             CREATE TABLE attachments (
                 attachment_id TEXT PRIMARY KEY,
                 conversation_id TEXT NOT NULL,
                 attachment_gen INTEGER NOT NULL,
                 auth_cap_hash TEXT NOT NULL,
                 plugin_cap_hash TEXT,
                 root_pid INTEGER NOT NULL,
                 root_pid_start_time INTEGER,
                 harness TEXT NOT NULL,
                 harness_version TEXT NOT NULL,
                 sandbox_mode TEXT NOT NULL,
                 permission_mode TEXT NOT NULL,
                 host_kind TEXT NOT NULL DEFAULT 'plain',
                 host_instance TEXT,
                 host_surface TEXT,
                 os_window_meta_json TEXT NOT NULL DEFAULT '{}',
                 state TEXT NOT NULL CHECK (state IN ('working', 'idle', 'waiting_approval', 'detached')),
                 endpoint_meta_json TEXT NOT NULL DEFAULT '{}',
                 active INTEGER NOT NULL DEFAULT 1,
                 created_at INTEGER NOT NULL,
                 updated_at INTEGER NOT NULL,
                 UNIQUE (conversation_id, attachment_gen),
                 FOREIGN KEY (conversation_id) REFERENCES conversations(conversation_id)
             );
             INSERT INTO attachments SELECT * FROM attachments_v5;
             DROP TABLE attachments_v5;
             PRAGMA foreign_keys = ON;",
        )
        .expect("rebuild true V5 attachments table without location_rev");
        conn.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES ('schema_version', '5')",
            [],
        )
        .expect("set v5");
        conn.execute(
            "INSERT INTO idempotency_ops (caller_principal, op_id, request_digest, result_json, created_at, expires_at)
             VALUES ('operator', 'legacy-op-1', 'abcd', '{\"ok\":true}', ?1, ?2)",
            rusqlite::params![now, now + 3600],
        )
        .expect("insert legacy idempotency");
        conn.execute_batch(
            "CREATE TRIGGER fail_v6_mid_migration
             BEFORE UPDATE ON idempotency_ops
             BEGIN
                 SELECT RAISE(ABORT, 'simulated crash mid-V5-to-V6-migration');
             END;",
        )
        .expect("install mid-migration fault trigger");
    }

    // Attempt real `Store::open` -> MUST fail mid-migration and atomically roll back to V5!
    assert!(
        Store::open(&db_path).is_err(),
        "mid-migration fault trigger must abort real Store::open V5->V6 migration (`M16`)"
    );
    {
        let conn = rusqlite::Connection::open(&db_path).expect("inspect after real abort");
        let ver_after_abort: String = conn
            .query_row(
                "SELECT value FROM meta WHERE key = 'schema_version'",
                [],
                |r| r.get(0),
            )
            .expect("ver");
        assert_eq!(
            ver_after_abort, "5",
            "aborted real migration must roll back schema_version to 5"
        );
        let mut stmt = conn.prepare("PRAGMA table_info(attachments)").expect("ti");
        let cols: Vec<String> = stmt
            .query_map([], |r| r.get::<_, String>(1))
            .expect("q")
            .collect::<Result<Vec<_>, _>>()
            .expect("c");
        assert!(
            !cols.iter().any(|c| c == "location_rev"),
            "aborted real migration must atomically roll back ALTER TABLE location_rev (`M16`)"
        );
        conn.execute_batch("DROP TRIGGER fail_v6_mid_migration;")
            .expect("remove fault trigger");
    }

    // 3. Re-open with the upgraded M6 `Store::open` + `Broker::new` (runs idempotent V5->V6
    //    migration AND crash recovery: `claimed -> stored`, `attempting -> unknown`, `unknown`
    //    preserved without auto-replay, `stored` preserved!).
    let upgraded_store = Arc::new(Store::open(&db_path).expect("reopen"));
    assert_eq!(upgraded_store.durability().schema_version, 6);
    let clock = Arc::new(FixedClock::new(now + 10));
    let broker = Broker::new(
        Arc::clone(&upgraded_store),
        BrokerConfig {
            dangerously_skip_guardrails: false,
            operator_probe: Arc::new(MockProbe { op_pid: 9001 }),
            clock,
        },
    )
    .expect("broker startup recovery");

    // Verify zero messages lost and exact crash-safe delivery transitions!
    let conn = rusqlite::Connection::open(&db_path).expect("inspect");
    let mut by_body = std::collections::BTreeMap::new();
    let mut stmt = conn
        .prepare("SELECT m.body, d.status FROM deliveries d JOIN messages m ON m.msg_id = d.msg_id")
        .expect("prep");
    for row in stmt
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
        .expect("q")
    {
        let (b, st) = row.expect("r");
        by_body.insert(b, st);
    }
    assert_eq!(
        by_body.get("MAIL_STORED").map(String::as_str),
        Some("stored")
    );
    assert_eq!(
        by_body.get("MAIL_CLAIMED").map(String::as_str),
        Some("stored")
    );
    assert_eq!(
        by_body.get("MAIL_ATTEMPTING").map(String::as_str),
        Some("unknown")
    );
    assert_eq!(
        by_body.get("MAIL_UNKNOWN").map(String::as_str),
        Some("unknown")
    );

    // 4. Verify `N-1` client wire compatibility: deserialize a legacy `M5` JSON request envelope
    //    omitting newer optional fields and execute it cleanly on the M6 broker!
    let legacy_n_minus_1_json = serde_json::json!({
        "protocol_version": PROTOCOL_VERSION,
        "caller": {},
        "method": {
            "method": "list"
        }
    });
    let legacy_req: RpcRequest =
        serde_json::from_value(legacy_n_minus_1_json).expect("N-1 JSON must deserialize cleanly");
    let resp = broker.handle_request_on(SocketChannel::Broker, op_peer, &legacy_req);
    assert!(
        resp.ok.is_some(),
        "N-1 client request must succeed: {resp:?}"
    );
    match resp.ok {
        Some(RpcResult::MemberList { members, .. }) => {
            assert_eq!(members.len(), 1);
            assert_eq!(members[0].name, "alpha");
        }
        other => panic!("unexpected result: {other:?}"),
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn m6_retention_gone_sweep_four_data_classes_tombstones_purge_and_telemetry_gating() {
    let tmp = tempfile::tempdir().expect("tmp");
    let db_path = tmp.path().join("callyard.db");
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).expect("mkdir state");

    let t0 = 1_798_500_000i64;
    let store = Arc::new(Store::open(&db_path).expect("open"));
    let clock = Arc::new(FixedClock::new(t0));
    let broker = Broker::new(
        Arc::clone(&store),
        BrokerConfig {
            dangerously_skip_guardrails: true, // bounded yolo: purge & telemetry MUST STILL deny agents!
            operator_probe: Arc::new(MockProbe { op_pid: 9001 }),
            clock: Arc::clone(&clock) as Arc<dyn Clock>,
        },
    )
    .expect("broker")
    .with_state_dir(Some(state_dir.clone()));

    let op_peer = PeerCreds::new(callyard_daemon::current_euid(), 9001);

    // 1. Register two sessions, join @old-worker and @live-worker, then detach @old-worker.
    let (conv_old, att_old) = register_and_join(
        &broker,
        op_peer,
        "claude",
        "old-sid",
        5100,
        "old-worker",
        "retiring",
    );
    store
        .detach_dead_attachment(
            &att_old,
            callyard_protocol::RestartCause::SessionReplaced,
            "exited",
            t0,
        )
        .expect("detach old");

    let (conv_live, _att_live) = register_and_join(
        &broker,
        op_peer,
        "codex",
        "live-sid",
        5200,
        "live-worker",
        "active",
    );

    // 2. Seed all 4 retention data classes at `t0`:
    //    (a) accepted message body, (b) event_log + registry_events payload,
    //    (c) finished brb resume_note, (d) old launchd-*.log file.
    let send_resp = broker.handle_request_on(
        SocketChannel::Broker,
        op_peer,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::Send {
                recipients: vec!["@live-worker".to_string()],
                msg_type: MessageType::Fyi,
                body: "SECRET_HISTORY_BODY_30D".to_string(),
            },
        ),
    );
    let (msg_id, short_id) = match send_resp.ok {
        Some(RpcResult::MessageSent {
            msg_id, short_id, ..
        }) => (msg_id, short_id),
        other => panic!("send failed: {other:?} / {:?}", send_resp.error),
    };
    let dlv_id: String = {
        let c = rusqlite::Connection::open(&db_path).expect("c");
        c.query_row(
            "SELECT delivery_id FROM deliveries WHERE msg_id=?1",
            [&msg_id],
            |r| r.get(0),
        )
        .expect("dlv")
    };
    {
        let c = rusqlite::Connection::open(&db_path).expect("c");
        c.execute(
            "UPDATE deliveries SET status='attempting', attempt_id='att-ok' WHERE delivery_id=?1",
            [&dlv_id],
        )
        .expect("mark attempting");
    }
    store
        .record_attempt_accepted(&dlv_id, "att-ok", Some("corr-1"), t0)
        .expect("accept");

    // Seed a finished brb_run + brb_response with a resume_note at t0.
    {
        let c = rusqlite::Connection::open(&db_path).expect("c");
        c.execute(
            "INSERT INTO short_id_registry (short_id, kind, full_id, created_at) VALUES ('b9z', 'brb_run', 'brb-old-1', ?1)",
            [t0],
        )
        .expect("ins short_id");
        c.execute(
            "INSERT INTO brb_runs (run_id, short_id, notice_msg_id, reason, status, initiator_kind, initiator_name, wait_timeout_secs, deadline_at, created_boot_id, created_at, updated_at)
             VALUES ('brb-old-1', 'b9z', ?1, 'old reboot', 'finished', 'operator', 'operator', 60, ?2, 'boot-0', ?2, ?2)",
            rusqlite::params![&msg_id, t0],
        )
        .expect("ins brb run");
        c.execute(
            "INSERT INTO brb_responses (run_id, conversation_id, membership_epoch, member_name, decision, resume_note, created_at, updated_at)
             VALUES ('brb-old-1', ?1, 1, 'live-worker', 'ready', 'OLD_RESUME_NOTE_SECRET', ?2, ?2)",
            rusqlite::params![&conv_live, t0],
        )
        .expect("ins brb resp");
    }

    // Seed an old log file in state_dir.
    let old_log = state_dir.join("launchd-dev.callyard.daemon.log");
    fs::write(&old_log, "old daemon log contents\n").expect("write old log");

    // 3. Advance clock by 31 days: run `sweep_gone_members` + `sweep_retention` + `sweep_old_log_files`!
    let t_plus_31d = t0 + 31 * 86_400;
    clock.set(t_plus_31d);

    let gone_count = store.sweep_gone_members(t_plus_31d).expect("sweep gone");
    assert_eq!(
        gone_count, 1,
        "31-day offline member must transition to gone"
    );

    // Name `old-worker` can now be reassigned to a brand-new session, and returning `old-sid`
    // MUST NOT displace the reassigned name!
    register_and_join(
        &broker,
        op_peer,
        "devin",
        "new-owner-sid",
        5300,
        "old-worker",
        "new owner",
    );
    let ret_old = broker.handle_request_on(
        SocketChannel::Hook,
        PeerCreds::new(callyard_daemon::current_euid(), 5401),
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::RegisterSession {
                harness: "claude".to_string(),
                profile_ns: "default".to_string(),
                native_session_id: "old-sid".to_string(),
                root_pid: 5400,
                harness_version: "2.1.358".to_string(),
                sandbox_mode: "sandbox-enabled".to_string(),
                permission_mode: "default".to_string(),
                cwd: "/tmp/ws".to_string(),
                git_branch: None,
                model: None,
                endpoint_meta: serde_json::json!({}),
                start_source: Some("resume".to_string()),
                derived_from_session_id: None,
                agent_id: None,
            },
        ),
    );
    match ret_old.ok {
        Some(RpcResult::RegisteredSession {
            already_joined_as, ..
        }) => {
            assert!(
                already_joined_as.is_none(),
                "returning gone member must NOT reclaim or displace reassigned name"
            );
        }
        other => panic!("unexpected returning register: {other:?}"),
    }

    // Run retention sweep across all 4 data classes!
    let sweep = store.sweep_retention(t_plus_31d).expect("sweep retention");
    assert!(sweep.bodies_purged >= 1);
    assert!(sweep.tombstones_marked >= 1);
    assert!(sweep.resume_notes_scrubbed >= 1);
    assert!(sweep.registry_events_scrubbed >= 1);
    let future_now = callyard_daemon::now_epoch_secs() + 35 * 86_400;
    let logs_pruned = Store::sweep_old_log_files(&state_dir, 30, future_now);
    assert_eq!(logs_pruned, 1);
    assert!(!old_log.exists());

    // Short-ID tombstone MUST be preserved so retired code is never reused!
    let tomb = store
        .short_id_registry_status(&short_id)
        .expect("tomb status");
    assert!(
        matches!(tomb, Some(Some(_))),
        "retired short_id must remain tombstoned in short_id_registry: {tomb:?}"
    );

    // 4. Verify `Purge` & `SetTelemetryConfig` are STRICTLY operator-only (denied to agents even
    //    when bounded `yolo` is active!) and work cleanly for the operator!
    let agent_peer = PeerCreds::new(callyard_daemon::current_euid(), 5201);
    let agent_purge = broker.handle_request_on(
        SocketChannel::Hook,
        agent_peer,
        &RpcRequest::new(
            None,
            CallerClaim {
                harness: Some("codex".to_string()),
                native_session_id: Some("live-sid".to_string()),
                tool_use_id: Some("tu-purge-1".to_string()),
                ..CallerClaim::default()
            },
            RpcMethod::Purge {
                older_than_days: None,
                include_gone: true,
                confirmation_id: None,
            },
        ),
    );
    assert!(agent_purge.ok.is_none());
    assert_eq!(
        agent_purge.error.as_ref().map(|e| e.code),
        Some(ErrorCode::NotOperatorTerminal)
    );

    let agent_tel = broker.handle_request_on(
        SocketChannel::Hook,
        agent_peer,
        &RpcRequest::new(
            None,
            CallerClaim {
                harness: Some("codex".to_string()),
                native_session_id: Some("live-sid".to_string()),
                tool_use_id: Some("tu-tel-1".to_string()),
                ..CallerClaim::default()
            },
            RpcMethod::SetTelemetryConfig {
                enabled: true,
                otlp_endpoint: Some("http://127.0.0.1:4318/v1/traces".to_string()),
                allow_message_bodies: true,
                allow_descriptions: false,
                allow_resume_notes: false,
                allow_free_text_errors: false,
                confirmation_id: None,
            },
        ),
    );
    assert!(agent_tel.ok.is_none());
    assert_eq!(
        agent_tel.error.as_ref().map(|e| e.code),
        Some(ErrorCode::NotOperatorTerminal)
    );

    // `H5`: Send one fresh undelivered (`stored`) message to `@live-peer` and verify `purge --all`
    // NEVER destroys its body while it is still undelivered!
    let undlv_send = broker.handle_request_on(
        SocketChannel::Broker,
        op_peer,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::Send {
                msg_type: MessageType::Fyi,
                recipients: vec!["@live-worker".to_string()],
                body: "KEEP_UNDELIVERED_BODY_H5".to_string(),
            },
        ),
    );
    assert!(
        undlv_send.ok.is_some(),
        "send undelivered failed: {undlv_send:?}"
    );

    // `M12`: Active `launchd-stdout.log` must be truncated in place (inode preserved, len 0), not unlinked!
    let active_log = tmp.path().join("launchd-stdout.log");
    std::fs::write(&active_log, "live launchd stdout content\n").expect("write active log");

    // Now open a `standard`-mode broker on the same store to strictly verify OOB confirmation
    // gating on `Purge` (`L11`), while keeping the earlier `yolo` broker assertions for agent denial!
    let std_broker = Broker::new(
        Arc::clone(&store),
        BrokerConfig {
            dangerously_skip_guardrails: false,
            operator_probe: Arc::new(MockProbe { op_pid: 9001 }),
            clock: Arc::clone(&clock) as Arc<dyn Clock>,
        },
    )
    .expect("standard broker")
    .with_state_dir(Some(state_dir.clone()));

    let op_purge_1 = std_broker.handle_request_on(
        SocketChannel::Broker,
        op_peer,
        &RpcRequest::new(
            Some("op-purge-m6-1".to_string()),
            CallerClaim::default(),
            RpcMethod::Purge {
                older_than_days: None,
                include_gone: true,
                confirmation_id: None,
            },
        ),
    );
    assert_eq!(
        op_purge_1.error.as_ref().map(|e| e.code),
        Some(ErrorCode::ConfirmationRequired),
        "purge in standard mode MUST require OOB confirmation (`L11`), got: {op_purge_1:?}"
    );
    let cid = op_purge_1
        .error
        .as_ref()
        .and_then(|e| e.confirmation.as_ref())
        .expect("confirmation prompt")
        .confirmation_id
        .clone();
    let conf = std_broker.handle_request_on(
        SocketChannel::Broker,
        op_peer,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::Confirm {
                confirmation_id: cid.clone(),
            },
        ),
    );
    assert!(conf.ok.is_some(), "confirm purge failed: {conf:?}");
    let purge_res = std_broker.handle_request_on(
        SocketChannel::Broker,
        op_peer,
        &RpcRequest::new(
            Some("op-purge-m6-2".to_string()),
            CallerClaim::default(),
            RpcMethod::Purge {
                older_than_days: None,
                include_gone: true,
                confirmation_id: Some(cid),
            },
        ),
    );
    assert!(
        purge_res.ok.is_some(),
        "operator purge must succeed: {purge_res:?}"
    );
    match purge_res.ok {
        Some(RpcResult::Purged(summary)) => {
            assert!(summary.tombstones_preserved >= 1);
            assert_eq!(summary.gone_memberships_deleted, 1);
        }
        other => panic!("unexpected purge result: {other:?}"),
    }

    // `H5`: Verify undelivered `stored` message body is STILL intact!
    let raw = rusqlite::Connection::open(&db_path).expect("raw inspect");
    let preserved_body: String = raw
        .query_row(
            "SELECT body FROM messages WHERE body = 'KEEP_UNDELIVERED_BODY_H5'",
            [],
            |r| r.get(0),
        )
        .expect("undelivered stored message body must survive purge (`H5`)");
    assert_eq!(preserved_body, "KEEP_UNDELIVERED_BODY_H5");

    // `L8`: Rejoining the purged `gone` conversation must advance to epoch 2 (never reset to 1)!
    let rejoin = broker.handle_request_on(
        SocketChannel::Broker,
        op_peer,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::JoinAs {
                name: Some("rejoined-after-purge".to_string()),
                target_session: Some(conv_old.clone()),
                reclaim: false,
                description: "returned after purge".to_string(),
                confirmation_id: None,
            },
        ),
    );
    match rejoin.ok {
        Some(RpcResult::Joined {
            membership_epoch, ..
        }) => assert!(
            membership_epoch >= 2,
            "rejoining purged conversation must keep monotonic epoch >= 2 (`L8`), got {membership_epoch}"
        ),
        other => panic!("expected Joined after purge, got {other:?}"),
    }

    // `M12`: Verify `sweep_old_log_files` truncates `launchd-stdout.log` in place without unlinking!
    let pruned_active = Store::sweep_old_log_files(tmp.path(), 0, clock.now_secs() + 1);
    assert!(pruned_active >= 1);
    assert!(
        active_log.is_file(),
        "live launchd-stdout.log must remain on disk (truncated in place, never unlinked, `M12`)"
    );
    assert_eq!(std::fs::metadata(&active_log).expect("meta").len(), 0);

    // Verify default telemetry is OFF (`enabled == false`, zero listening sockets)
    let tel_get = broker.handle_request_on(
        SocketChannel::Broker,
        op_peer,
        &RpcRequest::new(None, CallerClaim::default(), RpcMethod::GetTelemetryConfig),
    );
    assert!(tel_get.ok.is_some());
    match tel_get.ok {
        Some(RpcResult::TelemetryConfig(v)) => {
            assert!(!v.enabled);
            assert!(!v.allow_message_bodies);
            assert!(
                v.transport_notice
                    .contains("zero listening network sockets")
            );
        }
        other => panic!("unexpected telemetry view: {other:?}"),
    }

    assert_eq!(
        store.persisted_guardrails_mode().expect("gm"),
        GuardrailMode::Standard
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn bang_shell_session_auth_defaults_strict_with_guidance_and_supports_bounded_host_override() {
    use callyard_daemon::PeerAgentIdentity;
    use std::collections::HashMap;
    use std::sync::Mutex;

    struct BangProbe {
        op_pid: u32,
        identities: Mutex<HashMap<u32, PeerAgentIdentity>>,
        descendants: Mutex<Vec<(u32, u32)>>,
    }

    impl OperatorProbe for BangProbe {
        fn check_current_process(&self) -> OperatorTerminalVerdict {
            OperatorTerminalVerdict::allowed(100, "/dev/ttys001")
        }
        fn check_peer_pid(&self, pid: u32) -> OperatorTerminalVerdict {
            if pid == self.op_pid {
                OperatorTerminalVerdict::allowed(100, "/dev/ttys001")
            } else {
                OperatorTerminalVerdict::denied(100, "agent process ancestor")
            }
        }
        fn is_pid_descendant_of(&self, ancestor_pid: u32, descendant_pid: u32) -> bool {
            ancestor_pid == descendant_pid
                || self
                    .descendants
                    .lock()
                    .unwrap()
                    .contains(&(ancestor_pid, descendant_pid))
        }
        fn verify_harness_executable(&self, pid: u32, _harness: &str) -> bool {
            pid > 1
        }
        fn is_self_callyard_binary(&self, _pid: u32) -> bool {
            true
        }
        fn is_pid_alive(&self, _pid: u32) -> bool {
            true
        }
        fn inspect_peer_agent_identity(&self, pid: u32) -> Option<PeerAgentIdentity> {
            self.identities.lock().unwrap().get(&pid).cloned()
        }
    }

    let store = Arc::new(Store::open_in_memory().expect("store"));
    let op_pid = 1001;
    let agy_root_pid = 2000;
    let agy_bang_pid = 2001;
    let agy_sub_pid = 2002;
    let sibling_spoof_pid = 3001;

    let mut ids = HashMap::new();
    ids.insert(
        agy_bang_pid,
        PeerAgentIdentity {
            harness: "agy".to_string(),
            root_pid: agy_root_pid,
            native_session_id: Some("conv-bang-1".to_string()),
            is_subagent: false,
            env_readable: true,
            cwd: "/tmp/callyard".to_string(),
            agy_ls_address: None,
            agy_csrf_token: None,
        },
    );
    ids.insert(
        agy_sub_pid,
        PeerAgentIdentity {
            harness: "agy".to_string(),
            root_pid: agy_root_pid,
            native_session_id: Some("conv-sub-1".to_string()),
            is_subagent: true,
            env_readable: true,
            cwd: "/tmp/callyard".to_string(),
            agy_ls_address: None,
            agy_csrf_token: None,
        },
    );
    ids.insert(
        sibling_spoof_pid,
        PeerAgentIdentity {
            harness: "agy".to_string(),
            root_pid: 3000,
            native_session_id: Some("conv-bang-1".to_string()),
            is_subagent: false,
            env_readable: true,
            cwd: "/tmp/callyard".to_string(),
            agy_ls_address: None,
            agy_csrf_token: None,
        },
    );

    let probe = Arc::new(BangProbe {
        op_pid,
        identities: Mutex::new(ids),
        descendants: Mutex::new(vec![
            (agy_root_pid, agy_bang_pid),
            (agy_root_pid, agy_sub_pid),
            (3000, sibling_spoof_pid),
        ]),
    });

    let broker = Broker::new(
        Arc::clone(&store),
        BrokerConfig {
            clock: Arc::new(FixedClock::new(1_800_000_000)),
            operator_probe: probe,
            ..BrokerConfig::default()
        },
    )
    .expect("broker");

    let uid = callyard_daemon::current_euid();
    let op_peer = PeerCreds::new(uid, op_pid);
    let bang_peer = PeerCreds::new(uid, agy_bang_pid);
    let sub_peer = PeerCreds::new(uid, agy_sub_pid);
    let spoof_peer = PeerCreds::new(uid, sibling_spoof_pid);

    // 1. Default is STRICT (`false`): bang-shell peer gets actionable guidance!
    let cfg0 = broker.handle_request_on(
        SocketChannel::Broker,
        op_peer,
        &RpcRequest::new(None, CallerClaim::default(), RpcMethod::ConfigList),
    );
    match cfg0.ok {
        Some(RpcResult::Config {
            auth_bang_shell_session_auth,
            ..
        }) => assert_eq!(auth_bang_shell_session_auth, Some(false)),
        other => panic!("unexpected config: {other:?}"),
    }

    let strict_err = broker.handle_request_on(
        SocketChannel::Broker,
        bang_peer,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::JoinAs {
                name: Some("callyard-support".to_string()),
                target_session: None,
                reclaim: false,
                description: "support".to_string(),
                confirmation_id: None,
            },
        ),
    );
    let err = strict_err.error.expect("strict default must reject bang");
    assert_eq!(err.code, ErrorCode::NotOperatorTerminal);
    assert!(err.message.contains("/callyard"));
    assert!(
        err.message
            .contains("callyard config set auth.bang-shell-session-auth true")
    );

    // 2. Enabling requires OOB confirmation in `standard` mode (strictly separate from `yolo`).
    let enable_req = broker.handle_request_on(
        SocketChannel::Broker,
        op_peer,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::ConfigSetBangShellAuth {
                enabled: true,
                confirmation_id: None,
            },
        ),
    );
    let cfm_id = enable_req
        .error
        .as_ref()
        .and_then(|e| e.confirmation.as_ref())
        .map(|c| c.confirmation_id.clone())
        .expect("enabling bang-shell auth must require OOB confirmation");
    let _ = broker
        .handle_request_on(
            SocketChannel::Broker,
            op_peer,
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::Confirm {
                    confirmation_id: cfm_id.clone(),
                },
            ),
        )
        .into_result()
        .expect("confirm enable");
    let enabled_res = broker
        .handle_request_on(
            SocketChannel::Broker,
            op_peer,
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::ConfigSetBangShellAuth {
                    enabled: true,
                    confirmation_id: Some(cfm_id),
                },
            ),
        )
        .into_result()
        .expect("enable bang-shell auth");
    match enabled_res {
        RpcResult::Config {
            guardrails_mode,
            auth_bang_shell_session_auth,
            ..
        } => {
            assert_eq!(guardrails_mode, GuardrailMode::Standard);
            assert_eq!(auth_bang_shell_session_auth, Some(true));
        }
        other => panic!("unexpected enabled config: {other:?}"),
    }

    // 3. With host override ON:
    //    - Non-`JoinAs` RPC from an unregistered bang peer does NOT auto-register (`NotFound`).
    let unreg_list = broker.handle_request_on(
        SocketChannel::Broker,
        bang_peer,
        &RpcRequest::new(None, CallerClaim::default(), RpcMethod::List),
    );
    assert_eq!(
        unreg_list.error.as_ref().map(|e| e.code),
        Some(ErrorCode::NotFound)
    );
    //    - `! cyrd joinas` auto-registers and runs `join_proposal` in standard mode!
    let join_prop = broker.handle_request_on(
        SocketChannel::Broker,
        bang_peer,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::JoinAs {
                name: Some("callyard-support".to_string()),
                target_session: None,
                reclaim: false,
                description: "support".to_string(),
                confirmation_id: None,
            },
        ),
    );
    let join_cfm = join_prop
        .error
        .as_ref()
        .and_then(|e| e.confirmation.as_ref())
        .map(|c| c.confirmation_id.clone())
        .expect("unjoined bang root in standard mode should get join_proposal confirmation");
    let _ = broker
        .handle_request_on(
            SocketChannel::Broker,
            op_peer,
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::Confirm {
                    confirmation_id: join_cfm,
                },
            ),
        )
        .into_result()
        .expect("confirm join proposal");
    let joined = broker
        .handle_request_on(
            SocketChannel::Broker,
            bang_peer,
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::JoinAs {
                    name: Some("callyard-support".to_string()),
                    target_session: None,
                    reclaim: false,
                    description: "support".to_string(),
                    confirmation_id: None,
                },
            ),
        )
        .into_result()
        .expect("bang joinas should succeed after confirmation");
    assert!(matches!(joined, RpcResult::Joined { name, .. } if name == "callyard-support"));

    // 4. Joined bang peer can run member commands (`ListMembers`), NEVER operator commands (`Purge`, `ConfigSetBangShellAuth`).
    let listed = broker
        .handle_request_on(
            SocketChannel::Broker,
            bang_peer,
            &RpcRequest::new(None, CallerClaim::default(), RpcMethod::List),
        )
        .into_result()
        .expect("bang member list");
    assert!(matches!(listed, RpcResult::MemberList { members, .. } if members.len() == 1));

    let bang_purge = broker.handle_request_on(
        SocketChannel::Broker,
        bang_peer,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::Purge {
                older_than_days: Some(30),
                include_gone: false,
                confirmation_id: None,
            },
        ),
    );
    assert_eq!(
        bang_purge.error.as_ref().map(|e| e.code),
        Some(ErrorCode::NotOperatorTerminal)
    );

    let bang_toggle = broker.handle_request_on(
        SocketChannel::Broker,
        bang_peer,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::ConfigSetBangShellAuth {
                enabled: false,
                confirmation_id: None,
            },
        ),
    );
    assert!(bang_toggle.error.is_some());

    // 5. Subagents are DENIED even when bang-shell override is enabled!
    let sub_res = broker.handle_request_on(
        SocketChannel::Broker,
        sub_peer,
        &RpcRequest::new(None, CallerClaim::default(), RpcMethod::List),
    );
    assert_eq!(
        sub_res.error.as_ref().map(|e| e.code),
        Some(ErrorCode::Forbidden)
    );

    // 6. Sibling root spoofing an active session's `native_session_id` is DENIED (`PeerPidMismatch`)!
    let spoof_res = broker.handle_request_on(
        SocketChannel::Broker,
        spoof_peer,
        &RpcRequest::new(None, CallerClaim::default(), RpcMethod::List),
    );
    assert_eq!(
        spoof_res.error.as_ref().map(|e| e.code),
        Some(ErrorCode::PeerPidMismatch)
    );

    // 7. Operator disabling restores strict default immediately with zero confirmation friction!
    let disabled = broker
        .handle_request_on(
            SocketChannel::Broker,
            op_peer,
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::ConfigSetBangShellAuth {
                    enabled: false,
                    confirmation_id: None,
                },
            ),
        )
        .into_result()
        .expect("disable bang-shell auth immediately");
    match disabled {
        RpcResult::Config {
            auth_bang_shell_session_auth,
            ..
        } => assert_eq!(auth_bang_shell_session_auth, Some(false)),
        other => panic!("unexpected disabled config: {other:?}"),
    }
    let blocked_again = broker.handle_request_on(
        SocketChannel::Broker,
        bang_peer,
        &RpcRequest::new(None, CallerClaim::default(), RpcMethod::List),
    );
    assert_eq!(
        blocked_again.error.as_ref().map(|e| e.code),
        Some(ErrorCode::NotOperatorTerminal)
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn bang_shell_root_pid_fallback_resolves_unique_session_and_rejects_ambiguous_reused_or_unregistered()
 {
    use callyard_daemon::PeerAgentIdentity;
    use callyard_store::RegisterSessionParams;
    use std::collections::HashMap;
    use std::sync::Mutex;

    struct FallbackProbe {
        op_pid: u32,
        identities: Mutex<HashMap<u32, PeerAgentIdentity>>,
        descendants: Mutex<Vec<(u32, u32)>>,
        start_times: Mutex<HashMap<u32, i64>>,
    }

    impl OperatorProbe for FallbackProbe {
        fn check_current_process(&self) -> OperatorTerminalVerdict {
            OperatorTerminalVerdict::allowed(100, "/dev/ttys001")
        }
        fn check_peer_pid(&self, pid: u32) -> OperatorTerminalVerdict {
            if pid == self.op_pid {
                OperatorTerminalVerdict::allowed(100, "/dev/ttys001")
            } else {
                OperatorTerminalVerdict::denied(100, "agent process ancestor")
            }
        }
        fn is_pid_descendant_of(&self, ancestor_pid: u32, descendant_pid: u32) -> bool {
            ancestor_pid == descendant_pid
                || self
                    .descendants
                    .lock()
                    .unwrap()
                    .contains(&(ancestor_pid, descendant_pid))
        }
        fn verify_harness_executable(&self, pid: u32, _harness: &str) -> bool {
            pid > 1
        }
        fn is_self_callyard_binary(&self, _pid: u32) -> bool {
            true
        }
        fn is_pid_alive(&self, _pid: u32) -> bool {
            true
        }
        fn pid_start_time(&self, pid: u32) -> Option<i64> {
            self.start_times.lock().unwrap().get(&pid).copied()
        }
        fn inspect_peer_agent_identity(&self, pid: u32) -> Option<PeerAgentIdentity> {
            self.identities.lock().unwrap().get(&pid).cloned()
        }
    }

    let store = Arc::new(Store::open_in_memory().expect("store"));
    let now = 1_800_000_000;
    let op_pid = 1001;
    let claude_root = 4000;
    let claude_bang = 4001;
    let claude_unreadable_bang = 4002;
    let claude_no_start_root = 4100;
    let claude_no_start_bang = 4101;
    let shared_oc_root = 5000;
    let shared_oc_bang = 5001;
    let unreg_pi_root = 6000;
    let unreg_pi_bang = 6001;
    let agy_no_sid_root = 7000;
    let agy_no_sid_bang = 7001;
    let offline_revive_root = 8000;
    let offline_revive_bang = 8001;
    let ambig_claude_root = 9000;
    let ambig_claude_bang = 9001;

    // Register & join ONE active Claude session under `claude_root` with recorded start time.
    let reg_claude = store
        .register_session(
            &RegisterSessionParams {
                harness: "claude".to_string(),
                profile_ns: "default".to_string(),
                native_session_id: "claude-sid-1".to_string(),
                root_pid: claude_root,
                harness_version: "2.1.358".to_string(),
                sandbox_mode: "default".to_string(),
                permission_mode: "default".to_string(),
                cwd: "/tmp/work".to_string(),
                git_branch: None,
                model: None,
                endpoint_meta: serde_json::json!({ "root_pid_start_time": 1_799_999_000 }),
                start_source: None,
                derived_from_session_id: None,
                now,
            },
            true,
        )
        .expect("register claude");
    store
        .join_conversation(
            &reg_claude.conversation_id,
            "claudie",
            "claude worker",
            false,
            now + 1,
        )
        .expect("join claude");

    // Register a second active peer `@codie` to receive mail from `!cyrd send` / `!cyrd broadcast`.
    let reg_peer = store
        .register_session(
            &RegisterSessionParams {
                harness: "codex".to_string(),
                profile_ns: "default".to_string(),
                native_session_id: "codex-sid-1".to_string(),
                root_pid: 4500,
                harness_version: "0.180.0".to_string(),
                sandbox_mode: "default".to_string(),
                permission_mode: "default".to_string(),
                cwd: "/tmp/work".to_string(),
                git_branch: None,
                model: None,
                endpoint_meta: serde_json::json!({}),
                start_source: None,
                derived_from_session_id: None,
                now,
            },
            true,
        )
        .expect("register codex");
    store
        .join_conversation(
            &reg_peer.conversation_id,
            "codie",
            "codex worker",
            false,
            now + 1,
        )
        .expect("join codex");

    // Register ONE active OpenCode session under `shared_oc_root`: even with only 1 registered
    // session, `opencode` is a multi-session server host so PID-only fallback MUST fail closed (`H2`).
    {
        let reg = store
            .register_session(
                &RegisterSessionParams {
                    harness: "opencode".to_string(),
                    profile_ns: "default".to_string(),
                    native_session_id: "oc-sid-1".to_string(),
                    root_pid: shared_oc_root,
                    harness_version: "2.6.3".to_string(),
                    sandbox_mode: "default".to_string(),
                    permission_mode: "default".to_string(),
                    cwd: "/tmp/work".to_string(),
                    git_branch: None,
                    model: None,
                    endpoint_meta: serde_json::json!({ "root_pid_start_time": 1_799_999_000 }),
                    start_source: None,
                    derived_from_session_id: None,
                    now,
                },
                true,
            )
            .expect("register opencode");
        store
            .join_conversation(
                &reg.conversation_id,
                "oc-one",
                "opencode worker",
                false,
                now + 1,
            )
            .expect("join opencode");
    }

    // Register ONE active Claude session WITHOUT `root_pid_start_time` (H1 fail-closed check).
    {
        let reg = store
            .register_session(
                &RegisterSessionParams {
                    harness: "claude".to_string(),
                    profile_ns: "default".to_string(),
                    native_session_id: "claude-no-start".to_string(),
                    root_pid: claude_no_start_root,
                    harness_version: "2.1.358".to_string(),
                    sandbox_mode: "default".to_string(),
                    permission_mode: "default".to_string(),
                    cwd: "/tmp/work".to_string(),
                    git_branch: None,
                    model: None,
                    endpoint_meta: serde_json::json!({}),
                    start_source: None,
                    derived_from_session_id: None,
                    now,
                },
                true,
            )
            .expect("register claude no start");
        store
            .join_conversation(
                &reg.conversation_id,
                "nostart",
                "claude no start",
                false,
                now + 1,
            )
            .expect("join no start");
    }

    // Register TWO active Claude sessions sharing the SAME `root_pid` (Ambiguous check).
    for sid in ["cl-ambig-1", "cl-ambig-2"] {
        let reg = store
            .register_session(
                &RegisterSessionParams {
                    harness: "claude".to_string(),
                    profile_ns: "default".to_string(),
                    native_session_id: sid.to_string(),
                    root_pid: ambig_claude_root,
                    harness_version: "2.1.358".to_string(),
                    sandbox_mode: "default".to_string(),
                    permission_mode: "default".to_string(),
                    cwd: "/tmp/work".to_string(),
                    git_branch: None,
                    model: None,
                    endpoint_meta: serde_json::json!({ "root_pid_start_time": 1_799_999_000 }),
                    start_source: None,
                    derived_from_session_id: None,
                    now,
                },
                true,
            )
            .expect("register ambig claude");
        store
            .join_conversation(&reg.conversation_id, sid, "ambig claude", false, now + 1)
            .expect("join ambig claude");
    }

    // Register, join, then end a Claude session so it has an `offline` membership (`H3`).
    {
        let reg = store
            .register_session(
                &RegisterSessionParams {
                    harness: "claude".to_string(),
                    profile_ns: "default".to_string(),
                    native_session_id: "claude-offline-sid".to_string(),
                    root_pid: 8099,
                    harness_version: "2.1.358".to_string(),
                    sandbox_mode: "default".to_string(),
                    permission_mode: "default".to_string(),
                    cwd: "/tmp/work".to_string(),
                    git_branch: None,
                    model: None,
                    endpoint_meta: serde_json::json!({ "root_pid_start_time": 1_799_999_000 }),
                    start_source: None,
                    derived_from_session_id: None,
                    now,
                },
                true,
            )
            .expect("register offline claude");
        store
            .join_conversation(
                &reg.conversation_id,
                "dormant",
                "offline worker",
                false,
                now + 1,
            )
            .expect("join dormant");
        store
            .record_session_end("claude", "claude-offline-sid", "exit", 8099, now + 2)
            .expect("end dormant");
    }

    let mut ids = HashMap::new();
    ids.insert(
        claude_bang,
        PeerAgentIdentity {
            harness: "claude".to_string(),
            root_pid: claude_root,
            native_session_id: None,
            is_subagent: false,
            env_readable: true,
            cwd: "/tmp/work".to_string(),
            agy_ls_address: None,
            agy_csrf_token: None,
        },
    );
    ids.insert(
        shared_oc_bang,
        PeerAgentIdentity {
            harness: "opencode".to_string(),
            root_pid: shared_oc_root,
            native_session_id: None,
            is_subagent: false,
            env_readable: true,
            cwd: "/tmp/work".to_string(),
            agy_ls_address: None,
            agy_csrf_token: None,
        },
    );
    ids.insert(
        unreg_pi_bang,
        PeerAgentIdentity {
            harness: "pi".to_string(),
            root_pid: unreg_pi_root,
            native_session_id: None,
            is_subagent: false,
            env_readable: true,
            cwd: "/tmp/work".to_string(),
            agy_ls_address: None,
            agy_csrf_token: None,
        },
    );
    ids.insert(
        agy_no_sid_bang,
        PeerAgentIdentity {
            harness: "agy".to_string(),
            root_pid: agy_no_sid_root,
            native_session_id: None,
            is_subagent: false,
            env_readable: true,
            cwd: "/tmp/work".to_string(),
            agy_ls_address: None,
            agy_csrf_token: None,
        },
    );
    ids.insert(
        claude_unreadable_bang,
        PeerAgentIdentity {
            harness: "claude".to_string(),
            root_pid: claude_root,
            native_session_id: None,
            is_subagent: false,
            env_readable: false,
            cwd: "/tmp/work".to_string(),
            agy_ls_address: None,
            agy_csrf_token: None,
        },
    );
    ids.insert(
        claude_no_start_bang,
        PeerAgentIdentity {
            harness: "claude".to_string(),
            root_pid: claude_no_start_root,
            native_session_id: None,
            is_subagent: false,
            env_readable: true,
            cwd: "/tmp/work".to_string(),
            agy_ls_address: None,
            agy_csrf_token: None,
        },
    );
    ids.insert(
        ambig_claude_bang,
        PeerAgentIdentity {
            harness: "claude".to_string(),
            root_pid: ambig_claude_root,
            native_session_id: None,
            is_subagent: false,
            env_readable: true,
            cwd: "/tmp/work".to_string(),
            agy_ls_address: None,
            agy_csrf_token: None,
        },
    );
    ids.insert(
        offline_revive_bang,
        PeerAgentIdentity {
            harness: "claude".to_string(),
            root_pid: offline_revive_root,
            native_session_id: Some("claude-offline-sid".to_string()),
            is_subagent: false,
            env_readable: true,
            cwd: "/tmp/work".to_string(),
            agy_ls_address: None,
            agy_csrf_token: None,
        },
    );

    let mut starts = HashMap::new();
    starts.insert(claude_root, 1_799_999_001); // within ±2s tolerance
    starts.insert(claude_no_start_root, 1_799_999_001);
    starts.insert(shared_oc_root, 1_799_999_001);
    starts.insert(ambig_claude_root, 1_799_999_001);
    starts.insert(offline_revive_root, 1_799_999_500);

    let probe = Arc::new(FallbackProbe {
        op_pid,
        identities: Mutex::new(ids),
        descendants: Mutex::new(vec![
            (claude_root, claude_bang),
            (claude_root, claude_unreadable_bang),
            (claude_no_start_root, claude_no_start_bang),
            (shared_oc_root, shared_oc_bang),
            (ambig_claude_root, ambig_claude_bang),
            (unreg_pi_root, unreg_pi_bang),
            (agy_no_sid_root, agy_no_sid_bang),
            (offline_revive_root, offline_revive_bang),
        ]),
        start_times: Mutex::new(starts),
    });

    let broker = Broker::new(
        Arc::clone(&store),
        BrokerConfig {
            clock: Arc::new(FixedClock::new(now + 10)),
            operator_probe: Arc::clone(&probe) as Arc<dyn OperatorProbe>,
            ..BrokerConfig::default()
        },
    )
    .expect("broker");

    let uid = callyard_daemon::current_euid();
    let op_peer = PeerCreds::new(uid, op_pid);

    // Enable `auth.bang-shell-session-auth` via operator OOB confirmation.
    let enable_req = broker.handle_request_on(
        SocketChannel::Broker,
        op_peer,
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::ConfigSetBangShellAuth {
                enabled: true,
                confirmation_id: None,
            },
        ),
    );
    let cfm_id = enable_req
        .error
        .as_ref()
        .and_then(|e| e.confirmation.as_ref())
        .map(|c| c.confirmation_id.clone())
        .expect("OOB confirmation");
    let _ = broker
        .handle_request_on(
            SocketChannel::Broker,
            op_peer,
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::Confirm {
                    confirmation_id: cfm_id.clone(),
                },
            ),
        )
        .into_result()
        .expect("confirm");
    let _ = broker
        .handle_request_on(
            SocketChannel::Broker,
            op_peer,
            &RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::ConfigSetBangShellAuth {
                    enabled: true,
                    confirmation_id: Some(cfm_id),
                },
            ),
        )
        .into_result()
        .expect("enable bang-shell auth");

    // 1. Unique registered Claude session with NO env session ID can send peer mail as `@claudie`!
    let send_res = broker
        .handle_request_on(
            SocketChannel::Broker,
            PeerCreds::new(uid, claude_bang),
            &RpcRequest::new(
                Some("op-bang-send-1".to_string()),
                CallerClaim::default(),
                RpcMethod::Send {
                    msg_type: callyard_protocol::MessageType::Request,
                    recipients: vec!["@codie".to_string()],
                    body: "wassup do stuff".to_string(),
                },
            ),
        )
        .into_result()
        .expect("unique root_pid fallback must allow speaking-session Send");
    match send_res {
        RpcResult::MessageSent {
            sender_name,
            recipients,
            ..
        } => {
            assert_eq!(sender_name, "claudie");
            assert_eq!(recipients, vec!["codie".to_string()]);
        }
        other => panic!("unexpected Send result: {other:?}"),
    }

    // Operator-only commands remain strictly blocked!
    let purge_err = broker.handle_request_on(
        SocketChannel::Broker,
        PeerCreds::new(uid, claude_bang),
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::Purge {
                older_than_days: Some(30),
                include_gone: false,
                confirmation_id: None,
            },
        ),
    );
    assert_eq!(
        purge_err.error.as_ref().map(|e| e.code),
        Some(ErrorCode::NotOperatorTerminal)
    );

    // 2. PID reuse (start_time drift > 2s) fails closed with `PeerPidMismatch`!
    probe
        .start_times
        .lock()
        .unwrap()
        .insert(claude_root, 1_800_005_000);
    let reused_err = broker.handle_request_on(
        SocketChannel::Broker,
        PeerCreds::new(uid, claude_bang),
        &RpcRequest::new(None, CallerClaim::default(), RpcMethod::List),
    );
    assert_eq!(
        reused_err.error.as_ref().map(|e| e.code),
        Some(ErrorCode::PeerPidMismatch)
    );

    // 3. Shared multi-session PID (2 active Claude attachments) fails closed as ambiguous!
    let ambig_err = broker.handle_request_on(
        SocketChannel::Broker,
        PeerCreds::new(uid, ambig_claude_bang),
        &RpcRequest::new(None, CallerClaim::default(), RpcMethod::List),
    );
    let ambig = ambig_err.error.expect("shared root_pid must fail closed");
    assert_eq!(ambig.code, ErrorCode::NotOperatorTerminal);
    assert!(ambig.message.contains("ambiguous"));

    // 3b. H2: Multi-session host `opencode` (even with only 1 registered session!) fails closed!
    let oc_err = broker.handle_request_on(
        SocketChannel::Broker,
        PeerCreds::new(uid, shared_oc_bang),
        &RpcRequest::new(None, CallerClaim::default(), RpcMethod::List),
    );
    assert_eq!(
        oc_err.error.as_ref().map(|e| e.code),
        Some(ErrorCode::NotOperatorTerminal)
    );

    // 3c. H1: Missing recorded `root_pid_start_time` fails closed (`PeerPidMismatch`)!
    let no_start_err = broker.handle_request_on(
        SocketChannel::Broker,
        PeerCreds::new(uid, claude_no_start_bang),
        &RpcRequest::new(None, CallerClaim::default(), RpcMethod::List),
    );
    assert_eq!(
        no_start_err.error.as_ref().map(|e| e.code),
        Some(ErrorCode::PeerPidMismatch)
    );

    // 3d. H2: Unreadable peer env fails closed (`Forbidden`)!
    let unreadable_err = broker.handle_request_on(
        SocketChannel::Broker,
        PeerCreds::new(uid, claude_unreadable_bang),
        &RpcRequest::new(None, CallerClaim::default(), RpcMethod::List),
    );
    assert_eq!(
        unreadable_err.error.as_ref().map(|e| e.code),
        Some(ErrorCode::Forbidden)
    );

    // 3e. H3: Unhooked bang-shell `JoinAs` for an existing `offline` membership MUST NOT
    //     reactivate that membership before OOB approval!
    let revive_err = broker.handle_request_on(
        SocketChannel::Broker,
        PeerCreds::new(uid, offline_revive_bang),
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::JoinAs {
                name: Some("dormant".to_string()),
                target_session: None,
                reclaim: false,
                description: "attempt revive".to_string(),
                confirmation_id: None,
            },
        ),
    );
    assert_eq!(
        revive_err.error.as_ref().map(|e| e.code),
        Some(ErrorCode::Forbidden)
    );
    let members = store.list_members().expect("list members");
    let dormant = members
        .iter()
        .find(|m| m.name == "dormant")
        .expect("dormant member still listed");
    assert_eq!(
        dormant.status, "offline",
        "H3: rejected bang-shell auto-registration must leave dormant membership offline"
    );

    // 4. Unregistered root_pid fails closed (`NotFound`) and NEVER auto-registers even for `JoinAs`!
    let unreg_err = broker.handle_request_on(
        SocketChannel::Broker,
        PeerCreds::new(uid, unreg_pi_bang),
        &RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::JoinAs {
                name: Some("rogue".to_string()),
                target_session: None,
                reclaim: false,
                description: "unregistered".to_string(),
                confirmation_id: None,
            },
        ),
    );
    assert_eq!(
        unreg_err.error.as_ref().map(|e| e.code),
        Some(ErrorCode::NotFound)
    );

    // 5. `agy` without `ANTIGRAVITY_CONVERSATION_ID` ALWAYS fails closed (never uses PID fallback).
    let agy_err = broker.handle_request_on(
        SocketChannel::Broker,
        PeerCreds::new(uid, agy_no_sid_bang),
        &RpcRequest::new(None, CallerClaim::default(), RpcMethod::List),
    );
    assert_eq!(
        agy_err.error.as_ref().map(|e| e.code),
        Some(ErrorCode::NotOperatorTerminal)
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn agy_hook_creds_capture_loopback_nudge_refused_takeover_and_stale_vs_forbidden() {
    use std::sync::atomic::{AtomicBool, Ordering};

    struct AgyCredsProbe {
        op_pid: u32,
        direct_hook_pid: u32,
        nested_script_pid: u32,
        root_pid: u32,
        rival_pid: u32,
        root_verified: AtomicBool,
    }

    impl OperatorProbe for AgyCredsProbe {
        fn check_current_process(&self) -> OperatorTerminalVerdict {
            OperatorTerminalVerdict::allowed(100, "/dev/ttys001")
        }
        fn check_peer_pid(&self, pid: u32) -> OperatorTerminalVerdict {
            if pid == self.op_pid {
                OperatorTerminalVerdict::allowed(100, "/dev/ttys001")
            } else {
                OperatorTerminalVerdict::denied(100, "agent process ancestor")
            }
        }
        fn is_pid_descendant_of(&self, ancestor_pid: u32, descendant_pid: u32) -> bool {
            ancestor_pid == descendant_pid
                || (ancestor_pid == self.root_pid
                    && (descendant_pid == self.direct_hook_pid
                        || descendant_pid == self.nested_script_pid))
        }
        fn verify_harness_executable(&self, pid: u32, harness: &str) -> bool {
            if harness != "agy" {
                return false;
            }
            if pid == self.root_pid {
                return self.root_verified.load(Ordering::Acquire);
            }
            pid == self.rival_pid
        }
        fn is_self_callyard_binary(&self, pid: u32) -> bool {
            pid == self.direct_hook_pid || pid == self.nested_script_pid || pid == self.rival_pid
        }
        fn verify_agy_hook_parent(&self, root_pid: u32, peer_pid: u32) -> bool {
            root_pid == self.root_pid && peer_pid == self.direct_hook_pid
        }
        fn is_pid_alive(&self, _pid: u32) -> bool {
            true
        }
    }

    let store = Arc::new(Store::open_in_memory().expect("store"));
    let now = 1_800_000_000;
    let probe = Arc::new(AgyCredsProbe {
        op_pid: 1001,
        direct_hook_pid: 2001,
        nested_script_pid: 2002,
        root_pid: 2000,
        rival_pid: 3000,
        root_verified: AtomicBool::new(true),
    });
    let broker = Broker::new(
        Arc::clone(&store),
        BrokerConfig {
            clock: Arc::new(FixedClock::new(now)),
            operator_probe: Arc::clone(&probe) as Arc<dyn OperatorProbe>,
            ..BrokerConfig::default()
        },
    )
    .expect("broker");

    let uid = callyard_daemon::current_euid();
    let hook_peer = PeerCreds::new(uid, 2001);
    let nested_peer = PeerCreds::new(uid, 2002);
    let rival_peer = PeerCreds::new(uid, 3000);
    let op_peer = PeerCreds::new(uid, 1001);
    let cid = "agy-creds-test-cid";

    // 1. RegisterSession on hook.sock with non-loopback LS address MUST NOT store credentials (M2).
    let reg_res = broker
        .handle_request_on(
            SocketChannel::Hook,
            hook_peer,
            &RpcRequest::new(
                None,
                CallerClaim {
                    harness: Some("agy".to_string()),
                    native_session_id: Some(cid.to_string()),
                    agy_ls_address: Some("192.168.1.99:4444".to_string()),
                    agy_csrf_token: Some("bad-csrf".to_string()),
                    ..CallerClaim::default()
                },
                RpcMethod::RegisterSession {
                    harness: "agy".to_string(),
                    profile_ns: "default".to_string(),
                    native_session_id: cid.to_string(),
                    root_pid: 2000,
                    harness_version: "1.6.5".to_string(),
                    sandbox_mode: "default".to_string(),
                    permission_mode: "default".to_string(),
                    cwd: "/tmp/work".to_string(),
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
    let conv_id = match reg_res {
        RpcResult::RegisteredSession {
            conversation_id, ..
        } => conversation_id,
        other => panic!("unexpected register result: {other:?}"),
    };
    assert!(
        broker.agy_creds().get(&conv_id).is_none(),
        "M2: non-loopback LS address MUST be rejected from agy_creds"
    );

    // 2. Unjoined `Inbox` returns `NotJoined`, and unallowlisted urgent alert returns `Forbidden`
    //    (NEITHER returns `StaleAttachment`, so hooks NEVER re-register and replay tool_use_id, M1!).
    let unjoined_inbox = broker.handle_request_on(
        SocketChannel::Hook,
        hook_peer,
        &RpcRequest::new(
            None,
            CallerClaim {
                harness: Some("agy".to_string()),
                native_session_id: Some(cid.to_string()),
                tool_use_id: Some("tu-unjoined-1".to_string()),
                ..CallerClaim::default()
            },
            RpcMethod::Inbox { cursor: None },
        ),
    );
    assert_eq!(
        unjoined_inbox.error.as_ref().map(|e| e.code),
        Some(ErrorCode::NotJoined),
        "unjoined Inbox must return NotJoined"
    );

    // Join session & create one `failed_retryable` delivery with future `next_retry_at` (+60s)
    // plus verify non-allowlisted urgent alert returns `Forbidden` (not retried as StaleAttachment!).
    store
        .join_conversation(&conv_id, "agy-live", "live agy", false, now)
        .expect("join");
    let denied_urgent = broker.handle_request_on(
        SocketChannel::Hook,
        hook_peer,
        &RpcRequest::new(
            None,
            CallerClaim {
                harness: Some("agy".to_string()),
                native_session_id: Some(cid.to_string()),
                tool_use_id: Some("tu-forbidden-urgent-1".to_string()),
                ..CallerClaim::default()
            },
            RpcMethod::SendAlert {
                urgent: true,
                message: "not allowlisted".to_string(),
            },
        ),
    );
    assert_eq!(
        denied_urgent.error.as_ref().map(|e| e.code),
        Some(ErrorCode::Forbidden),
        "M1: denied urgent alert must stay Forbidden (never retried as StaleAttachment)"
    );
    let sent = broker
        .handle_request_on(
            SocketChannel::Broker,
            op_peer,
            &RpcRequest::new(
                Some("op-nudge-1".to_string()),
                CallerClaim::default(),
                RpcMethod::Send {
                    msg_type: callyard_protocol::MessageType::Request,
                    recipients: vec!["@agy-live".to_string()],
                    body: "marco?".to_string(),
                },
            ),
        )
        .into_result()
        .expect("send marco");
    let dlv_id = match sent {
        RpcResult::MessageSent { delivery_ids, .. } => delivery_ids[0].clone(),
        other => panic!("unexpected send result: {other:?}"),
    };
    let claimed = store
        .claim_next_delivery("w1", 1, now, None)
        .expect("claim")
        .expect("claimed");
    assert!(
        store
            .commit_attempting(
                &dlv_id,
                "w1",
                1,
                claimed.expected_attachment_gen,
                "att-1",
                "sha",
                now
            )
            .expect("attempting")
    );
    store
        .record_attempt_retryable(&dlv_id, "att-1", "no creds yet", now + 60, now)
        .expect("retryable");
    assert!(
        store
            .claim_next_delivery("w1", 1, now, None)
            .expect("claim blocked")
            .is_none(),
        "delivery must be backed off until now + 60 before creds arrive"
    );

    // 3. Nested script peer (failing `verify_agy_hook_parent`) MUST NOT capture/overwrite creds (M2).
    let _ = broker
        .handle_request_on(
            SocketChannel::Hook,
            nested_peer,
            &RpcRequest::new(
                None,
                CallerClaim {
                    harness: Some("agy".to_string()),
                    native_session_id: Some(cid.to_string()),
                    agy_ls_address: Some("127.0.0.1:9999".to_string()),
                    agy_csrf_token: Some("evil-csrf".to_string()),
                    ..CallerClaim::default()
                },
                RpcMethod::CheckGuidance {
                    harness: "agy".to_string(),
                    native_session_id: cid.to_string(),
                    attachment_id: String::new(),
                },
            ),
        )
        .into_result()
        .expect("CheckGuidance");
    assert!(
        broker.agy_creds().get(&conv_id).is_none(),
        "M2: nested script peer must NOT populate agy_creds"
    );

    // 4. Direct hook `CheckGuidance` with valid loopback LS creds captures AND immediately nudges!
    let _ = broker
        .handle_request_on(
            SocketChannel::Hook,
            hook_peer,
            &RpcRequest::new(
                None,
                CallerClaim {
                    harness: Some("agy".to_string()),
                    native_session_id: Some(cid.to_string()),
                    agy_ls_address: Some("127.0.0.1:51234".to_string()),
                    agy_csrf_token: Some("good-csrf-1".to_string()),
                    ..CallerClaim::default()
                },
                RpcMethod::CheckGuidance {
                    harness: "agy".to_string(),
                    native_session_id: cid.to_string(),
                    attachment_id: String::new(),
                },
            ),
        )
        .into_result()
        .expect("CheckGuidance direct hook");
    assert_eq!(
        broker.agy_creds().get(&conv_id),
        Some(("127.0.0.1:51234".to_string(), "good-csrf-1".to_string()))
    );
    let nudged = store
        .claim_next_delivery("w1", 1, now, None)
        .expect("claim after nudge");
    assert!(
        nudged.is_some(),
        "capturing missing agy_creds must immediately nudge failed_retryable delivery"
    );

    // 5. L1: Changed creds ALSO nudge a newly backed-off delivery!
    let c2 = nudged.unwrap();
    assert!(
        store
            .commit_attempting(
                &dlv_id,
                "w1",
                1,
                c2.expected_attachment_gen,
                "att-2",
                "sha",
                now
            )
            .expect("attempting 2")
    );
    store
        .record_attempt_retryable(&dlv_id, "att-2", "port changed", now + 60, now)
        .expect("retryable 2");
    let _ = broker
        .handle_request_on(
            SocketChannel::Hook,
            hook_peer,
            &RpcRequest::new(
                None,
                CallerClaim {
                    harness: Some("agy".to_string()),
                    native_session_id: Some(cid.to_string()),
                    agy_ls_address: Some("127.0.0.1:51235".to_string()),
                    agy_csrf_token: Some("good-csrf-2".to_string()),
                    ..CallerClaim::default()
                },
                RpcMethod::CheckGuidance {
                    harness: "agy".to_string(),
                    native_session_id: cid.to_string(),
                    attachment_id: String::new(),
                },
            ),
        )
        .into_result()
        .expect("CheckGuidance changed creds");
    assert_eq!(
        broker.agy_creds().get(&conv_id),
        Some(("127.0.0.1:51235".to_string(), "good-csrf-2".to_string()))
    );
    assert!(
        store
            .claim_next_delivery("w1", 1, now, None)
            .expect("claim after changed creds")
            .is_some(),
        "L1: changed agy_creds must also immediately nudge failed_retryable delivery"
    );

    // 6. Refused takeover from rival live PID MUST NOT overwrite agy_creds!
    let takeover = broker.handle_request_on(
        SocketChannel::Hook,
        rival_peer,
        &RpcRequest::new(
            None,
            CallerClaim {
                harness: Some("agy".to_string()),
                native_session_id: Some(cid.to_string()),
                agy_ls_address: Some("127.0.0.1:60000".to_string()),
                agy_csrf_token: Some("rival-csrf".to_string()),
                ..CallerClaim::default()
            },
            RpcMethod::RegisterSession {
                harness: "agy".to_string(),
                profile_ns: "default".to_string(),
                native_session_id: cid.to_string(),
                root_pid: 3000,
                harness_version: "1.6.5".to_string(),
                sandbox_mode: "default".to_string(),
                permission_mode: "default".to_string(),
                cwd: "/tmp/work".to_string(),
                git_branch: None,
                model: None,
                endpoint_meta: serde_json::json!({}),
                agent_id: None,
                start_source: None,
                derived_from_session_id: None,
            },
        ),
    );
    assert!(takeover.error.is_some(), "live takeover must be refused");
    assert_eq!(
        broker.agy_creds().get(&conv_id),
        Some(("127.0.0.1:51235".to_string(), "good-csrf-2".to_string())),
        "refused takeover MUST NOT overwrite agy_creds"
    );

    // 7. M1: When registered root_pid is no longer verified, hook auth returns `StaleAttachment`!
    probe.root_verified.store(false, Ordering::Release);
    let stale_res = broker.handle_request_on(
        SocketChannel::Hook,
        hook_peer,
        &RpcRequest::new(
            None,
            CallerClaim {
                harness: Some("agy".to_string()),
                native_session_id: Some(cid.to_string()),
                ..CallerClaim::default()
            },
            RpcMethod::CheckGuidance {
                harness: "agy".to_string(),
                native_session_id: cid.to_string(),
                attachment_id: String::new(),
            },
        ),
    );
    assert_eq!(
        stale_res.error.as_ref().map(|e| e.code),
        Some(ErrorCode::StaleAttachment),
        "M1: unverified registered root_pid must return StaleAttachment (not Forbidden)"
    );
}
