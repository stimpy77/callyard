//! Transactional SQLite schema migrations and durability pragmas (`M2a-02`).
//!
//! ## Durability Tiers (Evaluated for macOS APFS + POSIX)
//!
//! Callyard configures SQLite with:
//! - `PRAGMA journal_mode = WAL`
//! - `PRAGMA synchronous = FULL`
//! - `PRAGMA foreign_keys = ON`
//! - `PRAGMA busy_timeout = 5000`
//! - `PRAGMA fullfsync = ON` (enabled by default on macOS via [`StoreConfig`])
//!
//! These settings provide distinct durability guarantees across failure modes:
//! 1. **Process crash (`kill -9`, panic, daemon abort):** Guaranteed durable by `WAL` +
//!    `synchronous = FULL` once a transaction commits (committed WAL frames live in kernel
//!    page cache and survive user-space process death; startup recovery folds `claimed -> stored`
//!    and `attempting -> unknown`).
//! 2. **OS reboot / kernel panic:** On macOS (Darwin/APFS), plain `fsync(2)` only flushes
//!    to the drive's volatile cache; `PRAGMA fullfsync = ON` issues `fcntl(F_FULLFSYNC)`,
//!    which requests an explicit storage barrier flush before commit returns.
//! 3. **Sudden power loss / storage hardware defects:** `F_FULLFSYNC` is the strongest
//!    durability barrier available to user-space processes on macOS, though physical power
//!    loss durability still depends on honest controller/SSD firmware cache flushing.

use rusqlite::{Connection, OptionalExtension};
use uuid::Uuid;

use crate::error::StoreError;

/// Current Callyard SQLite schema version (`M4.5a`: v5 adds hierarchical `groups` &
/// composite-FK `group_members`, `memberships.display_order`, durable `operator_mailbox`,
/// `alerts.dismissed_at`, and structured confirmation display/surface metadata per `ADR-0012`;
/// v6 idempotently adds `attachments.location_rev` and migrates legacy `"operator"` idempotency
/// records to `"operator:terminal"` so existing tagged v5 databases upgrade cleanly).
pub const SCHEMA_VERSION: i64 = 6;

/// Default plaintext history retention window in days (`ADR-0004`).
pub const DEFAULT_RETENTION_DAYS: u32 = 30;

/// Configuration for opening a [`crate::Store`].
#[derive(Debug, Clone)]
pub struct StoreConfig {
    /// Enable macOS `PRAGMA fullfsync = ON` (`F_FULLFSYNC`) for reboot/power-loss resilience.
    /// Defaults to `true` on macOS and `false` on non-macOS platforms.
    pub fullfsync: bool,
    /// SQLite busy timeout in milliseconds.
    pub busy_timeout_ms: u32,
}

impl Default for StoreConfig {
    fn default() -> Self {
        Self {
            fullfsync: cfg!(target_os = "macos"),
            busy_timeout_ms: 5000,
        }
    }
}

/// Active SQLite durability settings observed on a live connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DurabilityReport {
    pub journal_mode: String,
    pub synchronous: i64,
    pub foreign_keys: bool,
    pub fullfsync: bool,
    pub schema_version: i64,
}

/// Applies mandatory SQLite pragmas and verifies they took effect.
pub fn configure_pragmas(
    conn: &Connection,
    cfg: &StoreConfig,
    is_memory: bool,
) -> Result<DurabilityReport, StoreError> {
    let busy = cfg.busy_timeout_ms;
    let fullfsync_val = if cfg.fullfsync { "ON" } else { "OFF" };

    conn.execute_batch(&format!(
        "PRAGMA foreign_keys = ON;
         PRAGMA busy_timeout = {busy};
         PRAGMA synchronous = FULL;
         PRAGMA fullfsync = {fullfsync_val};
         PRAGMA secure_delete = ON;
         PRAGMA temp_store = MEMORY;"
    ))?;

    if !is_memory {
        let mode: String = conn.pragma_query_value(None, "journal_mode", |r| r.get(0))?;
        if !mode.eq_ignore_ascii_case("wal") {
            let new_mode: String =
                conn.pragma_update_and_check(None, "journal_mode", "WAL", |r| r.get(0))?;
            if !new_mode.eq_ignore_ascii_case("wal") {
                return Err(StoreError::InvalidState(format!(
                    "failed to enable SQLite WAL mode (got `{new_mode}`)"
                )));
            }
        }
    }

    let journal_mode: String = conn.pragma_query_value(None, "journal_mode", |r| r.get(0))?;
    let synchronous: i64 = conn.pragma_query_value(None, "synchronous", |r| r.get(0))?;
    let fk: i64 = conn.pragma_query_value(None, "foreign_keys", |r| r.get(0))?;
    let fullfsync: i64 = conn.pragma_query_value(None, "fullfsync", |r| r.get(0))?;

    if synchronous < 2 {
        return Err(StoreError::InvalidState(format!(
            "SQLite synchronous pragma is {synchronous}; expected >= 2 (FULL)"
        )));
    }
    if fk != 1 {
        return Err(StoreError::InvalidState(
            "SQLite foreign_keys pragma failed to enable".to_string(),
        ));
    }

    Ok(DurabilityReport {
        journal_mode,
        synchronous,
        foreign_keys: fk == 1,
        fullfsync: fullfsync == 1,
        schema_version: SCHEMA_VERSION,
    })
}

/// Runs transactional schema migrations up to [`SCHEMA_VERSION`].
pub fn run_migrations(conn: &mut Connection) -> Result<(), StoreError> {
    let tx = conn.transaction()?;

    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS meta (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );",
    )?;

    let current: i64 = tx
        .query_row(
            "SELECT value FROM meta WHERE key = 'schema_version'",
            [],
            |r| r.get::<_, String>(0),
        )
        .optional()?
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(0);

    if current > SCHEMA_VERSION {
        return Err(StoreError::InvalidState(format!(
            "database schema version {current} is newer than supported version {SCHEMA_VERSION}"
        )));
    }

    if current < 1 {
        apply_v1(&tx)?;
    }
    if current < 2 {
        apply_v2(&tx)?;
    }
    if current < 3 {
        apply_v3(&tx)?;
    }
    if current < 4 {
        apply_v4(&tx)?;
    }
    if current < 5 {
        apply_v5(&tx)?;
    }
    if current < 6 {
        apply_v6(&tx)?;
    }

    tx.commit()?;
    Ok(())
}

const V1_SCHEMA_SQL: &str = "
CREATE TABLE IF NOT EXISTS idempotency_ops (
    caller_principal TEXT NOT NULL,
    op_id TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    result_json TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    PRIMARY KEY (caller_principal, op_id)
);
CREATE INDEX IF NOT EXISTS idx_idempotency_expires ON idempotency_ops(expires_at);

CREATE TABLE IF NOT EXISTS short_id_registry (
    short_id TEXT PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('message', 'event', 'brb_run')),
    full_id TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    tombstoned_at INTEGER
);

CREATE TABLE IF NOT EXISTS conversations (
    conversation_id TEXT PRIMARY KEY,
    harness TEXT NOT NULL,
    profile_ns TEXT NOT NULL,
    native_id TEXT NOT NULL,
    cwd TEXT NOT NULL,
    git_branch TEXT,
    model TEXT,
    resume_cmd TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    UNIQUE (harness, profile_ns, native_id)
);

CREATE TABLE IF NOT EXISTS memberships (
    conversation_id TEXT NOT NULL,
    epoch INTEGER NOT NULL,
    name TEXT NOT NULL,
    description TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'offline', 'gone', 'left')),
    urgent_allowed INTEGER NOT NULL DEFAULT 0,
    dnd_until INTEGER,
    compaction_epoch INTEGER NOT NULL DEFAULT 0,
    guidance_delivered_epoch INTEGER NOT NULL DEFAULT 0,
    joined_at INTEGER NOT NULL,
    left_at INTEGER,
    PRIMARY KEY (conversation_id, epoch),
    FOREIGN KEY (conversation_id) REFERENCES conversations(conversation_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_memberships_live_name
    ON memberships(name)
    WHERE status IN ('active', 'offline');

CREATE TABLE IF NOT EXISTS attachments (
    attachment_id TEXT PRIMARY KEY,
    conversation_id TEXT NOT NULL,
    attachment_gen INTEGER NOT NULL,
    auth_cap_hash TEXT NOT NULL,
    plugin_cap_hash TEXT,
    root_pid INTEGER NOT NULL,
    harness TEXT NOT NULL,
    harness_version TEXT NOT NULL,
    sandbox_mode TEXT NOT NULL,
    permission_mode TEXT NOT NULL,
    host_kind TEXT NOT NULL DEFAULT 'plain',
    host_instance TEXT,
    host_surface TEXT,
    state TEXT NOT NULL CHECK (state IN ('working', 'idle', 'waiting_approval', 'detached')),
    endpoint_meta_json TEXT NOT NULL DEFAULT '{}',
    active INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    UNIQUE (conversation_id, attachment_gen),
    FOREIGN KEY (conversation_id) REFERENCES conversations(conversation_id)
);
CREATE INDEX IF NOT EXISTS idx_attachments_conv_active
    ON attachments(conversation_id, active);

CREATE TABLE IF NOT EXISTS call_tickets (
    ticket_hash TEXT PRIMARY KEY,
    conversation_id TEXT NOT NULL,
    attachment_id TEXT NOT NULL,
    tool_use_id TEXT NOT NULL,
    command_sha256 TEXT NOT NULL,
    consumed INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    consumed_at INTEGER,
    FOREIGN KEY (conversation_id) REFERENCES conversations(conversation_id),
    FOREIGN KEY (attachment_id) REFERENCES attachments(attachment_id)
);
CREATE INDEX IF NOT EXISTS idx_call_tickets_expires ON call_tickets(expires_at);

CREATE TABLE IF NOT EXISTS relayed_tool_calls (
    attachment_id TEXT NOT NULL,
    tool_use_id TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (attachment_id, tool_use_id),
    FOREIGN KEY (attachment_id) REFERENCES attachments(attachment_id)
);
CREATE INDEX IF NOT EXISTS idx_relayed_tool_calls_created ON relayed_tool_calls(created_at);

CREATE TABLE IF NOT EXISTS messages (
    msg_id TEXT PRIMARY KEY,
    short_id TEXT NOT NULL UNIQUE,
    origin_machine_id TEXT NOT NULL,
    sender_conv_id TEXT,
    sender_epoch INTEGER,
    sender_name TEXT NOT NULL,
    msg_type INTEGER NOT NULL CHECK (msg_type BETWEEN 1 AND 6),
    reply_to_msg_id TEXT,
    causal_depth INTEGER NOT NULL DEFAULT 0,
    body TEXT,
    body_sha256 TEXT NOT NULL,
    body_purged_at INTEGER,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    brb_run_id TEXT,
    FOREIGN KEY (short_id) REFERENCES short_id_registry(short_id)
);
CREATE INDEX IF NOT EXISTS idx_messages_created ON messages(created_at);

CREATE TABLE IF NOT EXISTS deliveries (
    delivery_id TEXT PRIMARY KEY,
    msg_id TEXT NOT NULL,
    recipient_conv_id TEXT NOT NULL,
    recipient_epoch INTEGER NOT NULL,
    recipient_seq INTEGER NOT NULL,
    lane TEXT NOT NULL CHECK (lane IN ('peer', 'operator_priority')),
    status TEXT NOT NULL CHECK (status IN (
        'stored', 'claimed', 'attempting', 'accepted',
        'replied', 'expired', 'unknown', 'failed_retryable', 'dropped'
    )),
    held_paused INTEGER NOT NULL DEFAULT 0,
    held_dnd INTEGER NOT NULL DEFAULT 0,
    claim_owner TEXT,
    daemon_gen INTEGER,
    expected_attachment_gen INTEGER,
    attempt_id TEXT,
    attempt_count INTEGER NOT NULL DEFAULT 0,
    last_attempt_at INTEGER,
    uncertain_attempt_id TEXT,
    uncertain_at INTEGER,
    observed_at INTEGER,
    observed_attempt_id TEXT,
    observed_native_corr_id TEXT,
    replied_at INTEGER,
    reply_msg_id TEXT,
    inbox_fetched_at INTEGER,
    native_corr_id TEXT,
    rendered_envelope_sha256 TEXT,
    next_retry_at INTEGER,
    last_error TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    UNIQUE (msg_id, recipient_conv_id, recipient_epoch),
    UNIQUE (recipient_conv_id, recipient_epoch, lane, recipient_seq),
    FOREIGN KEY (msg_id) REFERENCES messages(msg_id)
);
CREATE INDEX IF NOT EXISTS idx_deliveries_queue
    ON deliveries(lane, status, recipient_conv_id, recipient_epoch, recipient_seq);

CREATE TABLE IF NOT EXISTS request_obligations (
    msg_id TEXT NOT NULL,
    recipient_conv_id TEXT NOT NULL,
    recipient_epoch INTEGER NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('open', 'replied', 'closed_unreplied')),
    reply_msg_id TEXT,
    reminder_key TEXT UNIQUE,
    reminder_sent_at INTEGER,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (msg_id, recipient_conv_id, recipient_epoch),
    FOREIGN KEY (msg_id) REFERENCES messages(msg_id)
);

CREATE TABLE IF NOT EXISTS operator_passes (
    pass_id TEXT PRIMARY KEY,
    scope TEXT NOT NULL,
    granted_mode TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    revoked_at INTEGER,
    consumed_at INTEGER
);

CREATE TABLE IF NOT EXISTS pending_confirmations (
    confirmation_id TEXT PRIMARY KEY,
    action_kind TEXT NOT NULL,
    binding_sha256 TEXT NOT NULL,
    summary TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending', 'confirmed', 'consumed', 'expired', 'revoked')),
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    confirmed_at INTEGER,
    confirmed_by_pid INTEGER,
    consumed_at INTEGER
);

CREATE TABLE IF NOT EXISTS external_intents (
    intent_id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    target_paths_json TEXT NOT NULL,
    summary TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending', 'completed', 'interrupted', 'rolled_back')),
    details TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS event_log (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    event_kind TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_event_log_created ON event_log(created_at);
";

fn apply_v1(tx: &rusqlite::Transaction<'_>) -> Result<(), StoreError> {
    tx.execute_batch(V1_SCHEMA_SQL)?;

    let machine_id = Uuid::new_v4().to_string();
    let defaults: &[(&str, &str)] = &[
        ("schema_version", "1"),
        ("machine_id", &machine_id),
        ("daemon_gen", "0"),
        ("guardrails_mode", "standard"),
        ("retention_days", "30"),
        ("paused", "0"),
    ];
    for (k, v) in defaults {
        tx.execute(
            "INSERT OR IGNORE INTO meta (key, value) VALUES (?1, ?2)",
            [k, v],
        )?;
    }

    Ok(())
}

const V2_SCHEMA_SQL: &str = "
ALTER TABLE conversations ADD COLUMN cleared_from_conv_id TEXT;
ALTER TABLE messages ADD COLUMN recipient_names_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE messages ADD COLUMN is_broadcast INTEGER NOT NULL DEFAULT 0;
ALTER TABLE pending_confirmations ADD COLUMN revoked_at INTEGER;

CREATE TABLE IF NOT EXISTS subscriptions (
    conversation_id TEXT NOT NULL,
    membership_epoch INTEGER NOT NULL,
    event_kind TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (conversation_id, membership_epoch, event_kind),
    FOREIGN KEY (conversation_id, membership_epoch)
        REFERENCES memberships(conversation_id, epoch)
);
CREATE INDEX IF NOT EXISTS idx_subscriptions_kind
    ON subscriptions(event_kind, conversation_id, membership_epoch);

CREATE TABLE IF NOT EXISTS registry_events (
    event_seq INTEGER PRIMARY KEY AUTOINCREMENT,
    short_id TEXT NOT NULL UNIQUE,
    envelope_msg_id TEXT NOT NULL,
    event_kind TEXT NOT NULL,
    subject_conv_id TEXT NOT NULL,
    subject_epoch INTEGER NOT NULL,
    subject_name TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    FOREIGN KEY (short_id) REFERENCES short_id_registry(short_id),
    FOREIGN KEY (envelope_msg_id) REFERENCES messages(msg_id)
);
CREATE INDEX IF NOT EXISTS idx_registry_events_subject
    ON registry_events(subject_conv_id, subject_epoch);

CREATE TABLE IF NOT EXISTS pending_clear_lineage (
    harness TEXT NOT NULL,
    root_pid INTEGER NOT NULL,
    old_conversation_id TEXT NOT NULL,
    old_native_id TEXT NOT NULL,
    old_name TEXT NOT NULL,
    old_description TEXT NOT NULL,
    ended_at INTEGER NOT NULL,
    PRIMARY KEY (harness, root_pid)
);

CREATE TABLE IF NOT EXISTS event_commands (
    command_id TEXT PRIMARY KEY,
    event_kind TEXT NOT NULL,
    executable TEXT NOT NULL,
    executable_sha256 TEXT NOT NULL DEFAULT '',
    args_json TEXT NOT NULL,
    cwd TEXT NOT NULL,
    timeout_ms INTEGER NOT NULL,
    max_output_bytes INTEGER NOT NULL,
    policy TEXT NOT NULL CHECK (policy IN ('skip', 'retry')),
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_event_commands_kind ON event_commands(event_kind, enabled);
";

fn apply_v2(tx: &rusqlite::Transaction<'_>) -> Result<(), StoreError> {
    tx.execute_batch(V2_SCHEMA_SQL)?;
    let defaults: &[(&str, &str)] = &[("paused_reason", ""), ("pause_epoch", "0")];
    for (k, v) in defaults {
        tx.execute(
            "INSERT OR IGNORE INTO meta (key, value) VALUES (?1, ?2)",
            [k, v],
        )?;
    }
    tx.execute(
        "INSERT OR REPLACE INTO meta (key, value) VALUES ('schema_version', '2')",
        [],
    )?;
    Ok(())
}

const V3_SCHEMA_SQL: &str = "
ALTER TABLE attachments ADD COLUMN root_pid_start_time INTEGER;
ALTER TABLE attachments ADD COLUMN os_window_meta_json TEXT NOT NULL DEFAULT '{}';
ALTER TABLE conversations ADD COLUMN pending_restart_cause TEXT;
ALTER TABLE conversations ADD COLUMN pending_restart_detail TEXT;
ALTER TABLE conversations ADD COLUMN last_restart_notified_boot_id TEXT;
ALTER TABLE conversations ADD COLUMN last_session_end_at INTEGER;
ALTER TABLE conversations ADD COLUMN last_session_end_reason TEXT;

CREATE TABLE IF NOT EXISTS brb_runs (
    run_id TEXT PRIMARY KEY,
    short_id TEXT NOT NULL UNIQUE,
    notice_msg_id TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL CHECK (status IN (
        'active', 'launching_then', 'then_launched', 'then_uncertain',
        'awaiting_operator', 'cancelled', 'completed', 'post_boot_monitoring', 'finished'
    )),
    initiator_kind TEXT NOT NULL CHECK (initiator_kind IN ('operator', 'agent_yolo')),
    initiator_name TEXT NOT NULL,
    initiator_conv_id TEXT,
    roster_revision INTEGER NOT NULL DEFAULT 1,
    wait_timeout_secs INTEGER NOT NULL DEFAULT 120,
    deadline_at INTEGER NOT NULL,
    then_cmd TEXT,
    then_cmd_hash TEXT,
    grant_client_id TEXT,
    grant_client_pid INTEGER,
    grant_claimed_at INTEGER,
    then_exit_code INTEGER,
    then_outcome_note TEXT,
    created_boot_id TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    cancelled_at INTEGER,
    post_boot_started_at INTEGER,
    post_boot_boot_id TEXT,
    post_boot_elapsed_awake_secs INTEGER NOT NULL DEFAULT 0,
    operator_summary_sent_at INTEGER,
    FOREIGN KEY (short_id) REFERENCES short_id_registry(short_id),
    FOREIGN KEY (notice_msg_id) REFERENCES messages(msg_id)
);
CREATE INDEX IF NOT EXISTS idx_brb_runs_status ON brb_runs(status);

CREATE TABLE IF NOT EXISTS brb_responses (
    run_id TEXT NOT NULL,
    conversation_id TEXT NOT NULL,
    membership_epoch INTEGER NOT NULL,
    member_name TEXT NOT NULL,
    decision TEXT NOT NULL CHECK (decision IN (
        'pending', 'ready', 'whatever', 'wait_pls', 'departed_mid_run'
    )),
    resume_note TEXT,
    wait_reason TEXT,
    reply_msg_id TEXT,
    welcome_back_sent_at INTEGER,
    welcome_back_msg_id TEXT,
    host_quit_during_run_at INTEGER,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (run_id, conversation_id, membership_epoch),
    FOREIGN KEY (run_id) REFERENCES brb_runs(run_id)
);
CREATE INDEX IF NOT EXISTS idx_brb_responses_member
    ON brb_responses(conversation_id, membership_epoch, run_id);
";

fn apply_v3(tx: &rusqlite::Transaction<'_>) -> Result<(), StoreError> {
    tx.execute_batch(V3_SCHEMA_SQL)?;
    let defaults: &[(&str, &str)] = &[
        ("last_boot_id", ""),
        ("last_daemon_uuid", ""),
        ("total_sleep_offset_secs", "0"),
    ];
    for (k, v) in defaults {
        tx.execute(
            "INSERT OR IGNORE INTO meta (key, value) VALUES (?1, ?2)",
            [k, v],
        )?;
    }
    tx.execute(
        "INSERT OR REPLACE INTO meta (key, value) VALUES ('schema_version', '3')",
        [],
    )?;
    Ok(())
}

const V4_SCHEMA_SQL: &str = "
ALTER TABLE request_obligations ADD COLUMN delivered_at INTEGER;
ALTER TABLE request_obligations ADD COLUMN reminder_due_at INTEGER;
ALTER TABLE request_obligations ADD COLUMN reminder_msg_id TEXT;
ALTER TABLE request_obligations ADD COLUMN closed_reason TEXT;

CREATE INDEX IF NOT EXISTS idx_request_obligations_due
    ON request_obligations(state, reminder_sent_at, reminder_due_at);
CREATE INDEX IF NOT EXISTS idx_request_obligations_reminder_msg
    ON request_obligations(reminder_msg_id);

CREATE TABLE IF NOT EXISTS alerts (
    alert_id TEXT PRIMARY KEY,
    sender_conv_id TEXT,
    sender_epoch INTEGER,
    sender_name TEXT NOT NULL,
    urgency TEXT NOT NULL CHECK (urgency IN ('normal', 'urgent')),
    message TEXT NOT NULL,
    target_attachment_id TEXT,
    target_attachment_gen INTEGER,
    target_host_kind TEXT,
    target_host_instance TEXT,
    target_host_surface TEXT,
    target_resume_cmd TEXT,
    route_taken TEXT NOT NULL,
    suppressed_reason TEXT,
    dispatch_payload_json TEXT,
    coalesced_count INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alerts_created ON alerts(created_at);
CREATE INDEX IF NOT EXISTS idx_alerts_sender ON alerts(sender_conv_id, urgency, created_at);
CREATE INDEX IF NOT EXISTS idx_alerts_route ON alerts(route_taken, created_at);
";

fn apply_v4(tx: &rusqlite::Transaction<'_>) -> Result<(), StoreError> {
    tx.execute_batch(V4_SCHEMA_SQL)?;
    let defaults: &[(&str, &str)] = &[
        ("alerts_muted", "0"),
        ("alerts_muted_until", ""),
        ("alerts_urgent_sound", "default"),
        ("alerts_paired_audio_fallback", "0"),
        ("quiet_hours_spec", ""),
        ("quiet_hours_tz_offset_mins", ""),
        ("owed_reminder_secs", "1800"),
    ];
    for (k, v) in defaults {
        tx.execute(
            "INSERT OR IGNORE INTO meta (key, value) VALUES (?1, ?2)",
            [k, v],
        )?;
    }
    tx.execute(
        "INSERT OR REPLACE INTO meta (key, value) VALUES ('schema_version', '4')",
        [],
    )?;
    Ok(())
}

const V5_SCHEMA_SQL: &str = "
CREATE TABLE IF NOT EXISTS groups (
    group_id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    parent_group_id TEXT NULL REFERENCES groups(group_id),
    display_order INTEGER NOT NULL DEFAULT 0,
    revision INTEGER NOT NULL DEFAULT 1,
    description TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_groups_parent_order
    ON groups(parent_group_id, display_order, name);

CREATE TABLE IF NOT EXISTS group_members (
    group_id TEXT NOT NULL REFERENCES groups(group_id),
    conversation_id TEXT NOT NULL,
    membership_epoch INTEGER NOT NULL,
    display_order INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (conversation_id, membership_epoch),
    FOREIGN KEY (conversation_id, membership_epoch) REFERENCES memberships(conversation_id, epoch)
);
CREATE INDEX IF NOT EXISTS idx_group_members_group_order
    ON group_members(group_id, display_order, conversation_id);

ALTER TABLE memberships ADD COLUMN display_order INTEGER NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS operator_mailbox (
    msg_id TEXT PRIMARY KEY REFERENCES messages(msg_id) ON DELETE CASCADE,
    parent_msg_id TEXT,
    sender_conv_id TEXT,
    sender_epoch INTEGER,
    sender_name TEXT NOT NULL,
    received_at INTEGER NOT NULL,
    read_at INTEGER,
    dismissed_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_operator_mailbox_unread
    ON operator_mailbox(dismissed_at, read_at, received_at);

ALTER TABLE alerts ADD COLUMN dismissed_at INTEGER;

ALTER TABLE pending_confirmations ADD COLUMN display_json TEXT;
ALTER TABLE pending_confirmations ADD COLUMN initiator_surface TEXT NOT NULL DEFAULT 'outside_terminal';
ALTER TABLE pending_confirmations ADD COLUMN approver_surface TEXT;
ALTER TABLE pending_confirmations ADD COLUMN decision_reason TEXT;
";

fn apply_v5(tx: &rusqlite::Transaction<'_>) -> Result<(), StoreError> {
    tx.execute_batch(V5_SCHEMA_SQL)?;

    // Backfill `dismissed_at` on pre-V5 alerts so historical alerts from the 30-day retention
    // window do not inflate the new V5 `Attention` badge (`M6`).
    tx.execute(
        "UPDATE alerts SET dismissed_at = created_at WHERE dismissed_at IS NULL",
        [],
    )?;

    // Expire legacy V4 pending/confirmed confirmations that lack the mandatory V5 structured
    // display payload (`ADR-0012` §5, `B4`).
    tx.execute(
        "UPDATE pending_confirmations
         SET status = 'expired'
         WHERE status IN ('pending', 'confirmed')
           AND display_json IS NULL",
        [],
    )?;

    // Preserve historical message sender attribution while migrating any pre-existing live
    // memberships whose name collides with the newly reserved `operator`/`callyard` names (`B7`).
    let colliding: Vec<(String, i64, String)> = {
        let mut stmt = tx.prepare(
            "SELECT conversation_id, epoch, name
             FROM memberships
             WHERE status IN ('active', 'offline')
               AND LOWER(name) IN ('operator', 'callyard')",
        )?;
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<Result<Vec<_>, _>>()?
    };
    for (cid, epoch, old_name) in colliding {
        let short_suffix: String = cid
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .take(6)
            .collect::<String>()
            .to_ascii_lowercase();
        let base = format!(
            "legacy-{}-{}",
            old_name.to_ascii_lowercase(),
            if short_suffix.is_empty() {
                epoch.to_string()
            } else {
                short_suffix
            }
        );
        let mut replacement = base.clone();
        let mut attempt = 1u32;
        while tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM memberships WHERE status IN ('active', 'offline') AND name = ?1)",
            [&replacement],
            |r| r.get::<_, bool>(0),
        )? {
            attempt += 1;
            replacement = format!("{base}-{attempt}");
        }
        tx.execute(
            "UPDATE memberships SET name = ?1
             WHERE conversation_id = ?2 AND epoch = ?3",
            rusqlite::params![replacement, cid, epoch],
        )?;
    }

    let defaults: &[(&str, &str)] = &[("companion_trust_json", ""), ("companion_trust_gen", "0")];
    for (k, v) in defaults {
        tx.execute(
            "INSERT OR IGNORE INTO meta (key, value) VALUES (?1, ?2)",
            [k, v],
        )?;
    }
    tx.execute(
        "INSERT OR REPLACE INTO meta (key, value) VALUES ('schema_version', '5')",
        [],
    )?;
    Ok(())
}

/// Forward migration from original tagged V5 (`edf12de`), revised V5, or V4 -> V5 -> V6 (`H1`).
/// Idempotently adds `attachments.location_rev` if absent and migrates legacy `"operator"`
/// `idempotency_ops` rows to `"operator:terminal"` without colliding with newer records.
fn apply_v6(tx: &rusqlite::Transaction<'_>) -> Result<(), StoreError> {
    let has_location_rev: bool = {
        let mut stmt = tx.prepare("PRAGMA table_info(attachments)")?;
        let cols: Vec<String> = stmt
            .query_map([], |r| r.get::<_, String>(1))?
            .collect::<Result<Vec<_>, _>>()?;
        cols.iter().any(|c| c == "location_rev")
    };
    if !has_location_rev {
        tx.execute(
            "ALTER TABLE attachments ADD COLUMN location_rev INTEGER NOT NULL DEFAULT 1",
            [],
        )?;
    }

    tx.execute(
        "UPDATE idempotency_ops
         SET caller_principal = 'operator:terminal'
         WHERE caller_principal = 'operator'
           AND NOT EXISTS (
               SELECT 1 FROM idempotency_ops o2
               WHERE o2.caller_principal = 'operator:terminal'
                 AND o2.op_id = idempotency_ops.op_id
           )",
        [],
    )?;

    tx.execute(
        "INSERT OR REPLACE INTO meta (key, value) VALUES ('schema_version', '6')",
        [],
    )?;
    Ok(())
}

#[cfg(test)]
pub(crate) fn init_tagged_v5_schema_for_test(conn: &mut Connection) -> Result<(), StoreError> {
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS meta (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );",
    )?;
    apply_v1(&tx)?;
    apply_v2(&tx)?;
    apply_v3(&tx)?;
    apply_v4(&tx)?;
    apply_v5(&tx)?;
    tx.commit()?;
    Ok(())
}

#[cfg(test)]
pub(crate) fn init_v4_schema_for_test(conn: &mut Connection) -> Result<(), StoreError> {
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS meta (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );",
    )?;
    apply_v1(&tx)?;
    apply_v2(&tx)?;
    apply_v3(&tx)?;
    apply_v4(&tx)?;
    tx.commit()?;
    Ok(())
}
