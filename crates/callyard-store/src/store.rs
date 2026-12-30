//! Core SQLite store implementation (`M2a-02`).

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use callyard_protocol::{
    DEFAULT_INLINE_BODY_LIMIT, DeliveryStatus, EventCmdPolicy, EventCommandSpec, EventLogEntry,
    GuardrailMode, HoldFlags, InboxItem, IsolationBoundary, MAX_JOIN_DESC_BYTES, MemberSummary,
    MessageType, PendingConfirmationPrompt, RecipientDeliveryView, RecipientPreviewView,
    ReclaimCandidate, ResolvedRecipientSummary, RetentionSweepSummary, classify_isolation,
    format_message_envelope, sanitize_inline_text, sha256_hex, wildcard_matches,
};
use rand::Rng;
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::StoreError;
use crate::migrations::{
    DEFAULT_RETENTION_DAYS, DurabilityReport, StoreConfig, configure_pragmas, run_migrations,
};

/// Default TTL for cached `op_id` idempotency results (24 hours).
pub const DEFAULT_IDEMPOTENCY_TTL_SECS: i64 = 24 * 60 * 60;

/// Default TTL for pending OOB confirmations (10 minutes).
pub const DEFAULT_CONFIRMATION_TTL_SECS: i64 = 10 * 60;

/// Default TTL for single-use `PreToolUse` call tickets (60 seconds).
pub const DEFAULT_CALL_TICKET_TTL_SECS: i64 = 60;

/// Default TTL for `@all` broadcast messages (`SPEC.md` L36: broadcasts expire sooner — 1 hour).
pub const DEFAULT_BROADCAST_TTL_SECS: i64 = 60 * 60;

/// Default TTL for registry `join` events (`SPEC.md` L45: events expire quickly — 10 minutes).
pub const DEFAULT_EVENT_TTL_SECS: i64 = 10 * 60;

/// Days an offline member remains reserved before housekeeping marks it `'gone'` (`SPEC.md` L117).
pub const DEFAULT_GONE_AFTER_DAYS: i64 = 30;

/// Configurable rate-limit, fan-out, queue-depth, and causal-depth limits (`SPEC.md` L36/L57, `M2b-03`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitPolicy {
    pub max_causal_depth: i64,
    pub pair_window_secs: i64,
    pub pair_max_messages: usize,
    pub broadcast_window_secs: i64,
    pub broadcast_max_messages: usize,
    pub max_recipients_per_msg: usize,
    pub max_pending_per_recipient: usize,
}

impl Default for RateLimitPolicy {
    fn default() -> Self {
        Self {
            max_causal_depth: 8,
            pair_window_secs: 60,
            pair_max_messages: 20,
            broadcast_window_secs: 300,
            broadcast_max_messages: 3,
            max_recipients_per_msg: 64,
            max_pending_per_recipient: 200,
        }
    }
}

/// Default cooldown window (seconds) after an operator denies a pending OOB confirmation
/// (`R3-L1`, `R4-M1`).
pub const CONFIRMATION_DENY_COOLDOWN_SECS: i64 = 30;

/// Maximum number of items returned by a single bounded `fetch_inbox` call (`R4-H2`).
pub const MAX_INBOX_PAGE_ITEMS: usize = 50;

/// Maximum serialized JSON payload size of an `InboxItem` array returned by `fetch_inbox` (`R4-H2`).
/// Kept well below the 1 MiB UDS RPC frame limit so framing can never fail after stamping `inbox_fetched_at`.
pub const MAX_INBOX_PAGE_BYTES: usize = 512 * 1024;

/// Bounded page returned by [`Store::fetch_inbox`] (`R4-H2`, `R5-M1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboxPage {
    pub items: Vec<InboxItem>,
    pub has_more: bool,
    pub remaining_count: usize,
    pub next_cursor: Option<String>,
}

/// Outcome of an atomic join (or `/clear --reclaim`) transaction including any emitted `join` event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinedOutcome {
    pub membership: MembershipRecord,
    pub join_event_short_id: Option<String>,
    pub join_event_notified: usize,
    pub reclaimed: bool,
    pub already_joined: bool,
    pub description_changed: bool,
}

/// Outcome of handling a harness `SessionEnd` event (`ADR-0010`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionEndOutcome {
    pub conversation_id: String,
    pub detached_attachments: usize,
    pub clear_lineage_recorded: bool,
}

/// Outcome of an atomic `pause` transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PauseOutcome {
    pub held_count: usize,
    pub in_flight_delivery_ids: Vec<String>,
}

/// Outcome of an atomic `resume` transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResumeOutcome {
    pub released_count: usize,
    pub dropped_count: usize,
    pub expired_count: usize,
    pub dnd_preserved_count: usize,
}

/// Default delivery lane for peer messages (`type 1..=3`, `6`) vs operator notices (`type 5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryLane {
    Peer,
    OperatorPriority,
}

impl DeliveryLane {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Peer => "peer",
            Self::OperatorPriority => "operator_priority",
        }
    }

    pub const fn for_message_type(msg_type: MessageType) -> Self {
        match msg_type {
            MessageType::Operator => Self::OperatorPriority,
            _ => Self::Peer,
        }
    }

    fn parse(raw: &str) -> Result<Self, StoreError> {
        match raw {
            "peer" => Ok(Self::Peer),
            "operator_priority" => Ok(Self::OperatorPriority),
            other => Err(StoreError::InvalidState(format!(
                "unknown delivery lane `{other}`"
            ))),
        }
    }
}

/// Parameters for registering or re-attaching a harness root session.
#[derive(Debug, Clone)]
pub struct RegisterSessionParams {
    pub harness: String,
    pub profile_ns: String,
    pub native_session_id: String,
    pub root_pid: u32,
    pub harness_version: String,
    pub sandbox_mode: String,
    pub permission_mode: String,
    pub cwd: String,
    pub git_branch: Option<String>,
    pub model: Option<String>,
    pub endpoint_meta: serde_json::Value,
    pub start_source: Option<String>,
    pub derived_from_session_id: Option<String>,
    pub now: i64,
}

/// Result of registering a harness session attachment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredAttachment {
    pub conversation_id: String,
    pub attachment_id: String,
    pub attachment_gen: i64,
    pub location_rev: i64,
    pub hook_token: String,
    pub already_joined_as: Option<String>,
    pub reclaim_candidate: Option<ReclaimCandidate>,
}

/// Stored active or historical attachment record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachmentRecord {
    pub attachment_id: String,
    pub conversation_id: String,
    pub native_session_id: String,
    pub attachment_gen: i64,
    pub auth_cap_hash: String,
    pub plugin_cap_hash: Option<String>,
    pub root_pid: u32,
    pub harness: String,
    pub harness_version: String,
    pub sandbox_mode: String,
    pub permission_mode: String,
    pub cwd: String,
    pub endpoint_meta: serde_json::Value,
    pub active: bool,
}

/// Result of resolving an already-registered active attachment strictly by `(harness, root_pid)`
/// for opt-in `auth.bang-shell-session-auth` when a harness `!` subshell omits its session-ID env var.
#[derive(Debug, Clone)]
pub enum UniqueRootPidAttachment {
    /// Exactly one active attachment matches `(harness, root_pid)`.
    Found {
        attachment: Box<AttachmentRecord>,
        root_pid_start_time: Option<i64>,
    },
    /// No active attachment matches `(harness, root_pid)`.
    None,
    /// Multiple active attachments share `(harness, root_pid)` (e.g., a multi-session server).
    Ambiguous(usize),
}

/// Stored membership record for a conversation epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MembershipRecord {
    pub conversation_id: String,
    pub epoch: i64,
    pub name: String,
    pub description: String,
    pub status: String,
    pub dnd_until: Option<i64>,
    pub compaction_epoch: i64,
    pub guidance_delivered_epoch: i64,
}

/// Parameters for inserting a message and its frozen recipient deliveries.
#[derive(Debug, Clone)]
pub struct CreateMessageParams {
    pub sender_conv_id: Option<String>,
    pub sender_epoch: Option<i64>,
    pub sender_name: String,
    pub msg_type: MessageType,
    pub reply_to_msg_id: Option<String>,
    pub causal_depth: i64,
    pub body: String,
    pub recipients: Vec<(String, i64, String)>, // (conv_id, epoch, name)
    pub is_broadcast: bool,
    pub brb_run_id: Option<String>,
    pub ttl_secs: Option<i64>,
    pub now: i64,
}

/// Output of creating a message and its deliveries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreatedMessage {
    pub msg_id: String,
    pub short_id: String,
    pub delivery_ids: Vec<String>,
    pub recipient_names: Vec<String>,
}

/// A delivery claimed by the worker ready to transition to `attempting` and dispatch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimedDelivery {
    pub delivery_id: String,
    pub msg_id: String,
    pub short_id: String,
    pub sender_conv_id: Option<String>,
    pub sender_name: String,
    pub msg_type: MessageType,
    pub reply_to_short_id: Option<String>,
    pub other_recipients: Vec<String>,
    pub body: String,
    pub recipient_conv_id: String,
    pub recipient_epoch: i64,
    pub recipient_name: String,
    pub recipient_seq: i64,
    pub lane: DeliveryLane,
    pub expected_attachment_gen: i64,
    pub attachment_id: String,
    pub root_pid: u32,
    pub attempt_count: i64,
    pub harness: String,
    pub native_session_id: String,
    pub endpoint_meta: serde_json::Value,
    pub compaction_epoch: i64,
    pub guidance_delivered_epoch: i64,
    pub compaction_marker: Option<String>,
}

/// Outcome of validating and consuming a single-use `PreToolUse` call ticket (`H6`, `M17`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TicketConsumeResult {
    /// First-time atomic consumption; caller may execute the mutation or read.
    Fresh(AttachmentRecord),
    /// Ticket was already consumed for this exact `command_sha256` by an authorized PID;
    /// broker may ONLY serve a read-only cached `idempotency_ops` replay for `op_id`.
    AlreadyConsumed(AttachmentRecord),
}

/// Full delivery row snapshot for inspection & tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveryRecord {
    pub delivery_id: String,
    pub msg_id: String,
    pub recipient_conv_id: String,
    pub recipient_epoch: i64,
    pub recipient_seq: i64,
    pub lane: DeliveryLane,
    pub status: DeliveryStatus,
    pub holds: HoldFlags,
    pub claim_owner: Option<String>,
    pub daemon_gen: Option<i64>,
    pub expected_attachment_gen: Option<i64>,
    pub attempt_id: Option<String>,
    pub attempt_count: i64,
    pub uncertain_attempt_id: Option<String>,
    pub uncertain_at: Option<i64>,
    pub observed_at: Option<i64>,
    pub observed_attempt_id: Option<String>,
    pub observed_native_corr_id: Option<String>,
    pub replied_at: Option<i64>,
    pub reply_msg_id: Option<String>,
    pub inbox_fetched_at: Option<i64>,
    pub native_corr_id: Option<String>,
    pub rendered_envelope_sha256: Option<String>,
}

/// Result of startup crash recovery.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RecoveryReport {
    pub reclaimed_to_stored: usize,
    pub marked_unknown: usize,
}

/// Result of inspecting a message via `callyard show`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShownMessageRecord {
    pub msg_id: String,
    pub short_id: String,
    pub sender_conv_id: Option<String>,
    pub sender_epoch: Option<i64>,
    pub sender_name: String,
    pub msg_type: MessageType,
    pub reply_to_short_id: Option<String>,
    pub body: Option<String>,
    pub body_purged: bool,
    pub created_at: i64,
    pub deliveries: Vec<RecipientDeliveryView>,
}

/// Result of recording a reply against a parent message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordedReply {
    pub msg_id: String,
    pub short_id: String,
    pub reply_to_short_id: String,
    pub delivery_ids: Vec<String>,
    pub recipient_names: Vec<String>,
    pub closed_obligation: bool,
}

/// Result of an idempotent operation check/execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdempotentOutcome<T> {
    Executed(T),
    Replayed(T),
}

impl<T> IdempotentOutcome<T> {
    pub const fn is_executed(&self) -> bool {
        matches!(self, Self::Executed(_))
    }

    pub fn into_inner(self) -> T {
        match self {
            Self::Executed(v) | Self::Replayed(v) => v,
        }
    }
}

/// Single-writer SQLite persistence layer for `callyard-daemon`.
pub struct Store {
    conn: Mutex<Connection>,
    durability: DurabilityReport,
    fail_next_attempting_commit: AtomicBool,
}

impl Store {
    /// Opens (or creates) a durable SQLite database at `path` with default pragmas.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        Self::open_with_config(path, &StoreConfig::default())
    }

    /// Opens (or creates) a durable SQLite database at `path` with explicit [`StoreConfig`].
    pub fn open_with_config(path: &Path, cfg: &StoreConfig) -> Result<Self, StoreError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }

        let mut conn = Connection::open(path)?;
        let durability = configure_pragmas(&conn, cfg, false)?;
        run_migrations(&mut conn)?;

        if path.exists() {
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        }

        Ok(Self {
            conn: Mutex::new(conn),
            durability,
            fail_next_attempting_commit: AtomicBool::new(false),
        })
    }

    /// Opens an existing SQLite database strictly **read-only** (no file creation, no migrations,
    /// no writes) for offline `callyard doctor` inspection (`M1`).
    pub fn open_readonly(path: &Path) -> Result<Self, StoreError> {
        let flags =
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(path, flags)?;
        let _ = conn.execute_batch(
            "PRAGMA busy_timeout = 2000; PRAGMA query_only = ON; PRAGMA foreign_keys = ON; PRAGMA synchronous = FULL;",
        );
        let journal_mode: String = conn
            .pragma_query_value(None, "journal_mode", |r| r.get(0))
            .unwrap_or_default();
        let synchronous: i64 = conn
            .pragma_query_value(None, "synchronous", |r| r.get(0))
            .unwrap_or(0);
        let fk: i64 = conn
            .pragma_query_value(None, "foreign_keys", |r| r.get(0))
            .unwrap_or(0);
        let fullfsync: i64 = conn
            .pragma_query_value(None, "fullfsync", |r| r.get(0))
            .unwrap_or(0);
        let schema_version: i64 = conn
            .query_row(
                "SELECT value FROM meta WHERE key = 'schema_version'",
                [],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(0);
        Ok(Self {
            conn: Mutex::new(conn),
            durability: DurabilityReport {
                journal_mode,
                synchronous,
                foreign_keys: fk == 1,
                fullfsync: fullfsync == 1,
                schema_version,
            },
            fail_next_attempting_commit: AtomicBool::new(false),
        })
    }

    /// Opens an in-memory SQLite store for fast unit tests.
    pub fn open_in_memory() -> Result<Self, StoreError> {
        let mut conn = Connection::open_in_memory()?;
        let cfg = StoreConfig {
            fullfsync: false,
            busy_timeout_ms: 5000,
        };
        let durability = configure_pragmas(&conn, &cfg, true)?;
        run_migrations(&mut conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
            durability,
            fail_next_attempting_commit: AtomicBool::new(false),
        })
    }

    /// Returns the observed SQLite durability configuration for diagnostics/doctor output.
    pub const fn durability(&self) -> &DurabilityReport {
        &self.durability
    }

    /// Test fault-injection switch: causes the next [`Self::commit_attempting`] call to fail
    /// before committing SQLite state so crash-before-native-write invariants can be proved.
    pub fn set_fail_next_attempting_commit(&self, fail: bool) {
        self.fail_next_attempting_commit
            .store(fail, Ordering::SeqCst);
    }

    pub(crate) fn lock_conn(&self) -> Result<std::sync::MutexGuard<'_, Connection>, StoreError> {
        self.lock()
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Connection>, StoreError> {
        self.conn
            .lock()
            .map_err(|_| StoreError::InvalidState("store mutex poisoned".to_string()))
    }

    // -----------------------------------------------------------------------
    // Meta & Configuration
    // -----------------------------------------------------------------------

    pub fn get_meta(&self, key: &str) -> Result<Option<String>, StoreError> {
        let conn = self.lock()?;
        conn.query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0))
            .optional()
            .map_err(StoreError::from)
    }

    pub fn set_meta(&self, key: &str, value: &str) -> Result<(), StoreError> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn machine_id(&self) -> Result<String, StoreError> {
        self.get_meta("machine_id")?
            .ok_or_else(|| StoreError::InvalidState("missing meta.machine_id".to_string()))
    }

    pub fn bump_daemon_gen(&self) -> Result<i64, StoreError> {
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let cur: i64 = tx
            .query_row("SELECT value FROM meta WHERE key = 'daemon_gen'", [], |r| {
                r.get::<_, String>(0)
            })
            .optional()?
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let next = cur + 1;
        tx.execute(
            "INSERT INTO meta (key, value) VALUES ('daemon_gen', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            [next.to_string()],
        )?;
        tx.commit()?;
        Ok(next)
    }

    pub fn daemon_gen(&self) -> Result<i64, StoreError> {
        Ok(self
            .get_meta("daemon_gen")?
            .and_then(|s| s.parse().ok())
            .unwrap_or(0))
    }

    pub fn persisted_guardrails_mode(&self) -> Result<GuardrailMode, StoreError> {
        let raw = self
            .get_meta("guardrails_mode")?
            .unwrap_or_else(|| "standard".to_string());
        raw.parse()
            .map_err(|e| StoreError::InvalidState(format!("invalid meta.guardrails_mode: {e}")))
    }

    pub fn set_persisted_guardrails_mode(&self, mode: GuardrailMode) -> Result<(), StoreError> {
        self.set_meta("guardrails_mode", mode.as_str())
    }

    pub fn retention_days(&self) -> Result<u32, StoreError> {
        Ok(self
            .get_meta("retention_days")?
            .and_then(|s| s.parse().ok())
            .unwrap_or(DEFAULT_RETENTION_DAYS))
    }

    pub fn set_retention_days(&self, days: u32) -> Result<(), StoreError> {
        if days == 0 || days > 3650 {
            return Err(StoreError::InvalidState(format!(
                "retention_days `{days}` out of valid range 1..=3650"
            )));
        }
        self.set_meta("retention_days", &days.to_string())
    }

    /// Atomically consumes any pending OOB confirmation and applies a guardrails mode change
    /// (revoking non-standard grants when returning to `Standard`) inside an existing SQLite transaction
    /// so idempotent `op_id` execution commits atomically (`R4-M6`).
    pub fn apply_guardrails_mode_in_tx(
        tx: &Transaction<'_>,
        new_mode: GuardrailMode,
        consume_confirm: Option<(&str, &str, &str)>,
        now: i64,
    ) -> Result<usize, StoreError> {
        if let Some((cid, ak, sha)) = consume_confirm {
            Self::consume_confirmation_tx(tx, cid, ak, sha, now)?;
        }
        tx.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES ('guardrails_mode', ?1)",
            [new_mode.as_str()],
        )?;
        let revoked = if new_mode == GuardrailMode::Standard {
            let p = tx.execute(
                "UPDATE operator_passes SET revoked_at = ?1 WHERE revoked_at IS NULL",
                [now],
            )?;
            let c = tx.execute(
                "UPDATE pending_confirmations
                 SET status = 'revoked'
                 WHERE status IN ('pending', 'confirmed')",
                [],
            )?;
            p + c
        } else {
            0
        };
        Ok(revoked)
    }

    /// Atomically consumes any pending OOB confirmation and applies a guardrails mode change
    /// (revoking non-standard grants when returning to `Standard`) in ONE SQLite transaction (`Low #1`).
    pub fn apply_guardrails_mode_tx(
        &self,
        new_mode: GuardrailMode,
        consume_confirm: Option<(&str, &str, &str)>,
        now: i64,
    ) -> Result<usize, StoreError> {
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let revoked = Self::apply_guardrails_mode_in_tx(&tx, new_mode, consume_confirm, now)?;
        tx.commit()?;
        Ok(revoked)
    }

    /// Atomically consumes any pending OOB confirmation and updates `retention_days` inside an
    /// existing SQLite transaction (`R4-M6`).
    pub fn set_retention_days_in_tx(
        tx: &Transaction<'_>,
        days: u32,
        consume_confirm: Option<(&str, &str, &str)>,
        now: i64,
    ) -> Result<(), StoreError> {
        if days == 0 || days > 3650 {
            return Err(StoreError::InvalidState(format!(
                "retention_days `{days}` out of valid range 1..=3650"
            )));
        }
        if let Some((cid, ak, sha)) = consume_confirm {
            Self::consume_confirmation_tx(tx, cid, ak, sha, now)?;
        }
        tx.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES ('retention_days', ?1)",
            [days.to_string()],
        )?;
        Ok(())
    }

    /// Atomically consumes any pending OOB confirmation and updates `retention_days` in ONE SQLite tx (`Low #1`).
    pub fn set_retention_days_with_confirm(
        &self,
        days: u32,
        consume_confirm: Option<(&str, &str, &str)>,
        now: i64,
    ) -> Result<(), StoreError> {
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        Self::set_retention_days_in_tx(&tx, days, consume_confirm, now)?;
        tx.commit()?;
        Ok(())
    }

    pub fn bang_shell_session_auth(&self) -> Result<bool, StoreError> {
        Ok(self.get_meta("bang_shell_session_auth")?.as_deref() == Some("1"))
    }

    pub fn bang_shell_session_auth_tx(tx: &Transaction<'_>) -> Result<bool, StoreError> {
        let val: Option<String> = tx
            .query_row(
                "SELECT value FROM meta WHERE key = 'bang_shell_session_auth'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        Ok(val.as_deref() == Some("1"))
    }

    /// Atomically consumes any pending OOB confirmation and updates `bang_shell_session_auth`
    /// inside an existing SQLite transaction (default `false`; strictly separate from `yolo`).
    pub fn set_bang_shell_session_auth_in_tx(
        tx: &Transaction<'_>,
        enabled: bool,
        consume_confirm: Option<(&str, &str, &str)>,
        now: i64,
    ) -> Result<(), StoreError> {
        if let Some((cid, ak, sha)) = consume_confirm {
            Self::consume_confirmation_tx(tx, cid, ak, sha, now)?;
        }
        tx.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES ('bang_shell_session_auth', ?1)",
            [if enabled { "1" } else { "0" }],
        )?;
        Ok(())
    }

    pub fn is_paused(&self) -> Result<bool, StoreError> {
        Ok(self.get_meta("paused")?.as_deref() == Some("1"))
    }

    pub fn set_paused(&self, paused: bool) -> Result<(), StoreError> {
        self.set_meta("paused", if paused { "1" } else { "0" })
    }

    // -----------------------------------------------------------------------
    // Idempotency (`op_id`)
    // -----------------------------------------------------------------------

    /// Looks up a previously committed idempotent operation result for `(caller_principal, op_id)`.
    pub fn lookup_idempotency_op<T: DeserializeOwned>(
        &self,
        caller_principal: &str,
        op_id: &str,
        now: i64,
    ) -> Result<Option<(String, T)>, StoreError> {
        let conn = self.lock()?;
        let row: Option<(String, String)> = conn
            .query_row(
                "SELECT request_digest, result_json
                 FROM idempotency_ops
                 WHERE caller_principal = ?1 AND op_id = ?2 AND expires_at > ?3",
                params![caller_principal, op_id, now],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        match row {
            Some((digest, json)) => Ok(Some((digest, serde_json::from_str(&json)?))),
            None => Ok(None),
        }
    }

    /// Executes `f` inside ONE SQLite transaction together with `idempotency_ops` lookup and insert.
    ///
    /// - If `(caller_principal, op_id)` already exists with the same `request_digest`, returns
    ///   `IdempotentOutcome::Replayed(cached)` without invoking `f`.
    /// - If `(caller_principal, op_id)` exists with a different `request_digest`, fails closed
    ///   with [`StoreError::IdempotencyConflict`].
    /// - Otherwise runs `f(tx)`, stores the serialized result in `idempotency_ops`, and commits atomically.
    pub fn execute_idempotent<T, F>(
        &self,
        caller_principal: &str,
        op_id: Option<&str>,
        request_digest: &str,
        now: i64,
        ttl_secs: i64,
        f: F,
    ) -> Result<IdempotentOutcome<T>, StoreError>
    where
        T: Serialize + DeserializeOwned,
        F: FnOnce(&Transaction<'_>) -> Result<T, StoreError>,
    {
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        if let Some(op_key) = op_id {
            let existing: Option<(String, String)> = tx
                .query_row(
                    "SELECT request_digest, result_json
                     FROM idempotency_ops
                     WHERE caller_principal = ?1 AND op_id = ?2 AND expires_at > ?3",
                    params![caller_principal, op_key, now],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            if let Some((stored_digest, stored_json)) = existing {
                if stored_digest != request_digest {
                    return Err(StoreError::IdempotencyConflict {
                        op_id: op_key.to_string(),
                    });
                }
                let cached: T = serde_json::from_str(&stored_json)?;
                tx.commit()?;
                return Ok(IdempotentOutcome::Replayed(cached));
            }
        }

        let value = f(&tx)?;

        if let Some(op_key) = op_id {
            let result_json = serde_json::to_string(&value)?;
            let expires_at = now.saturating_add(ttl_secs.max(60));
            tx.execute(
                "INSERT INTO idempotency_ops
                    (caller_principal, op_id, request_digest, result_json, created_at, expires_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(caller_principal, op_id) DO UPDATE SET
                    request_digest = excluded.request_digest,
                    result_json = excluded.result_json,
                    created_at = excluded.created_at,
                    expires_at = excluded.expires_at",
                params![
                    caller_principal,
                    op_key,
                    request_digest,
                    result_json,
                    now,
                    expires_at
                ],
            )?;
        }

        tx.commit()?;
        Ok(IdempotentOutcome::Executed(value))
    }

    // -----------------------------------------------------------------------
    // Sessions, Attachments & Call Tickets
    // -----------------------------------------------------------------------

    /// Registers (or re-attaches) a harness top-level session, rotating `attachment_gen`
    /// and superseding any prior active attachment when a new `root_pid` attaches (`ADR-0008`).
    ///
    /// When `allow_takeover` is `false` and a DIFFERENT `root_pid` already holds an active
    /// attachment for the conversation, fails closed with [`StoreError::Forbidden`] (`C2`).
    ///
    /// When an active attachment already exists for the **exact same** `(conversation_id, root_pid)`
    /// (e.g. Claude Code's in-session plugin and outside-sandbox `SessionStart` hook inside the
    /// same Claude process), co-binds a distinct channel token onto that same attachment without
    /// ping-ponging `attachment_gen`, and refreshes `harness_version`, `sandbox_mode`, and
    /// `permission_mode` (`M8`).
    pub fn register_session(
        &self,
        p: &RegisterSessionParams,
        allow_takeover: bool,
    ) -> Result<RegisteredAttachment, StoreError> {
        self.register_session_channel(p, false, allow_takeover)
    }

    /// Co-binds a plugin HTTP-over-UDS channel token (`plugin_cap_hash`, strictly distinct from
    /// `auth_cap_hash`) onto an existing same-`root_pid` attachment or creates a fresh attachment.
    pub fn register_plugin_session(
        &self,
        p: &RegisterSessionParams,
        allow_takeover: bool,
    ) -> Result<RegisteredAttachment, StoreError> {
        self.register_session_channel(p, true, allow_takeover)
    }

    #[allow(clippy::too_many_lines)]
    fn register_session_channel(
        &self,
        p: &RegisterSessionParams,
        is_plugin_channel: bool,
        allow_takeover: bool,
    ) -> Result<RegisteredAttachment, StoreError> {
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let existing_conv: Option<String> = tx
            .query_row(
                "SELECT conversation_id FROM conversations
                 WHERE harness = ?1 AND profile_ns = ?2 AND native_id = ?3",
                params![p.harness, p.profile_ns, p.native_session_id],
                |r| r.get(0),
            )
            .optional()?;

        let resume_cmd_meta = p
            .endpoint_meta
            .get("resume_cmd")
            .and_then(serde_json::Value::as_str);
        let host_kind_meta = p
            .endpoint_meta
            .get("host_kind")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.trim().is_empty());
        let host_instance_meta = p
            .endpoint_meta
            .get("host_instance")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.trim().is_empty());
        let host_surface_meta = p
            .endpoint_meta
            .get("host_surface")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.trim().is_empty());
        let root_pid_start_time_meta = p
            .endpoint_meta
            .get("root_pid_start_time")
            .and_then(serde_json::Value::as_i64);
        // H1: Never accept caller-supplied `tmux_client_pid` in untrusted registration payloads;
        // only daemon-side `TmuxHost` enrichment (after validating socket ownership) may write it.
        let os_window_meta_str = p
            .endpoint_meta
            .get("os_window")
            .filter(|v| !v.is_null())
            .and_then(|v| {
                if let Some(obj) = v.as_object() {
                    let mut cleaned = obj.clone();
                    cleaned.remove("tmux_client_pid");
                    serde_json::to_string(&serde_json::Value::Object(cleaned)).ok()
                } else {
                    serde_json::to_string(v).ok()
                }
            });

        let conversation_id = if let Some(cid) = existing_conv {
            tx.execute(
                "UPDATE conversations
                 SET cwd = ?1, git_branch = COALESCE(?2, git_branch),
                     model = COALESCE(?3, model),
                     resume_cmd = COALESCE(?4, resume_cmd),
                     updated_at = ?5
                 WHERE conversation_id = ?6",
                params![p.cwd, p.git_branch, p.model, resume_cmd_meta, p.now, cid],
            )?;
            cid
        } else {
            let cid = Uuid::now_v7().to_string();
            tx.execute(
                "INSERT INTO conversations
                    (conversation_id, harness, profile_ns, native_id, cwd, git_branch, model, resume_cmd, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9)",
                params![
                    cid,
                    p.harness,
                    p.profile_ns,
                    p.native_session_id,
                    p.cwd,
                    p.git_branch,
                    p.model,
                    resume_cmd_meta,
                    p.now
                ],
            )?;
            cid
        };

        // Check for any existing active attachment on this conversation.
        #[allow(clippy::type_complexity)]
        let existing_active: Option<(
            String,
            i64,
            i64,
            i64,
            String,
            String,
            String,
            String,
        )> = tx
            .query_row(
                "SELECT attachment_id, attachment_gen, location_rev, root_pid, endpoint_meta_json,
                        harness_version, sandbox_mode, permission_mode
                 FROM attachments
                 WHERE conversation_id = ?1 AND active = 1
                 ORDER BY attachment_gen DESC LIMIT 1",
                [&conversation_id],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                    ))
                },
            )
            .optional()?;

        let (attachment_id, attachment_gen, location_rev, hook_token, took_over_different_pid) =
            if let Some((
                att_id,
                att_gen,
                existing_loc_rev,
                existing_root_pid,
                old_meta_json,
                old_ver,
                old_sb,
                old_perm,
            )) = existing_active
            {
                if existing_root_pid == i64::from(p.root_pid) {
                    // Exact same live OS `root_pid`: co-bind the requested channel token without
                    // invalidating the sibling channel, refresh version/sandbox/permission (`M8`),
                    // and bump `location_rev` so out-of-order background enrichment never clobbers
                    // newer registrations (`H7`).
                    let token = random_token(32);
                    let cap_hash = sha256_hex(token.as_bytes());
                    let mut merged_meta = serde_json::from_str::<serde_json::Value>(&old_meta_json)
                        .unwrap_or_default();
                    if let (Some(dst), Some(src)) =
                        (merged_meta.as_object_mut(), p.endpoint_meta.as_object())
                    {
                        for (k, v) in src {
                            if !v.is_null() {
                                dst.insert(k.clone(), v.clone());
                            }
                        }
                    }
                    let meta_str = serde_json::to_string(&merged_meta)?;
                    let new_ver = if !p.harness_version.is_empty() && p.harness_version != "unknown"
                    {
                        p.harness_version.as_str()
                    } else {
                        old_ver.as_str()
                    };
                    let new_sb = if !is_plugin_channel
                        || (!p.sandbox_mode.is_empty()
                            && p.sandbox_mode != "default"
                            && p.sandbox_mode != "unknown")
                    {
                        p.sandbox_mode.as_str()
                    } else {
                        old_sb.as_str()
                    };
                    let new_perm = if !is_plugin_channel
                        || (!p.permission_mode.is_empty()
                            && p.permission_mode != "default"
                            && p.permission_mode != "unknown")
                    {
                        p.permission_mode.as_str()
                    } else {
                        old_perm.as_str()
                    };
                    // Only bump `location_rev` when this registration actually supplies host/location
                    // metadata (or comes from the non-plugin hook channel that schedules host discovery).
                    // Metadata-only Claude plugin `/hello` calls carry no host location and MUST NOT
                    // invalidate an in-flight `SessionStart` hook's host enrichment (`Astra M7 / Opus M-1`)!
                    let supplies_location = !is_plugin_channel
                        || host_kind_meta.is_some()
                        || host_instance_meta.is_some()
                        || host_surface_meta.is_some()
                        || os_window_meta_str.is_some();
                    let next_loc_rev = if supplies_location {
                        existing_loc_rev.saturating_add(1)
                    } else {
                        existing_loc_rev
                    };
                    if is_plugin_channel {
                        tx.execute(
                            "UPDATE attachments
                             SET plugin_cap_hash = ?1, endpoint_meta_json = ?2,
                                 harness_version = ?3, sandbox_mode = ?4, permission_mode = ?5,
                                 host_kind = CASE WHEN ?6 IS NOT NULL AND (?6 != 'plain' OR host_kind = 'plain') THEN ?6 ELSE host_kind END,
                                 host_instance = COALESCE(?7, host_instance),
                                 host_surface = COALESCE(?8, host_surface),
                                 root_pid_start_time = COALESCE(?9, root_pid_start_time),
                                 os_window_meta_json = COALESCE(?10, os_window_meta_json),
                                 location_rev = ?11,
                                 updated_at = ?12
                             WHERE attachment_id = ?13",
                            params![
                                cap_hash,
                                meta_str,
                                new_ver,
                                new_sb,
                                new_perm,
                                host_kind_meta,
                                host_instance_meta,
                                host_surface_meta,
                                root_pid_start_time_meta,
                                os_window_meta_str,
                                next_loc_rev,
                                p.now,
                                att_id
                            ],
                        )?;
                    } else {
                        tx.execute(
                            "UPDATE attachments
                             SET auth_cap_hash = ?1, endpoint_meta_json = ?2,
                                 harness_version = ?3, sandbox_mode = ?4, permission_mode = ?5,
                                 host_kind = CASE WHEN ?6 IS NOT NULL AND (?6 != 'plain' OR host_kind = 'plain') THEN ?6 ELSE host_kind END,
                                 host_instance = COALESCE(?7, host_instance),
                                 host_surface = COALESCE(?8, host_surface),
                                 root_pid_start_time = COALESCE(?9, root_pid_start_time),
                                 os_window_meta_json = COALESCE(?10, os_window_meta_json),
                                 location_rev = ?11,
                                 updated_at = ?12
                             WHERE attachment_id = ?13",
                            params![
                                cap_hash,
                                meta_str,
                                new_ver,
                                new_sb,
                                new_perm,
                                host_kind_meta,
                                host_instance_meta,
                                host_surface_meta,
                                root_pid_start_time_meta,
                                os_window_meta_str,
                                next_loc_rev,
                                p.now,
                                att_id
                            ],
                        )?;
                    }
                    (att_id, att_gen, next_loc_rev, token, false)
                } else {
                    // Different root_pid attempting to replace an active attachment (`C2`):
                    // refuse unless caller proved prior PID is dead or has explicit operator approval!
                    if !allow_takeover {
                        return Err(StoreError::Forbidden(format!(
                            "refusing unauthorized takeover of live attachment `{att_id}` (root_pid={existing_root_pid})"
                        )));
                    }
                    let next_gen: i64 = tx.query_row(
                        "SELECT COALESCE(MAX(attachment_gen), 0) + 1 FROM attachments WHERE conversation_id = ?1",
                        [&conversation_id],
                        |r| r.get(0),
                    )?;
                    tx.execute(
                        "UPDATE attachments SET active = 0, state = 'detached', updated_at = ?1
                         WHERE conversation_id = ?2 AND active = 1",
                        params![p.now, conversation_id],
                    )?;
                    let new_att_id = format!("att-{}", Uuid::now_v7().simple());
                    let token = random_token(32);
                    let cap_hash = sha256_hex(token.as_bytes());
                    // Strictly separate plugin channel hash from hook channel hash (`C3`).
                    let (auth_hash, plugin_hash) = if is_plugin_channel {
                        (String::new(), Some(cap_hash))
                    } else {
                        (cap_hash, None)
                    };
                    let meta_json = serde_json::to_string(&p.endpoint_meta)?;
                    tx.execute(
                        "INSERT INTO attachments
                            (attachment_id, conversation_id, attachment_gen, auth_cap_hash, plugin_cap_hash,
                             root_pid, root_pid_start_time, harness, harness_version, sandbox_mode, permission_mode,
                             host_kind, host_instance, host_surface, os_window_meta_json,
                             state, endpoint_meta_json, active, location_rev, created_at, updated_at)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, 'idle', ?16, 1, 1, ?17, ?17)",
                        params![
                            new_att_id,
                            conversation_id,
                            next_gen,
                            auth_hash,
                            plugin_hash,
                            i64::from(p.root_pid),
                            root_pid_start_time_meta,
                            p.harness,
                            p.harness_version,
                            p.sandbox_mode,
                            p.permission_mode,
                            host_kind_meta.unwrap_or("plain"),
                            host_instance_meta,
                            host_surface_meta,
                            os_window_meta_str.as_deref().unwrap_or("{}"),
                            meta_json,
                            p.now
                        ],
                    )?;
                    (new_att_id, next_gen, 1, token, true)
                }
            } else {
                let next_gen: i64 = tx.query_row(
                    "SELECT COALESCE(MAX(attachment_gen), 0) + 1 FROM attachments WHERE conversation_id = ?1",
                    [&conversation_id],
                    |r| r.get(0),
                )?;

                let att_id = format!("att-{}", Uuid::now_v7().simple());
                let token = random_token(32);
                let cap_hash = sha256_hex(token.as_bytes());
                let (auth_hash, plugin_hash) = if is_plugin_channel {
                    (String::new(), Some(cap_hash))
                } else {
                    (cap_hash, None)
                };
                let meta_json = serde_json::to_string(&p.endpoint_meta)?;

                tx.execute(
                    "INSERT INTO attachments
                        (attachment_id, conversation_id, attachment_gen, auth_cap_hash, plugin_cap_hash,
                         root_pid, root_pid_start_time, harness, harness_version, sandbox_mode, permission_mode,
                         host_kind, host_instance, host_surface, os_window_meta_json,
                         state, endpoint_meta_json, active, location_rev, created_at, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, 'idle', ?16, 1, 1, ?17, ?17)",
                    params![
                        att_id,
                        conversation_id,
                        next_gen,
                        auth_hash,
                        plugin_hash,
                        i64::from(p.root_pid),
                        root_pid_start_time_meta,
                        p.harness,
                        p.harness_version,
                        p.sandbox_mode,
                        p.permission_mode,
                        host_kind_meta.unwrap_or("plain"),
                        host_instance_meta,
                        host_surface_meta,
                        os_window_meta_str.as_deref().unwrap_or("{}"),
                        meta_json,
                        p.now
                    ],
                )?;
                (att_id, next_gen, 1, token, false)
            };

        // Clear any prior session-end markers now that this conversation has a live attachment,
        // and bump the daemon's monotonic `last_daemon_alive_at` heartbeat (`R8-#4`).
        tx.execute(
            "UPDATE conversations
             SET last_session_end_at = NULL, last_session_end_reason = NULL, updated_at = ?1
             WHERE conversation_id = ?2",
            params![p.now, conversation_id],
        )?;
        crate::brb_store::bump_daemon_alive_tx(&tx, p.now)?;

        let existing_mem: Option<(i64, String, String)> = tx
            .query_row(
                "SELECT epoch, name, status FROM memberships
                 WHERE conversation_id = ?1 AND status IN ('active', 'offline')
                 ORDER BY epoch DESC LIMIT 1",
                [&conversation_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let already_joined_as = existing_mem.as_ref().map(|(_, n, _)| n.clone());

        if let Some((ep, name, mem_status)) = existing_mem {
            let resumed_from_offline = mem_status == "offline";
            if resumed_from_offline {
                tx.execute(
                    "UPDATE memberships SET status = 'active'
                     WHERE conversation_id = ?1 AND status = 'offline'",
                    [&conversation_id],
                )?;
            }
            if resumed_from_offline || took_over_different_pid {
                // 1. Immediately enroll an offline/pruned member resuming mid-countdown into any
                //    open `brb` run (`R6-#2`).
                let enrolled = crate::brb_store::notify_active_brb_on_join_tx(
                    &tx,
                    &conversation_id,
                    ep,
                    &name,
                    p.now,
                )?;
                // 2. If already tracked in an open `brb` run with stale `ready` (or `departed_mid_run`)
                //    and NO `pending_restart_cause` exists for `deliver_reconnect_notices` (`R6-#5` —
                //    graceful `SessionEnd` exit + resume or pre-tick PID takeover), reset to `pending`,
                //    bump `roster_revision`, and re-send a fresh countdown notice!
                if !enrolled {
                    let _ = crate::brb_store::reset_stale_ready_on_resume_without_restart_tx(
                        &tx,
                        &conversation_id,
                        ep,
                        &name,
                        p.now,
                    )?;
                }
                // 3. On a clean resume without pending restart cause, clear any leftover per-run
                //    restart stamps and consume already-finished `whatever` rows (`R8-#1`, `R8-#2`).
                let has_pending_cause: bool = tx.query_row(
                    "SELECT pending_restart_cause IS NOT NULL FROM conversations WHERE conversation_id = ?1",
                    [&conversation_id],
                    |r| r.get(0),
                )?;
                if !has_pending_cause {
                    crate::brb_store::clear_stale_brb_reconnect_markers_tx(
                        &tx,
                        &conversation_id,
                        ep,
                        p.now,
                    )?;
                }
            }
        } else {
            // Unjoined conversation re-registering: clear any pre-join `pending_restart_cause` so
            // joining later and restarting the daemon can NEVER emit a stale reboot notice (`R8-#3`).
            tx.execute(
                "UPDATE conversations
                 SET pending_restart_cause = NULL, pending_restart_detail = NULL, updated_at = ?1
                 WHERE conversation_id = ?2 AND pending_restart_cause IS NOT NULL",
                params![p.now, conversation_id],
            )?;
        }

        // Same-process `/clear` (`claude`) or `/new` (`pi`, `omp`) predecessor pairing (`ADR-0010`):
        // pair `new_conv_id -> old_conv_id` (cross-checked against `derived_from_session_id` when
        // supplied) and offer one-step `--reclaim`. Never pairs forks or already-joined sessions!
        let mut reclaim_candidate: Option<ReclaimCandidate> = None;
        let is_clear_source = (p.harness != "devin" && p.start_source.as_deref() == Some("clear"))
            || ((p.harness == "pi" || p.harness == "omp")
                && p.start_source.as_deref() == Some("new"));
        if already_joined_as.is_none() && is_clear_source && p.root_pid > 0 {
            let pending: Option<(String, String, String, String, i64)> = tx
                .query_row(
                    "SELECT old_conversation_id, old_native_id, old_name, old_description, ended_at
                     FROM pending_clear_lineage
                     WHERE harness = ?1 AND root_pid = ?2",
                    params![p.harness, i64::from(p.root_pid)],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                )
                .optional()?;

            if let Some((old_conv_id, old_native_id, old_name, old_description, ended_at)) = pending
            {
                let fresh = p.now.saturating_sub(ended_at) <= 120;
                let derived_ok = p
                    .derived_from_session_id
                    .as_deref()
                    .is_none_or(|d| d == old_native_id);
                if fresh && derived_ok && old_conv_id != conversation_id {
                    tx.execute(
                        "UPDATE conversations SET cleared_from_conv_id = ?1, updated_at = ?2
                         WHERE conversation_id = ?3",
                        params![old_conv_id, p.now, conversation_id],
                    )?;
                    tx.execute(
                        "DELETE FROM pending_clear_lineage WHERE harness = ?1 AND root_pid = ?2",
                        params![p.harness, i64::from(p.root_pid)],
                    )?;
                    reclaim_candidate = Some(ReclaimCandidate {
                        old_conversation_id: old_conv_id,
                        old_name,
                        old_description,
                    });
                }
            } else if let Some(derived_sid) = p.derived_from_session_id.as_deref()
                && let Some(old_conv_id) = tx
                    .query_row(
                        "SELECT conversation_id FROM conversations
                         WHERE harness = ?1 AND profile_ns = ?2 AND native_id = ?3",
                        params![p.harness, p.profile_ns, derived_sid],
                        |r| r.get::<_, String>(0),
                    )
                    .optional()?
                && old_conv_id != conversation_id
            {
                // Record verified `derived-from` (`via: "clear"`) predecessor even if `SessionEnd`
                // has not fired or predecessor is still attached, so `--reclaim` enforces
                // attachment-based liveness (`PredecessorStillActive` per `ADR-0010`)!
                tx.execute(
                    "UPDATE conversations SET cleared_from_conv_id = ?1, updated_at = ?2
                     WHERE conversation_id = ?3",
                    params![old_conv_id, p.now, conversation_id],
                )?;
                // If the verified predecessor is already detached with an offline membership,
                // surface the reclaim offer here too (`R4-M4`, `ADR-0010`).
                let old_has_active_att: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM attachments WHERE conversation_id = ?1 AND active = 1)",
                    [&old_conv_id],
                    |r| r.get(0),
                )?;
                if !old_has_active_att
                    && let Some((old_name, old_description)) = tx
                        .query_row(
                            "SELECT name, description FROM memberships
                             WHERE conversation_id = ?1 AND status = 'offline'
                             ORDER BY epoch DESC LIMIT 1",
                            [&old_conv_id],
                            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
                        )
                        .optional()?
                {
                    reclaim_candidate = Some(ReclaimCandidate {
                        old_conversation_id: old_conv_id,
                        old_name,
                        old_description,
                    });
                }
            }
        }

        tx.commit()?;
        Ok(RegisteredAttachment {
            conversation_id,
            attachment_id,
            attachment_gen,
            location_rev,
            hook_token,
            already_joined_as,
            reclaim_candidate,
        })
    }

    /// Handles a harness `SessionEnd` lifecycle hook (`ADR-0010`): immediately detaches active
    /// attachments on `native_session_id`, transitions membership to `offline` when zero active
    /// attachments remain, and records same-PID clear lineage when `reason == "clear"`.
    #[allow(clippy::too_many_lines)]
    pub fn record_session_end(
        &self,
        harness: &str,
        native_session_id: &str,
        reason: &str,
        root_pid: u32,
        now: i64,
    ) -> Result<SessionEndOutcome, StoreError> {
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let conv_id: Option<String> = tx
            .query_row(
                "SELECT conversation_id FROM conversations
                 WHERE harness = ?1 AND native_id = ?2
                 ORDER BY updated_at DESC LIMIT 1",
                params![harness, native_session_id],
                |r| r.get(0),
            )
            .optional()?;
        let Some(conv_id) = conv_id else {
            return Err(StoreError::NotFound(format!(
                "conversation `{native_session_id}` for harness `{harness}` not found"
            )));
        };

        let (detached_primary, detached_obs) = if root_pid > 0 {
            let n_act = tx.execute(
                "UPDATE attachments SET active = 0, state = 'detached', updated_at = ?1
                 WHERE conversation_id = ?2 AND active = 1 AND root_pid = ?3",
                params![now, conv_id, i64::from(root_pid)],
            )?;
            let n_obs = tx.execute(
                "UPDATE attachments SET state = 'detached', updated_at = ?1
                 WHERE conversation_id = ?2 AND active = 0 AND state != 'detached' AND attachment_id LIKE 'obs-%' AND root_pid = ?3",
                params![now, conv_id, i64::from(root_pid)],
            )?;
            (n_act, n_obs)
        } else {
            let n_act = tx.execute(
                "UPDATE attachments SET active = 0, state = 'detached', updated_at = ?1
                 WHERE conversation_id = ?2 AND active = 1",
                params![now, conv_id],
            )?;
            let n_obs = tx.execute(
                "UPDATE attachments SET state = 'detached', updated_at = ?1
                 WHERE conversation_id = ?2 AND active = 0 AND state != 'detached' AND attachment_id LIKE 'obs-%'",
                params![now, conv_id],
            )?;
            (n_act, n_obs)
        };
        let detached = detached_primary + detached_obs;

        let is_clear_reason = reason.eq_ignore_ascii_case("clear")
            || ((harness.eq_ignore_ascii_case("pi") || harness.eq_ignore_ascii_case("omp"))
                && reason.eq_ignore_ascii_case("new"));

        let still_active: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM attachments WHERE conversation_id = ?1 AND active = 1)",
            [&conv_id],
            |r| r.get(0),
        )?;
        if !still_active {
            tx.execute(
                "UPDATE memberships SET status = 'offline'
                 WHERE conversation_id = ?1 AND status = 'active'",
                [&conv_id],
            )?;
            tx.execute(
                "UPDATE conversations
                 SET last_session_end_at = ?1, last_session_end_reason = ?2, updated_at = ?1
                 WHERE conversation_id = ?3",
                params![now, reason, conv_id],
            )?;
            crate::brb_store::bump_daemon_alive_tx(&tx, now)?;
            // Immediately flag any pending/wait_pls `brb` response as `departed_mid_run` on a
            // normal session exit (except `/clear` and `pi`/`omp` `/new`, which reclaim seamlessly,
            // `R3-M3`, `O-L2`) so the operator is prompted right away instead of waiting for timeout.
            if !is_clear_reason
                && let Some(ep) = tx
                    .query_row(
                        "SELECT epoch FROM memberships
                         WHERE conversation_id = ?1 AND status = 'offline'
                         ORDER BY epoch DESC LIMIT 1",
                        [&conv_id],
                        |r| r.get::<_, i64>(0),
                    )
                    .optional()?
            {
                let _ = crate::brb_store::mark_brb_departed_on_leave_tx(&tx, &conv_id, ep, now)?;
            }
        }

        // Record `/clear` reclaim lineage ONLY when a primary active attachment (NOT a secondary
        // Window-2 `obs-*` observer row) detached (`Opus LOW` false-lineage fix). Never record
        // `devin` because daemon-mode siblings share `devin daemon`'s PID (`M5.5 M2`, `ADR-0013`).
        let mut clear_lineage_recorded = false;
        if detached_primary > 0
            && is_clear_reason
            && harness != "devin"
            && root_pid > 0
            && let Some(live) = get_live_membership_conn(&tx, &conv_id)?
        {
            tx.execute(
                "INSERT OR REPLACE INTO pending_clear_lineage
                    (harness, root_pid, old_conversation_id, old_native_id, old_name, old_description, ended_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    harness,
                    i64::from(root_pid),
                    conv_id,
                    native_session_id,
                    live.name,
                    live.description,
                    now
                ],
            )?;
            clear_lineage_recorded = true;
        }

        tx.commit()?;
        Ok(SessionEndOutcome {
            conversation_id: conv_id,
            detached_attachments: detached,
            clear_lineage_recorded,
        })
    }

    /// Returns the verified `/clear` predecessor conversation ID recorded on `conversation_id`, if any.
    pub fn get_clear_predecessor(
        &self,
        conversation_id: &str,
    ) -> Result<Option<String>, StoreError> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT cleared_from_conv_id FROM conversations WHERE conversation_id = ?1",
            [conversation_id],
            |r| r.get::<_, Option<String>>(0),
        )
        .optional()
        .map(Option::flatten)
        .map_err(StoreError::from)
    }

    /// Looks up an attachment by `attachment_id` (active or superseded).
    pub fn get_attachment(
        &self,
        attachment_id: &str,
    ) -> Result<Option<AttachmentRecord>, StoreError> {
        let conn = self.lock()?;
        load_attachment_by_id(&conn, attachment_id)
    }

    /// Looks up the current active attachment for a `(harness, native_session_id)` pair.
    pub fn get_active_attachment_by_native(
        &self,
        harness: &str,
        native_session_id: &str,
    ) -> Result<Option<AttachmentRecord>, StoreError> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT a.attachment_id, a.conversation_id, c.native_id, a.attachment_gen,
                    a.auth_cap_hash, a.plugin_cap_hash, a.root_pid, a.harness, a.harness_version,
                    a.sandbox_mode, a.permission_mode, c.cwd, a.endpoint_meta_json, a.active
             FROM attachments a
             JOIN conversations c ON c.conversation_id = a.conversation_id
             WHERE c.harness = ?1 AND c.native_id = ?2 AND a.active = 1
             ORDER BY a.attachment_gen DESC LIMIT 1",
            params![harness, native_session_id],
            row_to_attachment,
        )
        .optional()
        .map_err(StoreError::from)
    }

    /// Resolves an already-registered active attachment strictly by `(harness, root_pid)` for
    /// opt-in `auth.bang-shell-session-auth` when a `!` subshell does not inherit a session-ID
    /// environment variable. Fails closed (`None` / `Ambiguous(n)`) unless strictly one active
    /// attachment matches.
    pub fn get_unique_active_attachment_by_root_pid(
        &self,
        harness: &str,
        root_pid: u32,
    ) -> Result<UniqueRootPidAttachment, StoreError> {
        if root_pid <= 1 {
            return Ok(UniqueRootPidAttachment::None);
        }
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT a.attachment_id, a.conversation_id, c.native_id, a.attachment_gen,
                    a.auth_cap_hash, a.plugin_cap_hash, a.root_pid, a.harness, a.harness_version,
                    a.sandbox_mode, a.permission_mode, c.cwd, a.endpoint_meta_json, a.active,
                    a.root_pid_start_time
             FROM attachments a
             JOIN conversations c ON c.conversation_id = a.conversation_id
             WHERE c.harness = ?1 AND a.root_pid = ?2 AND a.active = 1
             ORDER BY a.attachment_gen DESC",
        )?;
        let rows = stmt.query_map(params![harness, i64::from(root_pid)], |r| {
            let att = row_to_attachment(r)?;
            let start_time: Option<i64> = r.get(14)?;
            Ok((att, start_time))
        })?;
        let mut found = Vec::new();
        for row in rows {
            found.push(row?);
        }
        match found.len() {
            0 => Ok(UniqueRootPidAttachment::None),
            1 => {
                let (attachment, root_pid_start_time) = found.remove(0);
                Ok(UniqueRootPidAttachment::Found {
                    attachment: Box::new(attachment),
                    root_pid_start_time,
                })
            }
            n => Ok(UniqueRootPidAttachment::Ambiguous(n)),
        }
    }

    /// Returns `true` if `(harness, native_session_id)` already has an `offline` membership row,
    /// so unhooked bang-shell auto-registration cannot prematurely reactivate an offline member
    /// before `JoinAs` OOB authorization completes (`H3`).
    pub fn has_offline_membership_by_native(
        &self,
        harness: &str,
        native_session_id: &str,
    ) -> Result<bool, StoreError> {
        let conn = self.lock()?;
        let exists: Option<i64> = conn
            .query_row(
                "SELECT 1
                 FROM memberships m
                 JOIN conversations c ON c.conversation_id = m.conversation_id
                 WHERE c.harness = ?1 AND c.native_id = ?2 AND m.status = 'offline'
                 LIMIT 1",
                params![harness, native_session_id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(exists.is_some())
    }

    /// Looks up the active attachment for a conversation by either `conversation_id` OR `native_id`.
    pub fn find_active_attachment_by_session_selector(
        &self,
        selector: &str,
    ) -> Result<Option<AttachmentRecord>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT a.attachment_id, a.conversation_id, c.native_id, a.attachment_gen,
                    a.auth_cap_hash, a.plugin_cap_hash, a.root_pid, a.harness, a.harness_version,
                    a.sandbox_mode, a.permission_mode, c.cwd, a.endpoint_meta_json, a.active
             FROM attachments a
             JOIN conversations c ON c.conversation_id = a.conversation_id
             WHERE a.active = 1 AND (c.conversation_id = ?1 OR c.native_id = ?1)
             ORDER BY a.updated_at DESC",
        )?;
        let rows: Vec<AttachmentRecord> = stmt
            .query_map([selector], row_to_attachment)?
            .collect::<Result<Vec<_>, _>>()?;
        if rows.len() > 1 {
            return Err(StoreError::InvalidState(format!(
                "ambiguous session selector `{selector}` matched {} active sessions; specify canonical conversation_id",
                rows.len()
            )));
        }
        Ok(rows.into_iter().next())
    }

    /// Counts active registered attachments.
    pub fn count_active_attachments(&self) -> Result<usize, StoreError> {
        let conn = self.lock()?;
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM attachments WHERE active = 1",
            [],
            |r| r.get(0),
        )?;
        Ok(usize::try_from(count).unwrap_or(0))
    }

    /// Updates endpoint metadata (e.g. Codex `app-server` socket path or Claude stream state)
    /// for an active attachment.
    pub fn update_attachment_endpoint_meta(
        &self,
        attachment_id: &str,
        endpoint_meta: &serde_json::Value,
        now: i64,
    ) -> Result<(), StoreError> {
        let conn = self.lock()?;
        let meta_json = serde_json::to_string(endpoint_meta)?;
        let updated = conn.execute(
            "UPDATE attachments SET endpoint_meta_json = ?1, updated_at = ?2
             WHERE attachment_id = ?3 AND active = 1",
            params![meta_json, now, attachment_id],
        )?;
        if updated == 0 {
            return Err(StoreError::StaleAttachment {
                attachment_id: attachment_id.to_string(),
            });
        }
        Ok(())
    }

    /// Mints a short-lived single-use `PreToolUse` call ticket bound to `(attachment_id, tool_use_id, command_sha256)`.
    pub fn mint_call_ticket(
        &self,
        conversation_id: &str,
        attachment_id: &str,
        tool_use_id: &str,
        command_sha256: &str,
        now: i64,
        ttl_secs: i64,
    ) -> Result<(String, i64), StoreError> {
        let conn = self.lock()?;
        let active: Option<i64> = conn
            .query_row(
                "SELECT active FROM attachments WHERE attachment_id = ?1 AND conversation_id = ?2",
                params![attachment_id, conversation_id],
                |r| r.get(0),
            )
            .optional()?;
        if active != Some(1) {
            return Err(StoreError::StaleAttachment {
                attachment_id: attachment_id.to_string(),
            });
        }

        let ticket = format!("ctk_{}", random_token(24));
        let ticket_hash = sha256_hex(ticket.as_bytes());
        let expires_at = now.saturating_add(ttl_secs.clamp(5, 300));

        conn.execute(
            "INSERT INTO call_tickets
                (ticket_hash, conversation_id, attachment_id, tool_use_id, command_sha256,
                 consumed, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6, ?7)",
            params![
                ticket_hash,
                conversation_id,
                attachment_id,
                tool_use_id,
                command_sha256,
                now,
                expires_at
            ],
        )?;

        Ok((ticket, expires_at))
    }

    /// Looks up whether `tool_use_id` was authorized via `call_tickets` or relayed via
    /// `relayed_tool_calls` for `attachment_id`, returning `(ticket_matched, ticket_consumed,
    /// command_sha256)` for post-tool outgoing completion correlation (`A-M7`).
    pub fn lookup_tool_call_correlation(
        &self,
        attachment_id: &str,
        tool_use_id: &str,
    ) -> Result<(bool, bool, Option<String>), StoreError> {
        let conn = self.lock()?;
        let ticket_row: Option<(String, i64)> = conn
            .query_row(
                "SELECT command_sha256, consumed
                 FROM call_tickets
                 WHERE attachment_id = ?1 AND tool_use_id = ?2
                 ORDER BY created_at DESC LIMIT 1",
                params![attachment_id, tool_use_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((cmd_sha, consumed)) = ticket_row {
            return Ok((true, consumed != 0, Some(cmd_sha)));
        }
        let relayed: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM relayed_tool_calls
                 WHERE attachment_id = ?1 AND tool_use_id = ?2",
                params![attachment_id, tool_use_id],
                |r| r.get(0),
            )
            .optional()?;
        if relayed.is_some() {
            return Ok((true, true, None));
        }
        Ok((false, false, None))
    }

    /// Marks an exited attachment detached and transitions its membership to `'offline'`
    /// if no other active attachment exists (`H3`).
    pub fn mark_attachment_offline(&self, attachment_id: &str, now: i64) -> Result<(), StoreError> {
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let conv_id: Option<String> = tx
            .query_row(
                "SELECT conversation_id FROM attachments WHERE attachment_id = ?1",
                [attachment_id],
                |r| r.get(0),
            )
            .optional()?;
        let Some(conv_id) = conv_id else {
            return Ok(());
        };
        tx.execute(
            "UPDATE attachments SET active = 0, state = 'detached', updated_at = ?1
             WHERE attachment_id = ?2 AND active = 1",
            params![now, attachment_id],
        )?;
        let still_has_active: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM attachments WHERE conversation_id = ?1 AND active = 1)",
            [&conv_id],
            |r| r.get(0),
        )?;
        if !still_has_active {
            tx.execute(
                "UPDATE memberships SET status = 'offline'
                 WHERE conversation_id = ?1 AND status = 'active'",
                [&conv_id],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Records a single-use relayed `PreToolUse` `tool_use_id` (Codex outside-sandbox relay)
    /// so replaying the same `tool_use_id` fails closed (`H1`).
    pub fn record_relayed_tool_call(
        &self,
        attachment_id: &str,
        tool_use_id: &str,
        now: i64,
    ) -> Result<(), StoreError> {
        if tool_use_id.trim().is_empty() {
            return Err(StoreError::InvalidState(
                "relayed tool call requires non-empty tool_use_id".to_string(),
            ));
        }
        let conn = self.lock()?;
        let inserted = conn.execute(
            "INSERT OR IGNORE INTO relayed_tool_calls (attachment_id, tool_use_id, created_at)
             VALUES (?1, ?2, ?3)",
            params![attachment_id, tool_use_id, now],
        )?;
        if inserted != 1 {
            return Err(StoreError::InvalidOrReplayedTicket);
        }
        Ok(())
    }

    /// Records a secondary live window holding the same conversation as a detachable,
    /// non-delivering observer (`active = 0, state = 'idle', attachment_id = 'obs-...'`) with
    /// an authenticated `observer_token` and OS `pid_start_time` (`A-H7`, `Astra H8`, `Opus LOW`)
    /// so the two-window single-receiver fence stays intact while allowing clean detachment on
    /// session switch even when the process remains alive!
    pub fn record_live_window_observer(
        &self,
        conversation_id: &str,
        root_pid: u32,
        pid_start_time: Option<i64>,
        harness: &str,
        now: i64,
    ) -> Result<Option<(String, String)>, StoreError> {
        if root_pid == 0 {
            return Ok(None);
        }
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let token = format!("obs_{}{}", Uuid::now_v7().simple(), Uuid::now_v7().simple());
        let token_hash = sha256_hex(token.as_bytes());
        let meta_json = serde_json::json!({
            "two_window_observer": true,
            "pid_start_time": pid_start_time,
        })
        .to_string();

        let existing_id: Option<String> = tx
            .query_row(
                "SELECT attachment_id FROM attachments
                 WHERE conversation_id = ?1 AND active = 0 AND attachment_id LIKE 'obs-%' AND root_pid = ?2
                 ORDER BY updated_at DESC LIMIT 1",
                params![conversation_id, i64::from(root_pid)],
                |r| r.get(0),
            )
            .optional()?;
        let att_id = if let Some(eid) = existing_id {
            tx.execute(
                "UPDATE attachments
                 SET state = 'idle', plugin_cap_hash = ?1, endpoint_meta_json = ?2, updated_at = ?3
                 WHERE attachment_id = ?4",
                params![token_hash, meta_json, now, eid],
            )?;
            eid
        } else {
            let next_gen: i64 = tx.query_row(
                "SELECT COALESCE(MAX(attachment_gen), 0) + 1 FROM attachments WHERE conversation_id = ?1",
                [conversation_id],
                |r| r.get(0),
            )?;
            let new_id = format!("obs-{}", Uuid::now_v7().simple());
            tx.execute(
                "INSERT INTO attachments
                    (attachment_id, conversation_id, attachment_gen, auth_cap_hash, plugin_cap_hash,
                     root_pid, harness, harness_version, sandbox_mode, permission_mode,
                     host_kind, state, endpoint_meta_json, active, location_rev, created_at, updated_at)
                 VALUES (?1, ?2, ?3, '', ?4, ?5, ?6, 'unknown', 'default', 'default', 'plain', 'idle', ?7, 0, 0, ?8, ?8)",
                params![
                    new_id,
                    conversation_id,
                    next_gen,
                    token_hash,
                    i64::from(root_pid),
                    harness,
                    meta_json,
                    now
                ],
            )?;
            new_id
        };
        tx.commit()?;
        Ok(Some((att_id, token)))
    }

    /// Lists all live secondary observers `(attachment_id, root_pid, pid_start_time)` (`A-H7`, `Opus LOW`).
    pub fn list_live_window_observers(
        &self,
        conversation_id: &str,
    ) -> Result<Vec<(String, u32, Option<i64>)>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT attachment_id, root_pid, endpoint_meta_json FROM attachments
             WHERE conversation_id = ?1 AND active = 0 AND state != 'detached' AND attachment_id LIKE 'obs-%' AND root_pid > 0",
        )?;
        let rows = stmt
            .query_map([conversation_id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })?
            .filter_map(Result::ok)
            .filter_map(|(aid, pid_i64, meta_s)| {
                let pid = u32::try_from(pid_i64).ok()?;
                let start_time = serde_json::from_str::<serde_json::Value>(&meta_s)
                    .ok()
                    .and_then(|v| v.get("pid_start_time").and_then(serde_json::Value::as_i64));
                Some((aid, pid, start_time))
            })
            .collect();
        Ok(rows)
    }

    /// Explicitly detaches a secondary observer by authenticated `(observer_id, token, peer_pid)`
    /// when Window 2 switches sessions or shuts down while its process stays alive (`Astra H8`).
    pub fn detach_observer_by_token(
        &self,
        observer_id: &str,
        observer_token: &str,
        peer_pid: u32,
        now: i64,
    ) -> Result<bool, StoreError> {
        if !observer_id.starts_with("obs-") || observer_token.trim().is_empty() {
            return Ok(false);
        }
        let expected_hash = sha256_hex(observer_token.as_bytes());
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let updated = tx.execute(
            "UPDATE attachments
             SET state = 'detached', updated_at = ?1
             WHERE attachment_id = ?2 AND active = 0 AND state != 'detached'
               AND plugin_cap_hash = ?3 AND root_pid = ?4",
            params![now, observer_id, expected_hash, i64::from(peer_pid)],
        )?;
        tx.commit()?;
        Ok(updated > 0)
    }

    /// Marks dead/PID-reused secondary observer IDs as `detached` (`A-H7`, `Opus LOW`).
    pub fn detach_dead_observers(
        &self,
        conversation_id: &str,
        dead_observer_ids: &[String],
        now: i64,
    ) -> Result<usize, StoreError> {
        if dead_observer_ids.is_empty() {
            return Ok(0);
        }
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut count = 0usize;
        for aid in dead_observer_ids {
            count += tx.execute(
                "UPDATE attachments SET state = 'detached', updated_at = ?1
                 WHERE conversation_id = ?2 AND active = 0 AND state != 'detached' AND attachment_id = ?3",
                params![now, conversation_id, aid],
            )?;
        }
        tx.commit()?;
        Ok(count)
    }

    /// Directly finds an observable delivery by exact `(conversation_id, short_id, envelope_sha256)`
    /// WITHOUT `LIMIT 64` truncation (`Astra M1`) while preserving `O-M11` audit immutability!
    pub fn find_observable_delivery_by_short_id_and_sha(
        &self,
        conversation_id: &str,
        short_id: &str,
        envelope_sha256: &str,
    ) -> Result<Option<DeliveryRecord>, StoreError> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT d.delivery_id, d.msg_id, d.recipient_conv_id, d.recipient_epoch, d.recipient_seq,
                    d.lane, d.status, d.held_paused, d.held_dnd, d.claim_owner, d.daemon_gen,
                    d.expected_attachment_gen, d.attempt_id, d.attempt_count, d.uncertain_attempt_id,
                    d.uncertain_at, d.observed_at, d.observed_attempt_id, d.observed_native_corr_id,
                    d.replied_at, d.reply_msg_id, d.inbox_fetched_at, d.native_corr_id,
                    d.rendered_envelope_sha256
             FROM deliveries d
             JOIN messages m ON m.msg_id = d.msg_id
             WHERE d.recipient_conv_id = ?1
               AND m.short_id = ?2
               AND d.rendered_envelope_sha256 = ?3
               AND (d.status IN ('unknown', 'attempting')
                    OR (d.status IN ('accepted', 'replied') AND d.observed_at IS NULL))
             ORDER BY CASE WHEN d.status IN ('unknown', 'attempting') THEN 0 ELSE 1 END ASC,
                      d.created_at ASC
             LIMIT 1",
            params![conversation_id, short_id, envelope_sha256],
            row_to_delivery,
        )
        .optional()
        .map_err(StoreError::from)
    }

    /// Lists observable deliveries for a conversation so native hooks (`ObservePrompt`) can resolve
    /// `unknown` / `attempting` rows and record first-time `observed_at` on `accepted` rows
    /// WITHOUT ever overwriting an already-recorded `accepted` observation (`O-M11`).
    pub fn list_observable_deliveries_for_conversation(
        &self,
        conversation_id: &str,
    ) -> Result<Vec<DeliveryRecord>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT delivery_id, msg_id, recipient_conv_id, recipient_epoch, recipient_seq,
                    lane, status, held_paused, held_dnd, claim_owner, daemon_gen,
                    expected_attachment_gen, attempt_id, attempt_count, uncertain_attempt_id,
                    uncertain_at, observed_at, observed_attempt_id, observed_native_corr_id,
                    replied_at, reply_msg_id, inbox_fetched_at, native_corr_id,
                    rendered_envelope_sha256
             FROM deliveries
             WHERE recipient_conv_id = ?1
               AND (status IN ('unknown', 'attempting') OR (status IN ('accepted', 'replied') AND observed_at IS NULL))
             ORDER BY CASE WHEN status IN ('unknown', 'attempting') THEN 0 ELSE 1 END ASC,
                      created_at ASC
             LIMIT 64",
        )?;
        let rows = stmt
            .query_map([conversation_id], row_to_delivery)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Lists all `Unknown` deliveries for a conversation so native hooks or reconciliation can
    /// observe and resolve them cleanly (`H12`).
    pub fn list_unknown_deliveries_for_conversation(
        &self,
        conversation_id: &str,
    ) -> Result<Vec<DeliveryRecord>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT delivery_id, msg_id, recipient_conv_id, recipient_epoch, recipient_seq,
                    lane, status, held_paused, held_dnd, claim_owner, daemon_gen,
                    expected_attachment_gen, attempt_id, attempt_count, uncertain_attempt_id,
                    uncertain_at, observed_at, observed_attempt_id, observed_native_corr_id,
                    replied_at, reply_msg_id, inbox_fetched_at, native_corr_id,
                    rendered_envelope_sha256
             FROM deliveries
             WHERE recipient_conv_id = ?1 AND status = 'unknown'
             ORDER BY created_at ASC",
        )?;
        let rows = stmt
            .query_map([conversation_id], row_to_delivery)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Periodically settles any stale `agy-preinv-fallback` `attempting` deliveries to `unknown`
    /// across ALL conversations (`Astra H2`, `Opus #1`) so a lost `PreInvocation` response or
    /// crashed turn NEVER wedges the normal delivery worker even if no subsequent `agy` turn occurs!
    ///
    /// Active-turn protection (`Opus #1`): while the conversation's active attachment is still
    /// running a turn (`state IN ('working', 'waiting_approval')`), keep the fallback `attempting`
    /// up to a 30-minute safety ceiling so >90 s turns still confirm cleanly at `Stop` (starting
    /// Type-2 owed reminder clocks!). Once idle, detached, or past the 30-minute ceiling, settle
    /// after 90 s without auto-replay.
    pub fn settle_stale_agy_fallback_deliveries(&self, now: i64) -> Result<usize, StoreError> {
        const AGY_FALLBACK_STALE_SECS: i64 = 90;
        const AGY_FALLBACK_ACTIVE_TURN_CEILING_SECS: i64 = 1800;
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let stale_cutoff = now.saturating_sub(AGY_FALLBACK_STALE_SECS);
        let active_ceiling_cutoff = now.saturating_sub(AGY_FALLBACK_ACTIVE_TURN_CEILING_SECS);
        let stale_rows: Vec<(String, Option<String>)> = {
            let mut stmt = tx.prepare(
                "SELECT d.delivery_id, d.attempt_id
                 FROM deliveries d
                 WHERE d.status = 'attempting'
                   AND d.claim_owner = 'agy-preinv-fallback'
                   AND (
                       d.updated_at <= ?2
                       OR (
                           d.updated_at <= ?1
                           AND NOT EXISTS (
                               SELECT 1 FROM attachments a
                               WHERE a.conversation_id = d.recipient_conv_id
                                 AND a.active = 1
                                 AND a.state IN ('working', 'waiting_approval')
                           )
                       )
                   )",
            )?;
            stmt.query_map(params![stale_cutoff, active_ceiling_cutoff], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?
            .collect::<Result<Vec<_>, _>>()?
        };
        let count = stale_rows.len();
        if count == 0 {
            return Ok(0);
        }
        for (stale_dlv, stale_att) in stale_rows {
            tx.execute(
                "UPDATE deliveries
                 SET status = 'unknown',
                     uncertain_attempt_id = COALESCE(uncertain_attempt_id, ?1),
                     uncertain_at = COALESCE(uncertain_at, ?2),
                     updated_at = ?2
                 WHERE delivery_id = ?3 AND status = 'attempting'",
                params![stale_att, now, stale_dlv],
            )?;
            append_delivery_event_tx(
                &tx,
                &stale_dlv,
                "agy_fallback_stale_unknown",
                "unknown",
                now,
            )?;
        }
        tx.commit()?;
        Ok(count)
    }

    #[allow(clippy::too_many_lines)]
    pub fn claim_next_agy_fallback_delivery(
        &self,
        conversation_id: &str,
        expected_attachment_id: &str,
        expected_attachment_gen: i64,
        daemon_gen: i64,
        now: i64,
    ) -> Result<Option<callyard_protocol::PendingFallbackMailItem>, StoreError> {
        const AGY_FALLBACK_STALE_SECS: i64 = 90;
        const AGY_FALLBACK_ACTIVE_TURN_CEILING_SECS: i64 = 1800;
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        // Revalidate exact authenticated attachment identity & generation INSIDE the dispatch
        // barrier + `BEGIN IMMEDIATE` transaction (`Astra H1`): if this attachment was superseded
        // or detached while waiting on the barrier, refuse to claim!
        let att_still_current: bool = tx
            .query_row(
                "SELECT 1 FROM attachments
                 WHERE attachment_id = ?1
                   AND conversation_id = ?2
                   AND attachment_gen = ?3
                   AND active = 1",
                params![
                    expected_attachment_id,
                    conversation_id,
                    expected_attachment_gen
                ],
                |_| Ok(()),
            )
            .optional()?
            .is_some();
        if !att_still_current {
            return Ok(None);
        }
        let Some(live) = get_live_membership_conn(&tx, conversation_id)? else {
            return Ok(None);
        };
        let paused: bool = tx
            .query_row("SELECT value FROM meta WHERE key = 'paused'", [], |r| {
                r.get::<_, String>(0)
            })
            .optional()?
            .is_some_and(|v| v == "1");

        // 1. Settle any stale `agy-preinv-fallback` `attempting` rows into `unknown` without
        //    replaying them so a lost PreInvocation response or crashed turn never wedges a lane!
        //    (New `PreInvocation` on this conversation means any previous turn is no longer active
        //    if >90s old, so settle at 90s on fresh PreInvocation or 1800s ceiling.)
        let stale_cutoff = now.saturating_sub(AGY_FALLBACK_STALE_SECS);
        let active_ceiling_cutoff = now.saturating_sub(AGY_FALLBACK_ACTIVE_TURN_CEILING_SECS);
        let stale_rows: Vec<(String, Option<String>)> = {
            let mut stmt = tx.prepare(
                "SELECT delivery_id, attempt_id FROM deliveries
                 WHERE recipient_conv_id = ?1 AND recipient_epoch = ?2
                   AND status = 'attempting' AND claim_owner = 'agy-preinv-fallback'
                   AND (updated_at <= ?3 OR updated_at <= ?4)",
            )?;
            stmt.query_map(
                params![
                    conversation_id,
                    live.epoch,
                    stale_cutoff,
                    active_ceiling_cutoff
                ],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?
            .collect::<Result<Vec<_>, _>>()?
        };
        let mut mut_dirty = !stale_rows.is_empty();
        for (stale_dlv, stale_att) in stale_rows {
            tx.execute(
                "UPDATE deliveries
                 SET status = 'unknown',
                     uncertain_attempt_id = COALESCE(uncertain_attempt_id, ?1),
                     uncertain_at = COALESCE(uncertain_at, ?2),
                     updated_at = ?2
                 WHERE delivery_id = ?3 AND status = 'attempting'",
                params![stale_att, now, stale_dlv],
            )?;
            append_delivery_event_tx(
                &tx,
                &stale_dlv,
                "agy_fallback_stale_unknown",
                "unknown",
                now,
            )?;
        }

        // 2. Select at most ONE eligible delivery with lane-independent in-flight check
        //    (`status IN ('attempting', 'claimed')` in the SAME lane so later mail cannot overtake
        //    an active worker claim, `Opus LOW`; `unknown` never blocks subsequent mail per
        //    ADR-0004; `operator_priority` bypasses `paused`; stale Type-2 owed reminders for
        //    already-answered requests are dropped atomically instead of injected, `Opus M7`!).
        let mut chosen = None;
        for _ in 0..16usize {
            let row = tx
                .query_row(
                    "SELECT d.delivery_id, d.msg_id, m.short_id, m.sender_conv_id, m.sender_name,
                            m.msg_type, p.short_id AS reply_to_short_id, COALESCE(m.body, ''),
                            COALESCE(d.last_error, ''), d.attempt_count
                     FROM deliveries d
                     JOIN messages m ON m.msg_id = d.msg_id
                     LEFT JOIN messages p ON p.msg_id = m.reply_to_msg_id
                     WHERE d.recipient_conv_id = ?1
                       AND d.recipient_epoch = ?2
                       AND d.status IN ('stored', 'failed_retryable')
                       AND d.inbox_fetched_at IS NULL
                       AND m.body IS NOT NULL
                       AND (d.lane = 'operator_priority' OR (?4 = 0 AND d.held_paused = 0))
                       AND d.held_dnd = 0
                       AND d.attempt_count >= 1
                       AND d.last_error IS NOT NULL
                       AND TRIM(d.last_error) != ''
                       AND m.expires_at > ?3
                       AND NOT EXISTS (
                           SELECT 1 FROM deliveries inflight
                           WHERE inflight.recipient_conv_id = d.recipient_conv_id
                             AND inflight.recipient_epoch = d.recipient_epoch
                             AND inflight.lane = d.lane
                             AND inflight.status IN ('attempting', 'claimed')
                       )
                     ORDER BY CASE WHEN d.lane = 'operator_priority' THEN 0 ELSE 1 END ASC,
                              d.created_at ASC
                     LIMIT 1",
                    params![conversation_id, live.epoch, now, i64::from(paused)],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, Option<String>>(3)?,
                            r.get::<_, String>(4)?,
                            r.get::<_, i64>(5)?,
                            r.get::<_, Option<String>>(6)?,
                            r.get::<_, String>(7)?,
                            r.get::<_, String>(8)?,
                            r.get::<_, i64>(9)?,
                        ))
                    },
                )
                .optional()?;
            let Some(cand) = row else {
                break;
            };
            if crate::m4_store::drop_if_stale_owed_reminder_tx(&tx, &cand.0, &cand.1, now)? {
                mut_dirty = true;
                continue;
            }
            chosen = Some(cand);
            break;
        }

        let Some((
            delivery_id,
            msg_id,
            short_id,
            sender_conv_id,
            sender_name,
            msg_type_raw,
            reply_to_short_id,
            body,
            last_error,
            attempts_raw,
        )) = chosen
        else {
            if mut_dirty {
                tx.commit()?;
            }
            return Ok(None);
        };

        let mut others_stmt = tx.prepare(
            "SELECT mem.name
             FROM deliveries d
             JOIN memberships mem
               ON mem.conversation_id = d.recipient_conv_id AND mem.epoch = d.recipient_epoch
             WHERE d.msg_id = ?1
               AND NOT (d.recipient_conv_id = ?2 AND d.recipient_epoch = ?3)
             ORDER BY mem.name ASC",
        )?;
        let other_recipients = others_stmt
            .query_map(params![msg_id, conversation_id, live.epoch], |r| r.get(0))?
            .collect::<Result<Vec<String>, _>>()?;
        drop(others_stmt);

        let msg_type = MessageType::try_from(u8::try_from(msg_type_raw).unwrap_or(1))
            .unwrap_or(MessageType::Fyi);
        let is_operator = sender_conv_id.is_none();
        let rendered_text = format_message_envelope(
            is_operator,
            &sender_name,
            &short_id,
            msg_type,
            reply_to_short_id.as_deref(),
            &other_recipients,
            &body,
            DEFAULT_INLINE_BODY_LIMIT,
        );
        let envelope_sha256 = sha256_hex(rendered_text.as_bytes());
        let attempt_id = format!("agyfb-{}", Uuid::now_v7().simple());
        let next_attempts = attempts_raw.saturating_add(1);

        tx.execute(
            "UPDATE deliveries
             SET status = 'attempting',
                 claim_owner = 'agy-preinv-fallback',
                 daemon_gen = ?1,
                 attempt_id = ?2,
                 attempt_count = ?3,
                 rendered_envelope_sha256 = ?4,
                 updated_at = ?5
             WHERE delivery_id = ?6",
            params![
                daemon_gen,
                attempt_id,
                next_attempts,
                envelope_sha256,
                now,
                delivery_id
            ],
        )?;
        // Mark the authenticated attachment as `working` atomically with `attempting` so the
        // background sweeper does not prematurely settle an active >90 s turn to `unknown` (`Opus #1`)!
        tx.execute(
            "UPDATE attachments
             SET state = 'working', updated_at = ?1
             WHERE attachment_id = ?2 AND attachment_gen = ?3 AND active = 1",
            params![now, expected_attachment_id, expected_attachment_gen],
        )?;
        append_delivery_event_tx(
            &tx,
            &delivery_id,
            "agy_fallback_attempting",
            "attempting",
            now,
        )?;
        tx.commit()?;

        let sender_label = if is_operator {
            "operator".to_string()
        } else {
            format!("@{sender_name}")
        };
        Ok(Some(callyard_protocol::PendingFallbackMailItem {
            delivery_id,
            attempt_id,
            short_id,
            sender_label,
            rendered_text,
            envelope_sha256,
            last_error,
            attempts: u32::try_from(next_attempts.max(1)).unwrap_or(1),
        }))
    }

    /// Confirms that a durably claimed `agy` `PreInvocation` fallback delivery finished its turn on
    /// `Stop`, transitioning `attempting -> accepted` while preserving the original live-push
    /// failure in `last_error` and unblocking subsequent mail (`O-H2`, `A-H1`).
    pub fn confirm_agy_fallback_delivery(
        &self,
        conversation_id: &str,
        delivery_id: &str,
        attempt_id: &str,
        now: i64,
    ) -> Result<DeliveryStatus, StoreError> {
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row = tx
            .query_row(
                "SELECT recipient_conv_id, status, attempt_id, COALESCE(last_error, '')
                 FROM deliveries WHERE delivery_id = ?1",
                [delivery_id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, Option<String>>(2)?,
                        r.get::<_, String>(3)?,
                    ))
                },
            )
            .optional()?
            .ok_or_else(|| StoreError::NotFound(format!("delivery `{delivery_id}` not found")))?;
        let (owner_conv, status_str, cur_attempt, orig_err) = row;
        if owner_conv != conversation_id {
            return Err(StoreError::Forbidden(
                "delivery does not belong to caller conversation".to_string(),
            ));
        }
        if cur_attempt.as_deref() != Some(attempt_id) {
            return Err(StoreError::Forbidden(
                "fallback confirm attempt_id does not match claimed attempt".to_string(),
            ));
        }
        let cur_status = parse_delivery_status(&status_str)?;
        // Fail closed (`Astra H3`): ONLY confirm an actively `attempting` fallback row — NEVER
        // promote an already-settled `unknown` row from a late/unrelated `Stop`!
        let next_status = match cur_status {
            DeliveryStatus::Attempting => DeliveryStatus::Accepted,
            DeliveryStatus::Accepted | DeliveryStatus::Replied => {
                tx.commit()?;
                return Ok(cur_status);
            }
            other => {
                return Err(StoreError::InvalidState(format!(
                    "cannot confirm fallback delivery in status `{}`",
                    other.display_label(HoldFlags::default())
                )));
            }
        };
        let corr = format!("agy-fallback-{attempt_id}");
        let annotated_err = if orig_err.contains("[surfaced via next-turn PreInvocation fallback]")
        {
            orig_err
        } else {
            format!("{orig_err} [surfaced via next-turn PreInvocation fallback]")
        };
        tx.execute(
            "UPDATE deliveries
             SET status = 'accepted',
                 native_corr_id = COALESCE(native_corr_id, ?1),
                 observed_at = COALESCE(observed_at, ?2),
                 observed_attempt_id = COALESCE(observed_attempt_id, ?3),
                 observed_native_corr_id = COALESCE(observed_native_corr_id, ?1),
                 last_error = ?4,
                 updated_at = ?2
             WHERE delivery_id = ?5",
            params![corr, now, attempt_id, annotated_err, delivery_id],
        )?;
        let _ = crate::m4_store::start_owed_reminder_clock_tx(&tx, delivery_id, now)?;
        append_delivery_event_tx(&tx, delivery_id, "agy_fallback_accepted", "accepted", now)?;
        tx.commit()?;
        Ok(next_status)
    }
}

/// Result of idempotent marker-scoped compaction recording (`Astra R5-H3`, `Astra R8-H1`, `Astra R8-H4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompactionMarkerOutcome {
    /// Original compaction epoch associated with this marker (or newly incremented epoch when `recorded == true`).
    pub compaction_epoch: i64,
    /// Current `guidance_delivered_epoch` of the active/offline membership.
    pub guidance_delivered_epoch: i64,
    /// Membership epoch that owns this compaction record.
    pub membership_epoch: i64,
    /// `true` iff this call actually incremented `compaction_epoch` for a brand-new marker.
    pub recorded: bool,
}

/// `(restore_guidance, compaction_epoch, guidance_delivered_epoch, membership_epoch, is_joined, latest_compaction_marker)`.
pub type GuidanceCheckWithMarker = (bool, i64, i64, i64, bool, Option<String>);

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct CompactionMarkerEntry {
    marker: String,
    epoch: i64,
    #[serde(default)]
    line_end_offset: Option<u64>,
    #[serde(default)]
    transcript_gen: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct LocalGuidanceWatermark {
    transcript_gen: String,
    offset: u64,
}

fn load_recent_compaction_markers_conn(
    conn: &rusqlite::Connection,
    mem_meta_key: &str,
    cur_epoch: i64,
) -> Result<Vec<CompactionMarkerEntry>, StoreError> {
    // Strictly membership-scoped (`Astra R13-M1`): NEVER fall back to a conversation-wide legacy
    // key across membership boundaries!
    let mut recent_markers = Vec::new();
    let stored_ring: Option<String> = conn
        .query_row(
            "SELECT value FROM meta WHERE key = ?1",
            [mem_meta_key],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(raw) = stored_ring {
        if let Ok(entries) = serde_json::from_str::<Vec<CompactionMarkerEntry>>(&raw) {
            recent_markers = entries;
        } else if let Ok(legacy_arr) = serde_json::from_str::<Vec<String>>(&raw) {
            for s in legacy_arr {
                recent_markers.push(CompactionMarkerEntry {
                    marker: s,
                    epoch: cur_epoch,
                    line_end_offset: None,
                    transcript_gen: None,
                });
            }
        } else if !raw.trim().is_empty() {
            recent_markers.push(CompactionMarkerEntry {
                marker: raw,
                epoch: cur_epoch,
                line_end_offset: None,
                transcript_gen: None,
            });
        }
    }
    Ok(recent_markers)
}

fn load_local_guidance_watermark_conn(
    conn: &rusqlite::Connection,
    conversation_id: &str,
    mem_epoch: i64,
) -> Result<Option<LocalGuidanceWatermark>, StoreError> {
    let key = format!("local_guidance_watermark:{conversation_id}:{mem_epoch}");
    let raw: Option<String> = conn
        .query_row("SELECT value FROM meta WHERE key = ?1", [&key], |r| {
            r.get(0)
        })
        .optional()?;
    Ok(raw
        .and_then(|s| serde_json::from_str::<LocalGuidanceWatermark>(&s).ok())
        .filter(|w| !w.transcript_gen.trim().is_empty() && w.offset > 0))
}

fn latest_compaction_marker_for_epoch_conn(
    conn: &rusqlite::Connection,
    conversation_id: &str,
    mem_epoch: i64,
    comp_epoch: i64,
) -> Result<Option<String>, StoreError> {
    if comp_epoch <= 0 || mem_epoch <= 0 {
        return Ok(None);
    }
    let mem_meta_key = format!("compaction_markers:{conversation_id}:{mem_epoch}");
    let markers = load_recent_compaction_markers_conn(conn, &mem_meta_key, comp_epoch)?;
    Ok(markers
        .into_iter()
        .rev()
        .find(|e| e.epoch == comp_epoch)
        .map(|e| e.marker))
}

impl Store {
    /// Idempotently records a compaction transition with an optional persistent deduplication
    /// marker (e.g., `OpenCode` compaction message ID/timestamp stored in `meta`) so
    /// restarting the harness process NEVER double-records a historical compaction (`O-M9`, `A-H3`).
    ///
    /// Preserves the ORIGINAL `compaction_epoch` associated with each marker inside a bounded
    /// 16-entry ring per `(conversation_id, membership_epoch)` so retrying an older marker `C1`
    /// after a newer `C2` committed returns `C1`'s original epoch (`1`, NOT `2`) and NEVER lets
    /// a delayed `C1` guidance ack suppress `C2`'s required guidance (`Astra R8-H1`, `Opus F3`).
    /// Prunes a persisted `local_guidance_watermark` for the conversation's active/offline
    /// membership whenever the adapter observes a different transcript generation or an in-place
    /// transcript shrink below the recorded watermark (`Astra R25 M-1`).
    pub fn prune_stale_local_guidance_watermark(
        &self,
        conversation_id: &str,
        transcript_gen: &str,
        transcript_size: u64,
    ) -> Result<bool, StoreError> {
        let clean_gen = transcript_gen.trim();
        if clean_gen.is_empty() {
            return Ok(false);
        }
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let cur_mem_epoch: Option<i64> = tx
            .query_row(
                "SELECT epoch FROM memberships
                 WHERE conversation_id = ?1 AND status IN ('active', 'offline')
                 ORDER BY epoch DESC LIMIT 1",
                [conversation_id],
                |r| r.get(0),
            )
            .optional()?;
        let Some(cur_mem_epoch) = cur_mem_epoch else {
            tx.commit()?;
            return Ok(false);
        };
        let stored_wm = load_local_guidance_watermark_conn(&tx, conversation_id, cur_mem_epoch)?;
        if let Some(wm) = stored_wm
            && (wm.transcript_gen != clean_gen || transcript_size < wm.offset)
        {
            let wm_key = format!("local_guidance_watermark:{conversation_id}:{cur_mem_epoch}");
            tx.execute("DELETE FROM meta WHERE key = ?1", [&wm_key])?;
            tx.commit()?;
            return Ok(true);
        }
        tx.commit()?;
        Ok(false)
    }

    pub fn record_compaction_with_marker(
        &self,
        conversation_id: &str,
        marker: Option<&str>,
    ) -> Result<CompactionMarkerOutcome, StoreError> {
        self.record_compaction_with_marker_and_offset(conversation_id, marker, None, None)
    }

    /// Variant of [`Self::record_compaction_with_marker`] that additionally reconciles a
    /// compaction's immutable JSONL `(line_end_offset, transcript_gen)` against any durably
    /// recorded transcript-bound local guidance watermark (`local_guidance_watermark`) for the
    /// exact `(conversation_id, membership_epoch, transcript_gen)`, preserving once-per-epoch
    /// guidance across process exits while rejecting replaced transcripts and preserving
    /// outstanding obligations under out-of-order registration (`Astra R12-H1`, `Astra R13-H2`,
    /// `Opus R13-L2`).
    pub fn record_compaction_with_marker_and_offset(
        &self,
        conversation_id: &str,
        marker: Option<&str>,
        line_end_offset: Option<u64>,
        transcript_gen: Option<&str>,
    ) -> Result<CompactionMarkerOutcome, StoreError> {
        self.record_compaction_with_marker_and_offset_and_size(
            conversation_id,
            marker,
            line_end_offset,
            transcript_gen,
            None,
        )
    }

    #[allow(clippy::too_many_lines)]
    pub fn record_compaction_with_marker_and_offset_and_size(
        &self,
        conversation_id: &str,
        marker: Option<&str>,
        line_end_offset: Option<u64>,
        transcript_gen: Option<&str>,
        transcript_size: Option<u64>,
    ) -> Result<CompactionMarkerOutcome, StoreError> {
        const MAX_RECENT_MARKERS: usize = 16;
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let clean_marker = marker.map(str::trim).filter(|s| !s.is_empty());
        let clean_gen = transcript_gen.map(str::trim).filter(|s| !s.is_empty());
        let clean_end_off = line_end_offset.filter(|&o| o > 0);

        let cur_row: Option<(i64, i64, i64)> = tx
            .query_row(
                "SELECT compaction_epoch, guidance_delivered_epoch, epoch FROM memberships
                 WHERE conversation_id = ?1 AND status IN ('active', 'offline')
                 ORDER BY epoch DESC LIMIT 1",
                [conversation_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((cur_epoch, mut cur_del_epoch, cur_mem_epoch)) = cur_row else {
            tx.commit()?;
            return Ok(CompactionMarkerOutcome {
                compaction_epoch: 0,
                guidance_delivered_epoch: 0,
                membership_epoch: 0,
                recorded: false,
            });
        };

        let mem_meta_key = format!("compaction_markers:{conversation_id}:{cur_mem_epoch}");
        let mut recent_markers =
            load_recent_compaction_markers_conn(&tx, &mem_meta_key, cur_epoch)?;
        let wm_key = format!("local_guidance_watermark:{conversation_id}:{cur_mem_epoch}");
        let mut stored_wm =
            load_local_guidance_watermark_conn(&tx, conversation_id, cur_mem_epoch)?;
        if let (Some(tgen), Some(wm)) = (clean_gen, stored_wm.as_ref())
            && (wm.transcript_gen != tgen || transcript_size.is_some_and(|sz| sz < wm.offset))
        {
            // Transcript replaced or shrunk in-place under same membership (`Astra R13-H2`,
            // `Opus R13-L2`, `Astra R23`): discard stale watermark so smaller offsets NEVER auto-ack!
            tx.execute("DELETE FROM meta WHERE key = ?1", [&wm_key])?;
            stored_wm = None;
        }
        let covered_by_wm = match (
            clean_end_off,
            clean_gen,
            transcript_size,
            stored_wm.as_ref(),
        ) {
            (Some(end_off), Some(tgen), Some(sz), Some(wm)) => {
                wm.transcript_gen == tgen
                    && sz >= wm.offset
                    && sz >= end_off
                    && wm.offset >= end_off
            }
            _ => false,
        };
        let all_epochs_covered = |from_excl: i64,
                                  to_incl: i64,
                                  entries: &[CompactionMarkerEntry],
                                  wm: Option<&LocalGuidanceWatermark>|
         -> bool {
            let Some(w) = wm else {
                return false;
            };
            if to_incl <= from_excl {
                return true;
            }
            ((from_excl + 1)..=to_incl).all(|ep| {
                entries.iter().any(|e| {
                    e.epoch == ep
                        && e.transcript_gen.as_deref() == Some(w.transcript_gen.as_str())
                        && e.line_end_offset.is_some_and(|o| o > 0 && o <= w.offset)
                })
            })
        };

        if let Some(m) = clean_marker
            && let Some(hit_idx) = recent_markers
                .iter()
                .position(|existing| existing.marker == m)
        {
            let mut mutated_ring = false;
            if recent_markers[hit_idx].line_end_offset.is_none() && clean_end_off.is_some() {
                recent_markers[hit_idx].line_end_offset = clean_end_off;
                mutated_ring = true;
            }
            if recent_markers[hit_idx].transcript_gen.is_none() && clean_gen.is_some() {
                recent_markers[hit_idx].transcript_gen = clean_gen.map(ToString::to_string);
                mutated_ring = true;
            }
            if mutated_ring {
                let encoded = serde_json::to_string(&recent_markers)?;
                tx.execute(
                    "INSERT INTO meta (key, value) VALUES (?1, ?2)
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    params![mem_meta_key, encoded],
                )?;
            }
            let orig_ep = recent_markers[hit_idx].epoch;
            if covered_by_wm
                && orig_ep > cur_del_epoch
                && all_epochs_covered(cur_del_epoch, orig_ep, &recent_markers, stored_wm.as_ref())
            {
                tx.execute(
                    "UPDATE memberships
                     SET guidance_delivered_epoch = MAX(guidance_delivered_epoch, ?1)
                     WHERE conversation_id = ?2 AND epoch = ?3 AND status IN ('active', 'offline')",
                    params![orig_ep, conversation_id, cur_mem_epoch],
                )?;
                cur_del_epoch = orig_ep;
            }
            tx.commit()?;
            return Ok(CompactionMarkerOutcome {
                compaction_epoch: orig_ep,
                guidance_delivered_epoch: cur_del_epoch,
                membership_epoch: cur_mem_epoch,
                recorded: false,
            });
        }

        // Out-of-order registration guard (`Astra R13-H2`): when a previously unseen historical
        // compaction ALREADY covered by `stored_wm` arrives while a newer uncovered compaction
        // obligation (`cur_epoch > cur_del_epoch`) is outstanding, record it at `cur_del_epoch`
        // (already covered) without bumping `compaction_epoch`, advancing `guidance_delivered_epoch`,
        // or clobbering the outstanding compaction's marker!
        if covered_by_wm && cur_epoch > cur_del_epoch {
            if let Some(m) = clean_marker {
                recent_markers.push(CompactionMarkerEntry {
                    marker: m.to_string(),
                    epoch: cur_del_epoch,
                    line_end_offset: clean_end_off,
                    transcript_gen: clean_gen.map(ToString::to_string),
                });
                if recent_markers.len() > MAX_RECENT_MARKERS {
                    let drop_n = recent_markers.len() - MAX_RECENT_MARKERS;
                    recent_markers.drain(..drop_n);
                }
                let encoded = serde_json::to_string(&recent_markers)?;
                tx.execute(
                    "INSERT INTO meta (key, value) VALUES (?1, ?2)
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    params![mem_meta_key, encoded],
                )?;
            }
            tx.commit()?;
            return Ok(CompactionMarkerOutcome {
                compaction_epoch: cur_del_epoch,
                guidance_delivered_epoch: cur_del_epoch,
                membership_epoch: cur_mem_epoch,
                recorded: false,
            });
        }

        let updated = tx.execute(
            "UPDATE memberships
             SET compaction_epoch = compaction_epoch + 1
             WHERE conversation_id = ?1 AND epoch = ?2 AND status IN ('active', 'offline')",
            params![conversation_id, cur_mem_epoch],
        )?;
        let (next_epoch, mut next_del_epoch, mem_epoch): (i64, i64, i64) = if updated > 0 {
            tx.query_row(
                "SELECT compaction_epoch, guidance_delivered_epoch, epoch FROM memberships
                 WHERE conversation_id = ?1 AND epoch = ?2",
                params![conversation_id, cur_mem_epoch],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?
            .unwrap_or((0, 0, 0))
        } else {
            (0, 0, 0)
        };
        // Persist compaction marker + its EXACT assigned epoch strictly inside this membership's
        // scoped ring (`Astra R13-M1`)!
        if updated > 0
            && let Some(m) = clean_marker
        {
            recent_markers.push(CompactionMarkerEntry {
                marker: m.to_string(),
                epoch: next_epoch,
                line_end_offset: clean_end_off,
                transcript_gen: clean_gen.map(ToString::to_string),
            });
            if recent_markers.len() > MAX_RECENT_MARKERS {
                let drop_n = recent_markers.len() - MAX_RECENT_MARKERS;
                recent_markers.drain(..drop_n);
            }
            let encoded = serde_json::to_string(&recent_markers)?;
            tx.execute(
                "INSERT INTO meta (key, value) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![mem_meta_key, encoded],
            )?;
        }
        if updated > 0
            && covered_by_wm
            && next_epoch > next_del_epoch
            && ((clean_marker.is_none() && cur_epoch == cur_del_epoch)
                || all_epochs_covered(
                    next_del_epoch,
                    next_epoch,
                    &recent_markers,
                    stored_wm.as_ref(),
                ))
        {
            tx.execute(
                "UPDATE memberships
                 SET guidance_delivered_epoch = MAX(guidance_delivered_epoch, ?1)
                 WHERE conversation_id = ?2 AND epoch = ?3 AND status IN ('active', 'offline')",
                params![next_epoch, conversation_id, cur_mem_epoch],
            )?;
            next_del_epoch = next_epoch;
        }
        tx.commit()?;
        Ok(CompactionMarkerOutcome {
            compaction_epoch: next_epoch,
            guidance_delivered_epoch: next_del_epoch,
            membership_epoch: mem_epoch,
            recorded: updated > 0,
        })
    }

    /// Atomically verifies PID ancestry + command hash and consumes a single-use call ticket (`ADR-0009`, `H6`, `M17`).
    ///
    /// - Checks `pid_authorized(att.root_pid)` BEFORE mutating `consumed`, so an unauthorized
    ///   process can NEVER burn a legitimate caller's ticket (`M17`).
    /// - Returns [`TicketConsumeResult::Fresh`] strictly once on first valid consumption.
    /// - Returns [`TicketConsumeResult::AlreadyConsumed`] when an already-consumed ticket is
    ///   re-presented with the exact same `command_sha256` by an authorized PID before expiry,
    ///   allowing the broker to serve a read-only cached `idempotency_ops` replay for `op_id` (`H6`)
    ///   while rejecting any fresh/missing `op_id`.
    pub fn consume_call_ticket<F>(
        &self,
        ticket: &str,
        command_sha256: &str,
        now: i64,
        pid_authorized: F,
    ) -> Result<TicketConsumeResult, StoreError>
    where
        F: FnOnce(u32) -> bool,
    {
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let ticket_hash = sha256_hex(ticket.as_bytes());

        let row: Option<(String, i64, i64, String)> = tx
            .query_row(
                "SELECT attachment_id, consumed, expires_at, command_sha256
                 FROM call_tickets WHERE ticket_hash = ?1",
                [&ticket_hash],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;

        let Some((attachment_id, consumed, expires_at, expected_hash)) = row else {
            return Err(StoreError::InvalidOrReplayedTicket);
        };

        let att =
            load_attachment_by_id(&tx, &attachment_id)?.ok_or(StoreError::StaleAttachment {
                attachment_id: attachment_id.clone(),
            })?;
        if !att.active {
            return Err(StoreError::StaleAttachment { attachment_id });
        }

        // Verify caller PID BEFORE consuming so wrong-PID callers cannot burn the ticket (`M17`).
        if !pid_authorized(att.root_pid) {
            return Err(StoreError::PeerPidMismatch {
                root_pid: att.root_pid,
            });
        }

        if expires_at <= now {
            return Err(StoreError::InvalidOrReplayedTicket);
        }

        if expected_hash != command_sha256 {
            return Err(StoreError::CommandHashMismatch);
        }

        if consumed != 0 {
            tx.commit()?;
            return Ok(TicketConsumeResult::AlreadyConsumed(att));
        }

        let rows = tx.execute(
            "UPDATE call_tickets
             SET consumed = 1, consumed_at = ?1
             WHERE ticket_hash = ?2
               AND command_sha256 = ?3
               AND consumed = 0
               AND expires_at > ?1",
            params![now, ticket_hash, command_sha256],
        )?;
        if rows != 1 {
            return Err(StoreError::InvalidOrReplayedTicket);
        }

        tx.commit()?;
        Ok(TicketConsumeResult::Fresh(att))
    }

    // -----------------------------------------------------------------------
    // Memberships (`joinas`, `leave`, `list`, compaction guidance)
    // -----------------------------------------------------------------------

    /// Joins a conversation under `name` (creating a new monotonic `membership_epoch`).
    pub fn join_conversation(
        &self,
        conversation_id: &str,
        name: &str,
        description: &str,
        reclaim: bool,
        now: i64,
    ) -> Result<MembershipRecord, StoreError> {
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let rec = join_conversation_tx(&tx, conversation_id, name, description, reclaim, now)?;
        tx.commit()?;
        Ok(rec)
    }

    /// Transactional join helper returning full join/reclaim/event metadata (`M2b-02`, `M2b-03`).
    pub fn join_conversation_with_events_tx(
        tx: &Transaction<'_>,
        conversation_id: &str,
        name: Option<&str>,
        description: &str,
        reclaim: bool,
        max_pending_per_recipient: usize,
        now: i64,
    ) -> Result<JoinedOutcome, StoreError> {
        join_conversation_with_events_tx(
            tx,
            conversation_id,
            name,
            description,
            reclaim,
            max_pending_per_recipient,
            now,
        )
    }

    /// Transactional join helper for idempotent broker calls.
    pub fn join_conversation_tx(
        tx: &Transaction<'_>,
        conversation_id: &str,
        name: &str,
        description: &str,
        reclaim: bool,
        now: i64,
    ) -> Result<MembershipRecord, StoreError> {
        join_conversation_with_events_tx(
            tx,
            conversation_id,
            Some(name),
            description,
            reclaim,
            RateLimitPolicy::default().max_pending_per_recipient,
            now,
        )
        .map(|o| o.membership)
    }

    /// Atomically renames a live membership while preserving `(conversation_id, epoch)`.
    pub fn rename_membership_tx(
        tx: &Transaction<'_>,
        conversation_id: &str,
        new_name: &str,
        now: i64,
    ) -> Result<(String, MembershipRecord), StoreError> {
        let rec = get_live_membership_conn(tx, conversation_id)?.ok_or_else(|| {
            StoreError::NotFound(format!(
                "conversation `{conversation_id}` is not currently joined"
            ))
        })?;
        let old_name = rec.name.clone();
        if old_name == new_name {
            return Ok((old_name, rec));
        }
        callyard_protocol::validate_member_name(new_name)
            .map_err(|e| StoreError::InvalidState(e.to_string()))?;
        let clash: bool = tx.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM memberships
                WHERE name = ?1 AND status IN ('active', 'offline')
                  AND NOT (conversation_id = ?2 AND epoch = ?3)
            )",
            params![new_name, conversation_id, rec.epoch],
            |r| r.get(0),
        )?;
        if clash || crate::m45a_store::group_name_exists_tx(tx, new_name)? {
            return Err(StoreError::NameConflict {
                name: new_name.to_string(),
            });
        }
        tx.execute(
            "UPDATE memberships SET name = ?1 WHERE conversation_id = ?2 AND epoch = ?3",
            params![new_name, conversation_id, rec.epoch],
        )?;
        let _ = tx.execute(
            "UPDATE conversations SET updated_at = ?1 WHERE conversation_id = ?2",
            params![now, conversation_id],
        );
        Ok((
            old_name,
            MembershipRecord {
                name: new_name.to_string(),
                ..rec
            },
        ))
    }

    /// Atomically updates a live membership's description while preserving `(conversation_id, epoch)`.
    pub fn describe_membership_tx(
        tx: &Transaction<'_>,
        conversation_id: &str,
        description: &str,
        now: i64,
    ) -> Result<MembershipRecord, StoreError> {
        let rec = get_live_membership_conn(tx, conversation_id)?.ok_or_else(|| {
            StoreError::NotFound(format!(
                "conversation `{conversation_id}` is not currently joined"
            ))
        })?;
        let clean = sanitize_join_description(description);
        tx.execute(
            "UPDATE memberships SET description = ?1 WHERE conversation_id = ?2 AND epoch = ?3",
            params![clean, conversation_id, rec.epoch],
        )?;
        let _ = tx.execute(
            "UPDATE conversations SET updated_at = ?1 WHERE conversation_id = ?2",
            params![now, conversation_id],
        );
        Ok(MembershipRecord {
            description: clean,
            ..rec
        })
    }

    /// Subscribes a live membership `(conversation_id, epoch)` to `event_kind` (`"join"` in `M2b`).
    pub fn subscribe_tx(
        tx: &Transaction<'_>,
        conversation_id: &str,
        event_kind: &str,
        now: i64,
    ) -> Result<(MembershipRecord, bool), StoreError> {
        if event_kind != "join" {
            return Err(StoreError::InvalidState(format!(
                "unsupported registry event kind `{event_kind}` (supported: `join`)"
            )));
        }
        let rec = get_live_membership_conn(tx, conversation_id)?.ok_or_else(|| {
            StoreError::NotFound(format!(
                "conversation `{conversation_id}` is not currently joined"
            ))
        })?;
        let inserted = tx.execute(
            "INSERT OR IGNORE INTO subscriptions
                (conversation_id, membership_epoch, event_kind, created_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![conversation_id, rec.epoch, event_kind, now],
        )?;
        Ok((rec, inserted == 0))
    }

    /// Unsubscribes a live membership from `event_kind`.
    pub fn unsubscribe_tx(
        tx: &Transaction<'_>,
        conversation_id: &str,
        event_kind: &str,
    ) -> Result<(MembershipRecord, bool), StoreError> {
        if event_kind != "join" {
            return Err(StoreError::InvalidState(format!(
                "unsupported registry event kind `{event_kind}` (supported: `join`)"
            )));
        }
        let rec = get_live_membership_conn(tx, conversation_id)?.ok_or_else(|| {
            StoreError::NotFound(format!(
                "conversation `{conversation_id}` is not currently joined"
            ))
        })?;
        let deleted = tx.execute(
            "DELETE FROM subscriptions
             WHERE conversation_id = ?1 AND membership_epoch = ?2 AND event_kind = ?3",
            params![conversation_id, rec.epoch, event_kind],
        )?;
        Ok((rec, deleted > 0))
    }

    /// Lists active subscription event kinds for a conversation epoch.
    pub fn list_subscriptions(
        &self,
        conversation_id: &str,
        epoch: i64,
    ) -> Result<Vec<String>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT event_kind FROM subscriptions
             WHERE conversation_id = ?1 AND membership_epoch = ?2
             ORDER BY event_kind ASC",
        )?;
        let kinds = stmt
            .query_map(params![conversation_id, epoch], |r| r.get(0))?
            .collect::<Result<Vec<String>, _>>()?;
        Ok(kinds)
    }

    /// Atomically pauses yard peer/event delivery (`M2b-04`, called strictly under global pause barrier).
    pub fn pause_yard_tx(
        tx: &Transaction<'_>,
        reason: Option<&str>,
        now: i64,
    ) -> Result<PauseOutcome, StoreError> {
        tx.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES ('paused', '1')",
            [],
        )?;
        let clean_reason = reason.map(sanitize_inline_text).unwrap_or_default();
        tx.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES ('paused_reason', ?1)",
            [&clean_reason],
        )?;
        let next_epoch: i64 = tx
            .query_row(
                "SELECT value FROM meta WHERE key = 'pause_epoch'",
                [],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .and_then(|s| s.parse().ok())
            .unwrap_or(0)
            + 1;
        tx.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES ('pause_epoch', ?1)",
            [next_epoch.to_string()],
        )?;

        // Hold all pre-attempting peer deliveries orthogonally (including `claimed` rows not yet
        // past the dispatch barrier) without touching `held_dnd` or `operator_priority` (Type-5) notices!
        let held_count = tx.execute(
            "UPDATE deliveries
             SET held_paused = 1, updated_at = ?1
             WHERE lane = 'peer'
               AND status IN ('stored', 'claimed', 'failed_retryable')
               AND held_paused = 0",
            [now],
        )?;

        let mut stmt = tx.prepare(
            "SELECT delivery_id FROM deliveries
             WHERE lane = 'peer' AND status = 'attempting'
             ORDER BY created_at ASC, recipient_seq ASC",
        )?;
        let in_flight_delivery_ids = stmt
            .query_map([], |r| r.get(0))?
            .collect::<Result<Vec<String>, _>>()?;
        drop(stmt);

        Ok(PauseOutcome {
            held_count,
            in_flight_delivery_ids,
        })
    }

    /// Atomically resumes paused yard delivery, rechecking TTL & membership and honoring
    /// orthogonal `HoldFlags` (`paused` vs `dnd`, `ADR-0004`, `M2b-04`).
    #[allow(clippy::too_many_lines)]
    pub fn resume_yard_tx(
        tx: &Transaction<'_>,
        drop_held: bool,
        include_dnd: bool,
        now: i64,
    ) -> Result<ResumeOutcome, StoreError> {
        tx.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES ('paused', '0')",
            [],
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES ('paused_reason', '')",
            [],
        )?;

        // 0. Normalize expired timed DND (`dnd_until <= now`) INSIDE this transaction BEFORE
        //    applying the pause/DND hold matrix so expired DND never preserves mail during
        //    `resume --drop-held` (`Add-H1`), preserving any TTL expirations performed during
        //    DND normalization in `ResumeOutcome.expired_count`.
        let dnd_expired_count: usize = crate::m4_store::normalize_expired_dnd_tx(tx, now)?
            .iter()
            .map(|o| o.expired_count)
            .sum();

        // 1. Expire any held deliveries (including `claimed` rows marked held during pause, `M9`)
        //    whose parent message TTL has elapsed.
        let expired_count = tx.execute(
            "UPDATE deliveries
             SET status = 'expired', held_paused = 0, held_dnd = 0, claim_owner = NULL,
                 daemon_gen = NULL, expected_attachment_gen = NULL, updated_at = ?1
             WHERE lane = 'peer'
               AND status IN ('stored', 'claimed', 'failed_retryable')
               AND (held_paused = 1 OR (?2 = 1 AND held_dnd = 1))
               AND EXISTS (
                   SELECT 1 FROM messages m
                   WHERE m.msg_id = deliveries.msg_id AND m.expires_at <= ?1
               )",
            params![now, i64::from(drop_held && include_dnd)],
        )?;

        // 2. Drop any held deliveries whose recipient membership is no longer live.
        let departed_dropped = tx.execute(
            "UPDATE deliveries
             SET status = 'dropped', held_paused = 0, held_dnd = 0, claim_owner = NULL,
                 daemon_gen = NULL, expected_attachment_gen = NULL, updated_at = ?1
             WHERE lane = 'peer'
               AND status IN ('stored', 'claimed', 'failed_retryable')
               AND (held_paused = 1 OR (?2 = 1 AND held_dnd = 1))
               AND NOT EXISTS (
                   SELECT 1 FROM memberships mem
                   WHERE mem.conversation_id = deliveries.recipient_conv_id
                     AND mem.epoch = deliveries.recipient_epoch
                     AND mem.status IN ('active', 'offline')
               )",
            params![now, i64::from(drop_held && include_dnd)],
        )?;

        let (released_count, dropped_count, dnd_preserved_count) = if drop_held {
            let dropped = if include_dnd {
                tx.execute(
                    "UPDATE deliveries
                     SET status = 'dropped', held_paused = 0, held_dnd = 0, claim_owner = NULL,
                         daemon_gen = NULL, expected_attachment_gen = NULL, updated_at = ?1
                     WHERE lane = 'peer'
                       AND status IN ('stored', 'claimed', 'failed_retryable')
                       AND (held_paused = 1 OR held_dnd = 1)",
                    [now],
                )?
            } else {
                // Drop ONLY `paused && !dnd`; clear `held_paused` on `paused && dnd` while preserving `held_dnd = 1`!
                let d = tx.execute(
                    "UPDATE deliveries
                     SET status = 'dropped', held_paused = 0, claim_owner = NULL,
                         daemon_gen = NULL, expected_attachment_gen = NULL, updated_at = ?1
                     WHERE lane = 'peer'
                       AND status IN ('stored', 'claimed', 'failed_retryable')
                       AND held_paused = 1
                       AND held_dnd = 0",
                    [now],
                )?;
                let preserved = tx.execute(
                    "UPDATE deliveries
                     SET held_paused = 0, updated_at = ?1
                     WHERE lane = 'peer'
                       AND status IN ('stored', 'claimed', 'failed_retryable')
                       AND held_paused = 1
                       AND held_dnd = 1",
                    [now],
                )?;
                let _ = crate::m4_store::sync_closed_request_obligations_tx(tx, now)?;
                return Ok(ResumeOutcome {
                    released_count: 0,
                    dropped_count: departed_dropped + d,
                    expired_count: dnd_expired_count + expired_count,
                    dnd_preserved_count: preserved,
                });
            };
            (0usize, departed_dropped + dropped, 0usize)
        } else {
            let released = tx.execute(
                "UPDATE deliveries
                 SET held_paused = 0, updated_at = ?1
                 WHERE lane = 'peer'
                   AND status IN ('stored', 'claimed', 'failed_retryable')
                   AND held_paused = 1
                   AND held_dnd = 0",
                [now],
            )?;
            let preserved = tx.execute(
                "UPDATE deliveries
                 SET held_paused = 0, updated_at = ?1
                 WHERE lane = 'peer'
                   AND status IN ('stored', 'claimed', 'failed_retryable')
                   AND held_paused = 1
                   AND held_dnd = 1",
                [now],
            )?;
            (released, departed_dropped, preserved)
        };

        let _ = crate::m4_store::sync_closed_request_obligations_tx(tx, now)?;

        Ok(ResumeOutcome {
            released_count,
            dropped_count,
            expired_count: dnd_expired_count + expired_count,
            dnd_preserved_count,
        })
    }

    /// Marks offline memberships absent for >= 30 days as `'gone'`, freeing their handle name
    /// while preserving message history and preventing a returning session from reclaiming the name
    /// or displacing a new owner (`SPEC.md` L117, `M2b-02`).
    pub fn sweep_gone_members(&self, now: i64) -> Result<usize, StoreError> {
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let cutoff = now.saturating_sub(DEFAULT_GONE_AFTER_DAYS.saturating_mul(86_400));

        let mut stmt = tx.prepare(
            "SELECT m.conversation_id, m.epoch
             FROM memberships m
             JOIN conversations c ON c.conversation_id = m.conversation_id
             WHERE m.status = 'offline'
               AND NOT EXISTS (
                   SELECT 1 FROM attachments a
                   WHERE a.conversation_id = m.conversation_id AND a.active = 1
               )
               AND COALESCE(
                   (SELECT MAX(a2.updated_at) FROM attachments a2 WHERE a2.conversation_id = m.conversation_id),
                   c.updated_at,
                   m.joined_at
               ) <= ?1",
        )?;
        let stale: Vec<(String, i64)> = stmt
            .query_map([cutoff], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<Result<Vec<_>, _>>()?;
        drop(stmt);

        let mut count = 0usize;
        for (cid, epoch) in &stale {
            count += tx.execute(
                "UPDATE memberships SET status = 'gone', left_at = COALESCE(left_at, ?1)
                 WHERE conversation_id = ?2 AND epoch = ?3 AND status = 'offline'",
                params![now, cid, epoch],
            )?;
            tx.execute(
                "DELETE FROM subscriptions WHERE conversation_id = ?1 AND membership_epoch = ?2",
                params![cid, epoch],
            )?;
            let affected_gid: Option<String> = tx
                .query_row(
                    "SELECT group_id FROM group_members
                     WHERE conversation_id = ?1 AND membership_epoch = ?2 LIMIT 1",
                    params![cid, epoch],
                    |r| r.get(0),
                )
                .optional()?;
            tx.execute(
                "DELETE FROM group_members WHERE conversation_id = ?1 AND membership_epoch = ?2",
                params![cid, epoch],
            )?;
            if let Some(gid) = affected_gid {
                tx.execute(
                    "UPDATE groups SET revision = revision + 1, updated_at = ?1 WHERE group_id = ?2",
                    params![now, gid],
                )?;
            }
            // Close open obligations for 30-day-gone recipients so old bodies aren't pinned forever (`Low #2`).
            tx.execute(
                "UPDATE request_obligations
                 SET state = 'closed_unreplied',
                     closed_reason = COALESCE(closed_reason, 'member_gone'),
                     reminder_due_at = NULL,
                     updated_at = ?1
                 WHERE recipient_conv_id = ?2 AND recipient_epoch = ?3 AND state = 'open'",
                params![now, cid, epoch],
            )?;
        }
        tx.commit()?;
        Ok(count)
    }

    /// Leaves an active/offline membership for `conversation_id`, marking status `'left'`
    /// and dropping any undelivered `stored` / `failed_retryable` deliveries for that epoch.
    pub fn leave_conversation(
        &self,
        conversation_id: &str,
        now: i64,
    ) -> Result<MembershipRecord, StoreError> {
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let rec = leave_conversation_tx(&tx, conversation_id, now)?;
        tx.commit()?;
        Ok(rec)
    }

    /// Transactional leave helper for idempotent broker calls.
    pub fn leave_conversation_tx(
        tx: &Transaction<'_>,
        conversation_id: &str,
        now: i64,
    ) -> Result<MembershipRecord, StoreError> {
        leave_conversation_tx(tx, conversation_id, now)
    }

    /// Returns the active/offline membership for a conversation if joined.
    pub fn get_live_membership(
        &self,
        conversation_id: &str,
    ) -> Result<Option<MembershipRecord>, StoreError> {
        let conn = self.lock()?;
        get_live_membership_conn(&conn, conversation_id)
    }

    /// Returns the highest membership epoch ever assigned to `conversation_id` (`0` if never joined),
    /// so OOB confirmation bindings detect any intervening join/leave cycle even when the session
    /// is currently unjoined (`ADR-0004`, `M2b-01`).
    pub fn latest_membership_epoch(&self, conversation_id: &str) -> Result<i64, StoreError> {
        let conn = self.lock()?;
        let max_epoch: i64 = conn.query_row(
            "SELECT COALESCE(MAX(epoch), 0) FROM memberships WHERE conversation_id = ?1",
            [conversation_id],
            |r| r.get(0),
        )?;
        Ok(max_epoch)
    }

    /// Looks up a live (`active` or `offline`) member by handle name.
    pub fn get_live_membership_by_name(
        &self,
        name: &str,
    ) -> Result<Option<MembershipRecord>, StoreError> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT conversation_id, epoch, name, description, status, dnd_until,
                    compaction_epoch, guidance_delivered_epoch
             FROM memberships
             WHERE name = ?1 AND status IN ('active', 'offline')
             ORDER BY epoch DESC LIMIT 1",
            [name],
            row_to_membership,
        )
        .optional()
        .map_err(StoreError::from)
    }

    /// Lists all active and offline members with full `SPEC.md` directory fields & isolation classification.
    pub fn list_members(&self) -> Result<Vec<MemberSummary>, StoreError> {
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Deferred)?;
        Self::list_members_tx(&tx, false)
    }

    /// Builds an operator-only [`callyard_protocol::FocusedWindowHint`] for `WatchSnapshot`
    /// member rows without ever trusting registration-supplied `app_pid` or `bundle_id` (`H1`).
    /// Only kernel-verified `root_pid`, daemon-enriched `tmux_client_pid` (when `host_kind ==
    /// "tmux"`), and window-disambiguation metadata (`window_id`, `title`) are emitted.
    fn build_member_host_window_hint(
        root_pid_raw: i64,
        host_kind: &str,
        os_meta_raw: &str,
    ) -> Option<callyard_protocol::FocusedWindowHint> {
        let meta: serde_json::Value = serde_json::from_str(os_meta_raw).unwrap_or_default();
        let window_id = meta
            .get("window_id")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let title = meta
            .get("title")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let root_pid = u32::try_from(root_pid_raw).ok().filter(|&p| p > 0);
        let tmux_client_pid = if host_kind == "tmux" {
            meta.get("tmux_client_pid")
                .and_then(serde_json::Value::as_u64)
                .and_then(|p| u32::try_from(p).ok())
                .filter(|&p| p > 0)
        } else {
            None
        };
        if window_id.is_some() || title.is_some() || root_pid.is_some() || tmux_client_pid.is_some()
        {
            Some(callyard_protocol::FocusedWindowHint {
                bundle_id: None,
                app_pid: None,
                window_id,
                title,
                root_pid,
                tmux_client_pid,
            })
        } else {
            None
        }
    }

    /// Lists all active and offline members inside an existing SQLite transaction (`M4`).
    /// `include_host_hints` MUST be `true` ONLY for operator-authenticated `WatchSnapshot`
    /// queries (never for peer `list`/`find` calls) so GUI window titles and host PIDs are never
    /// disclosed to joined agent sessions.
    pub(crate) fn list_members_tx(
        tx: &Transaction<'_>,
        include_host_hints: bool,
    ) -> Result<Vec<MemberSummary>, StoreError> {
        let machine_id: String = tx
            .query_row("SELECT value FROM meta WHERE key = 'machine_id'", [], |r| {
                r.get(0)
            })
            .optional()?
            .unwrap_or_default();
        let mut stmt = tx.prepare(
            "SELECT m.name, m.description, m.status, c.harness,
                    COALESCE(a.harness_version, 'unknown'),
                    COALESCE(a.sandbox_mode, 'default'),
                    COALESCE(a.permission_mode, 'default'),
                    c.conversation_id, c.native_id, m.epoch,
                    COALESCE(a.attachment_gen, 0), c.cwd,
                    c.model, c.git_branch,
                    COALESCE(a.state, CASE WHEN m.status = 'offline' THEN 'offline' ELSE 'idle' END),
                    m.joined_at,
                    COALESCE(a.updated_at, c.updated_at, m.joined_at),
                    m.dnd_until,
                    m.urgent_allowed,
                    COALESCE(gm.display_order, m.display_order) AS effective_display_order,
                    gm.group_id,
                    COALESCE(a.root_pid, 0),
                    COALESCE(a.host_kind, 'plain'),
                    COALESCE(a.os_window_meta_json, '{}')
             FROM memberships m
             JOIN conversations c ON c.conversation_id = m.conversation_id
             LEFT JOIN attachments a ON a.conversation_id = m.conversation_id AND a.active = 1
             LEFT JOIN group_members gm
               ON gm.conversation_id = m.conversation_id AND gm.membership_epoch = m.epoch
             WHERE m.status IN ('active', 'offline')
             ORDER BY effective_display_order ASC, m.name ASC",
        )?;
        let rows = stmt
            .query_map([], |r| {
                let harness: String = r.get(3)?;
                let sandbox_mode: String = r.get(5)?;
                let permission_mode: String = r.get(6)?;
                let isolation: IsolationBoundary =
                    classify_isolation(&harness, &sandbox_mode, &permission_mode);
                let root_pid_raw: i64 = r.get(21)?;
                let host_kind: String = r.get(22)?;
                let os_meta_raw: String = r.get(23)?;
                let host_window_hint = if include_host_hints {
                    Self::build_member_host_window_hint(root_pid_raw, &host_kind, &os_meta_raw)
                } else {
                    None
                };
                Ok(MemberSummary {
                    name: r.get(0)?,
                    description: r.get(1)?,
                    status: r.get(2)?,
                    harness,
                    harness_version: r.get(4)?,
                    sandbox_mode,
                    permission_mode,
                    isolation,
                    conversation_id: r.get(7)?,
                    native_session_id: r.get(8)?,
                    membership_epoch: r.get(9)?,
                    attachment_gen: r.get(10)?,
                    cwd: r.get(11)?,
                    machine_id: machine_id.clone(),
                    model: r.get(12)?,
                    git_branch: r.get(13)?,
                    attachment_state: r.get(14)?,
                    joined_at: r.get(15)?,
                    last_seen_at: r.get(16)?,
                    dnd_until: r.get(17)?,
                    urgent_allowed: r.get::<_, i64>(18)? != 0,
                    display_order: r.get(19)?,
                    group_id: r.get(20)?,
                    host_window_hint,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Searches members per `SPEC.md` L106 (`find`/`whois`):
    /// - Exact case-insensitive name match returns ONLY that sole member.
    /// - Otherwise wildcard/substring matches on name and description (handling literal `*`),
    ///   with name matches ranked before description-only matches.
    pub fn find_members(&self, term: &str) -> Result<Vec<MemberSummary>, StoreError> {
        let trimmed = term.trim();
        let all = self.list_members()?;
        if trimmed.is_empty() {
            return Ok(all);
        }
        let exact_target = trimmed.strip_prefix('@').unwrap_or(trimmed);
        if !exact_target.contains('*')
            && !exact_target.contains('?')
            && let Some(exact) = all
                .iter()
                .find(|m| m.name.eq_ignore_ascii_case(exact_target))
        {
            return Ok(vec![exact.clone()]);
        }

        let pat = trimmed.strip_prefix('@').unwrap_or(trimmed);
        let mut name_matches = Vec::new();
        let mut desc_matches = Vec::new();
        for m in all {
            if wildcard_matches(pat, &m.name) {
                name_matches.push(m);
            } else if wildcard_matches(pat, &m.description) {
                desc_matches.push(m);
            }
        }
        name_matches.extend(desc_matches);
        Ok(name_matches)
    }

    /// Increments `compaction_epoch` for a joined conversation (`ADR-0009`).
    /// Records a compaction transition and returns `(compaction_epoch, membership_epoch)` so
    /// callers can bind post-compaction guidance acknowledgments to the exact originating
    /// membership (`Astra R5-H3`).
    pub fn record_compaction_with_membership(
        &self,
        conversation_id: &str,
    ) -> Result<(i64, i64), StoreError> {
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let updated = tx.execute(
            "UPDATE memberships
             SET compaction_epoch = compaction_epoch + 1
             WHERE conversation_id = ?1 AND status IN ('active', 'offline')",
            [conversation_id],
        )?;
        if updated == 0 {
            return Err(StoreError::NotFound(format!(
                "conversation `{conversation_id}` is not joined"
            )));
        }
        let (epoch, mem_epoch): (i64, i64) = tx.query_row(
            "SELECT compaction_epoch, epoch FROM memberships
             WHERE conversation_id = ?1 AND status IN ('active', 'offline')
             ORDER BY epoch DESC LIMIT 1",
            [conversation_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        tx.commit()?;
        Ok((epoch, mem_epoch))
    }

    pub fn record_compaction(&self, conversation_id: &str) -> Result<i64, StoreError> {
        self.record_compaction_with_membership(conversation_id)
            .map(|(epoch, _)| epoch)
    }

    /// Checks whether post-compaction guidance must be restored before the next mail (`ADR-0009`).
    pub fn check_guidance(&self, conversation_id: &str) -> Result<(bool, i64, i64), StoreError> {
        let (restore, comp, delivered, _, _) =
            self.check_guidance_with_membership(conversation_id)?;
        Ok((restore, comp, delivered))
    }

    /// Returns `(restore_guidance, compaction_epoch, guidance_delivered_epoch, membership_epoch, is_joined)`
    /// so plugin adapters can scope local guidance debouncing to the active membership epoch
    /// (`Opus M1`, `Astra M2`) and never inject fallback guidance into unjoined sessions (`Astra M1`).
    pub fn check_guidance_with_membership(
        &self,
        conversation_id: &str,
    ) -> Result<(bool, i64, i64, i64, bool), StoreError> {
        let (restore, comp, delivered, mem_epoch, joined, _) =
            self.check_guidance_with_marker(conversation_id)?;
        Ok((restore, comp, delivered, mem_epoch, joined))
    }

    /// Returns `(restore_guidance, compaction_epoch, guidance_delivered_epoch, membership_epoch,
    /// is_joined, latest_compaction_marker)` atomically under one store lock so adapters can
    /// reconcile locally delivered guidance against the exact broker-recorded marker identity
    /// instead of guessing epoch bounds (`Astra R12-H3`, `Astra R12-H4`).
    pub fn check_guidance_with_marker(
        &self,
        conversation_id: &str,
    ) -> Result<GuidanceCheckWithMarker, StoreError> {
        let conn = self.lock()?;
        let row: Option<(i64, i64, i64)> = conn
            .query_row(
                "SELECT epoch, compaction_epoch, guidance_delivered_epoch
                 FROM memberships
                 WHERE conversation_id = ?1 AND status IN ('active', 'offline')
                 ORDER BY epoch DESC LIMIT 1",
                [conversation_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        match row {
            Some((mem_epoch, comp, delivered)) => {
                let marker = latest_compaction_marker_for_epoch_conn(
                    &conn,
                    conversation_id,
                    mem_epoch,
                    comp,
                )?;
                Ok((delivered < comp, comp, delivered, mem_epoch, true, marker))
            }
            None => Ok((false, 0, 0, 0, false, None)),
        }
    }

    /// Advances `guidance_delivered_epoch` monotonically after post-compaction guidance delivery,
    /// STRICTLY requiring a positive `membership_epoch` matching the active membership's `epoch`
    /// (NEVER accepting an omitted/`<= 0` wildcard!) and clamping `epoch <= compaction_epoch` so a
    /// delayed acknowledgment from a prior membership can NEVER suppress guidance for a new
    /// membership after leave+rejoin (`Astra H3`, `Astra R5-H3`).
    pub fn ack_guidance(
        &self,
        conversation_id: &str,
        membership_epoch: i64,
        epoch: i64,
    ) -> Result<i64, StoreError> {
        self.ack_guidance_with_marker(conversation_id, membership_epoch, epoch, None, None, None)
    }

    /// Variant of [`Self::ack_guidance`] supporting:
    /// - `expected_marker`: binds the ack strictly to that marker's recorded epoch inside
    ///   `(conversation_id, membership_epoch)` with ZERO cross-membership legacy fallback
    ///   (`Astra R12-H3`, `Astra R12-H4`, `Astra R13-M1`).
    /// - `(guided_through_offset, transcript_gen)`: durably records a transcript-bound local
    ///   guidance watermark in `meta` so cold restarts reconcile once-per-epoch while rejecting
    ///   replaced transcripts (`Astra R12-H1`, `Astra R13-H2`, `Opus R13-L2`).
    pub fn ack_guidance_with_marker(
        &self,
        conversation_id: &str,
        membership_epoch: i64,
        epoch: i64,
        expected_marker: Option<&str>,
        guided_through_offset: Option<u64>,
        transcript_gen: Option<&str>,
    ) -> Result<i64, StoreError> {
        self.ack_guidance_with_marker_and_size(
            conversation_id,
            membership_epoch,
            epoch,
            expected_marker,
            guided_through_offset,
            transcript_gen,
            None,
        )
    }

    /// Variant of [`Self::ack_guidance_with_marker`] that additionally checks `transcript_size`
    /// so an in-place same-inode transcript shrink drops any oversized prior watermark instead of
    /// retaining `prev.offset.max(off)` (`Astra R25 M-1`, `Opus R25 L-1`).
    #[allow(clippy::too_many_arguments)]
    pub fn ack_guidance_with_marker_and_size(
        &self,
        conversation_id: &str,
        membership_epoch: i64,
        epoch: i64,
        expected_marker: Option<&str>,
        guided_through_offset: Option<u64>,
        transcript_gen: Option<&str>,
        transcript_size: Option<u64>,
    ) -> Result<i64, StoreError> {
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row: Option<(i64, i64, i64)> = tx
            .query_row(
                "SELECT epoch, compaction_epoch, guidance_delivered_epoch
                 FROM memberships
                 WHERE conversation_id = ?1 AND status IN ('active', 'offline')
                 ORDER BY epoch DESC LIMIT 1",
                [conversation_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((cur_mem_epoch, cur_comp_epoch, cur_delivered)) = row else {
            tx.commit()?;
            return Ok(0);
        };
        if membership_epoch <= 0 || membership_epoch != cur_mem_epoch {
            // Missing/invalid or stale membership epoch -> ignore completely (`Astra R5-H3`)!
            tx.commit()?;
            return Ok(cur_delivered);
        }
        let clean_gen = transcript_gen.map(str::trim).filter(|s| !s.is_empty());
        if let Some(tgen) = clean_gen {
            let wm_key = format!("local_guidance_watermark:{conversation_id}:{cur_mem_epoch}");
            let mut prev_wm =
                load_local_guidance_watermark_conn(&tx, conversation_id, cur_mem_epoch)?;
            if let Some(prev) = prev_wm.as_ref()
                && (prev.transcript_gen != tgen
                    || transcript_size.is_some_and(|sz| sz < prev.offset))
            {
                tx.execute("DELETE FROM meta WHERE key = ?1", [&wm_key])?;
                prev_wm = None;
            }
            if let Some(off) = guided_through_offset.filter(|&o| o > 0)
                && transcript_size.is_none_or(|sz| off <= sz)
            {
                let next_wm = match prev_wm {
                    Some(prev) if prev.transcript_gen == tgen => LocalGuidanceWatermark {
                        transcript_gen: tgen.to_string(),
                        offset: prev.offset.max(off),
                    },
                    _ => LocalGuidanceWatermark {
                        transcript_gen: tgen.to_string(),
                        offset: off,
                    },
                };
                let encoded = serde_json::to_string(&next_wm)?;
                tx.execute(
                    "INSERT INTO meta (key, value) VALUES (?1, ?2)
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    params![wm_key, encoded],
                )?;
            }
        }
        let clean_marker = expected_marker.map(str::trim).filter(|s| !s.is_empty());
        let bounded_epoch = if let Some(m) = clean_marker {
            let mem_meta_key = format!("compaction_markers:{conversation_id}:{cur_mem_epoch}");
            let markers = load_recent_compaction_markers_conn(&tx, &mem_meta_key, cur_comp_epoch)?;
            if let Some(hit) = markers.iter().find(|e| e.marker == m && e.epoch > 0) {
                let bound = if epoch > 0 {
                    epoch.min(hit.epoch)
                } else {
                    hit.epoch
                };
                bound.clamp(0, cur_comp_epoch)
            } else {
                0
            }
        } else {
            epoch.clamp(0, cur_comp_epoch)
        };
        if bounded_epoch <= cur_delivered {
            tx.commit()?;
            return Ok(cur_delivered);
        }
        tx.execute(
            "UPDATE memberships
             SET guidance_delivered_epoch = MAX(guidance_delivered_epoch, ?1)
             WHERE conversation_id = ?2 AND epoch = ?3 AND status IN ('active', 'offline')",
            params![bounded_epoch, conversation_id, cur_mem_epoch],
        )?;
        tx.commit()?;
        Ok(bounded_epoch)
    }

    // -----------------------------------------------------------------------
    // Messages, Replies, Deliveries & Obligations
    // -----------------------------------------------------------------------

    /// Resolves `@all` and `@name` targets inside an active SQLite transaction so idempotent
    /// retries capture and preserve the exact frozen recipient set at commit time (`ADR-0004`).
    pub fn resolve_recipients_tx(
        tx: &Transaction<'_>,
        sender_conv_id: &str,
        sender_epoch: i64,
        targets: &[callyard_protocol::RecipientTarget],
    ) -> Result<Vec<(String, i64, String)>, StoreError> {
        let mut resolved: Vec<(String, i64, String)> = Vec::new();
        for target in targets {
            match target {
                callyard_protocol::RecipientTarget::All => {
                    let mut stmt = tx.prepare(
                        "SELECT conversation_id, epoch, name
                         FROM memberships
                         WHERE status IN ('active', 'offline')
                           AND NOT (conversation_id = ?1 AND epoch = ?2)
                         ORDER BY name ASC",
                    )?;
                    let rows = stmt
                        .query_map(params![sender_conv_id, sender_epoch], |r| {
                            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                        })?
                        .collect::<Result<Vec<(String, i64, String)>, _>>()?;
                    for row in rows {
                        if !resolved.iter().any(|r| r.0 == row.0 && r.1 == row.1) {
                            resolved.push(row);
                        }
                    }
                }
                callyard_protocol::RecipientTarget::Member { name, machine } => {
                    if machine.is_some() {
                        return Err(StoreError::InvalidState(
                            "remote federated recipients (`@name@machine`) arrive in Milestone M7b"
                                .to_string(),
                        ));
                    }
                    let row: Option<(String, i64, String)> = tx
                        .query_row(
                            "SELECT conversation_id, epoch, name
                             FROM memberships
                             WHERE name = ?1 AND status IN ('active', 'offline')
                             ORDER BY epoch DESC LIMIT 1",
                            [name],
                            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                        )
                        .optional()?;
                    let Some(mem) = row else {
                        return Err(StoreError::NotFound(format!(
                            "recipient `@{name}` not found in yard"
                        )));
                    };
                    if mem.0 == sender_conv_id && mem.1 == sender_epoch {
                        return Err(StoreError::InvalidState(
                            "cannot send peer mail to yourself".to_string(),
                        ));
                    }
                    if !resolved.iter().any(|r| r.0 == mem.0 && r.1 == mem.1) {
                        resolved.push(mem);
                    }
                }
            }
        }
        if resolved.is_empty() {
            return Err(StoreError::NotFound(
                "no live recipients matched target".to_string(),
            ));
        }
        Ok(resolved)
    }

    /// Enforces causal-depth, fan-out, broadcast, per-pair burst, and recipient queue-depth
    /// rate limits inside the commit transaction (`SPEC.md` L36/L57, `M2b-03`).
    #[allow(clippy::too_many_arguments)]
    pub fn check_rate_limits_tx(
        tx: &Transaction<'_>,
        sender_conv_id: &str,
        sender_epoch: i64,
        recipients: &[(String, i64, String)],
        is_broadcast: bool,
        causal_depth: i64,
        limits: RateLimitPolicy,
        now: i64,
    ) -> Result<(), StoreError> {
        if causal_depth > limits.max_causal_depth {
            return Err(StoreError::CausalDepthExceeded {
                depth: causal_depth,
                max_depth: limits.max_causal_depth,
            });
        }
        if recipients.len() > limits.max_recipients_per_msg {
            return Err(StoreError::RateLimited(format!(
                "recipient fan-out {} exceeds limit {}",
                recipients.len(),
                limits.max_recipients_per_msg
            )));
        }

        if is_broadcast {
            let since = now.saturating_sub(limits.broadcast_window_secs);
            let recent_broadcasts = usize::try_from(tx.query_row(
                "SELECT COUNT(*) FROM messages
                 WHERE sender_conv_id = ?1 AND sender_epoch = ?2
                   AND created_at >= ?3
                   AND msg_type IN (1, 2, 3)
                   AND is_broadcast = 1",
                params![sender_conv_id, sender_epoch, since],
                |r| r.get::<_, i64>(0),
            )?)
            .unwrap_or(0);
            if recent_broadcasts >= limits.broadcast_max_messages {
                return Err(StoreError::RateLimited(format!(
                    "broadcast rate limit exceeded (max {} per {}s)",
                    limits.broadcast_max_messages, limits.broadcast_window_secs
                )));
            }
        }

        let pair_since = now.saturating_sub(limits.pair_window_secs);
        for (rcid, repoch, rname) in recipients {
            let pair_count = usize::try_from(tx.query_row(
                "SELECT COUNT(*)
                 FROM deliveries d
                 JOIN messages m ON m.msg_id = d.msg_id
                 WHERE m.sender_conv_id = ?1 AND m.sender_epoch = ?2
                   AND d.recipient_conv_id = ?3 AND d.recipient_epoch = ?4
                   AND m.created_at >= ?5",
                params![sender_conv_id, sender_epoch, rcid, repoch, pair_since],
                |r| r.get::<_, i64>(0),
            )?)
            .unwrap_or(0);
            if pair_count >= limits.pair_max_messages {
                return Err(StoreError::RateLimited(format!(
                    "pair burst budget exceeded for `@{rname}` (max {} per {}s)",
                    limits.pair_max_messages, limits.pair_window_secs
                )));
            }

            // Exclude deliveries already fetched via `callyard inbox` (`inbox_fetched_at IS NOT NULL`)
            // because delivery workers permanently skip them (`R4-M2`).
            let pending_count = usize::try_from(tx.query_row(
                "SELECT COUNT(*) FROM deliveries
                 WHERE recipient_conv_id = ?1 AND recipient_epoch = ?2
                   AND status IN ('stored', 'claimed', 'attempting', 'failed_retryable')
                   AND inbox_fetched_at IS NULL",
                params![rcid, repoch],
                |r| r.get::<_, i64>(0),
            )?)
            .unwrap_or(0);
            if pending_count >= limits.max_pending_per_recipient {
                return Err(StoreError::RateLimited(format!(
                    "recipient `@{rname}` pending queue limit reached ({})",
                    limits.max_pending_per_recipient
                )));
            }
        }
        Ok(())
    }

    /// Creates a message, registers a unique short ID, enqueues frozen recipient deliveries,
    /// creates `request_obligations` rows for Type-2 requests, and appends in-transaction
    /// `message_sent` / `obligation_owed` events (`ADR-0012` §7, `B8`).
    pub fn create_message_tx(
        tx: &Transaction<'_>,
        p: &CreateMessageParams,
    ) -> Result<CreatedMessage, StoreError> {
        Self::create_message_with_meta_tx(tx, p, None, &[])
    }

    /// Creates a message with optional target/group telemetry metadata (`M4.5a`, `B5`/`B8`).
    #[allow(clippy::too_many_lines)]
    pub fn create_message_with_meta_tx(
        tx: &Transaction<'_>,
        p: &CreateMessageParams,
        target_expr: Option<&str>,
        group_names: &[String],
    ) -> Result<CreatedMessage, StoreError> {
        if p.recipients.is_empty() {
            return Err(StoreError::InvalidState(
                "cannot create message with zero recipients".to_string(),
            ));
        }

        // Re-verify sender membership inside the commit transaction so a concurrent `leave`
        // cannot allow a departed member to commit new mail (`Low 4`).
        if let (Some(scid), Some(sepoch)) = (p.sender_conv_id.as_deref(), p.sender_epoch) {
            let sender_live: bool = tx.query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM memberships
                    WHERE conversation_id = ?1 AND epoch = ?2 AND status IN ('active', 'offline')
                )",
                params![scid, sepoch],
                |r| r.get(0),
            )?;
            if !sender_live {
                return Err(StoreError::Forbidden(
                    "sender membership is no longer live in the yard".to_string(),
                ));
            }
        }

        let machine_id: String =
            tx.query_row("SELECT value FROM meta WHERE key = 'machine_id'", [], |r| {
                r.get(0)
            })?;
        let retention_days: i64 = tx
            .query_row(
                "SELECT value FROM meta WHERE key = 'retention_days'",
                [],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .and_then(|s| s.parse().ok())
            .unwrap_or(i64::from(DEFAULT_RETENTION_DAYS));
        let yard_paused: bool = tx
            .query_row("SELECT value FROM meta WHERE key = 'paused'", [], |r| {
                r.get::<_, String>(0)
            })
            .optional()?
            .as_deref()
            == Some("1");

        let msg_id = Uuid::now_v7().to_string();
        let short_id = allocate_short_id_tx(tx, "message", &msg_id, p.now)?;
        let body_sha256 = sha256_hex(p.body.as_bytes());
        let ttl = p
            .ttl_secs
            .unwrap_or_else(|| retention_days.saturating_mul(86_400));
        let expires_at = p.now.saturating_add(ttl.max(1));
        let frozen_names: Vec<&str> = p.recipients.iter().map(|(_, _, n)| n.as_str()).collect();
        let recipient_names_json = serde_json::to_string(&frozen_names)?;

        tx.execute(
            "INSERT INTO messages
                (msg_id, short_id, origin_machine_id, sender_conv_id, sender_epoch, sender_name,
                 msg_type, reply_to_msg_id, causal_depth, body, body_sha256, created_at, expires_at,
                 brb_run_id, recipient_names_json, is_broadcast)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
            params![
                msg_id,
                short_id,
                machine_id,
                p.sender_conv_id,
                p.sender_epoch,
                p.sender_name,
                i64::from(p.msg_type.as_u8()),
                p.reply_to_msg_id,
                p.causal_depth,
                p.body,
                body_sha256,
                p.now,
                expires_at,
                p.brb_run_id,
                recipient_names_json,
                i64::from(p.is_broadcast)
            ],
        )?;

        let lane = DeliveryLane::for_message_type(p.msg_type);
        let mut delivery_ids = Vec::with_capacity(p.recipients.len());
        let mut recipient_names = Vec::with_capacity(p.recipients.len());

        for (recip_conv_id, recip_epoch, recip_name) in &p.recipients {
            let next_seq: i64 = tx.query_row(
                "SELECT COALESCE(MAX(recipient_seq), 0) + 1
                 FROM deliveries
                 WHERE recipient_conv_id = ?1 AND recipient_epoch = ?2 AND lane = ?3",
                params![recip_conv_id, recip_epoch, lane.as_str()],
                |r| r.get(0),
            )?;

            let dnd_active: bool = tx
                .query_row(
                    "SELECT dnd_until FROM memberships WHERE conversation_id = ?1 AND epoch = ?2",
                    params![recip_conv_id, recip_epoch],
                    |r| r.get::<_, Option<i64>>(0),
                )
                .optional()?
                .flatten()
                .is_some_and(|until| until > p.now);

            // Operator priority Type-5 notices bypass pause and DND holds (`ADR-0004`).
            let (held_paused, held_dnd) = if lane == DeliveryLane::OperatorPriority {
                (0i64, 0i64)
            } else {
                (i64::from(yard_paused), i64::from(dnd_active))
            };

            let delivery_id = format!("dlv-{}", Uuid::now_v7().simple());
            tx.execute(
                "INSERT INTO deliveries
                    (delivery_id, msg_id, recipient_conv_id, recipient_epoch, recipient_seq,
                     lane, status, held_paused, held_dnd, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'stored', ?7, ?8, ?9, ?9)",
                params![
                    delivery_id,
                    msg_id,
                    recip_conv_id,
                    recip_epoch,
                    next_seq,
                    lane.as_str(),
                    held_paused,
                    held_dnd,
                    p.now
                ],
            )?;

            if p.msg_type == MessageType::Request {
                let reminder_key = format!("{msg_id}:{recip_conv_id}:{recip_epoch}");
                tx.execute(
                    "INSERT INTO request_obligations
                        (msg_id, recipient_conv_id, recipient_epoch, state, reminder_key, created_at, updated_at)
                     VALUES (?1, ?2, ?3, 'open', ?4, ?5, ?5)",
                    params![msg_id, recip_conv_id, recip_epoch, reminder_key, p.now],
                )?;
                Self::append_event_log_tx(
                    tx,
                    "obligation_owed",
                    &serde_json::json!({
                        "msg_id": msg_id,
                        "short_id": short_id,
                        "sender_conv_id": p.sender_conv_id,
                        "sender_epoch": p.sender_epoch,
                        "sender_name": p.sender_name,
                        "recipient_conv_id": recip_conv_id,
                        "recipient_epoch": recip_epoch,
                        "recipient_name": recip_name,
                    }),
                    p.now,
                )?;
            }

            delivery_ids.push(delivery_id);
            recipient_names.push(recip_name.clone());
        }

        // Emit `message_sent` atomically inside the originating message transaction so delivery
        // workers can NEVER emit `delivery_attempting` ahead of `message_sent` (`B5`/`B8`).
        // Suppress only for linked replies (whose dedicated `message_replied` event is emitted by
        // `record_reply_tx` / `record_operator_reply_tx`) — standalone Type-3 sends emit `message_sent` (`M6`).
        if p.msg_type != MessageType::Event && p.reply_to_msg_id.is_none() {
            let recipient_conv_ids: Vec<&str> =
                p.recipients.iter().map(|(c, _, _)| c.as_str()).collect();
            let recipient_epochs: Vec<i64> = p.recipients.iter().map(|(_, e, _)| *e).collect();
            let body_preview: String = sanitize_inline_text(&p.body)
                .chars()
                .map(|c| {
                    if c == '\n' || c == '\r' || c == '\t' {
                        ' '
                    } else {
                        c
                    }
                })
                .take(256)
                .collect();
            Self::append_event_log_tx(
                tx,
                "message_sent",
                &serde_json::json!({
                    "msg_id": msg_id,
                    "short_id": short_id,
                    "sender": p.sender_name,
                    "sender_conv_id": p.sender_conv_id,
                    "sender_epoch": p.sender_epoch,
                    "msg_type": p.msg_type.as_u8(),
                    "recipients": recipient_names,
                    "recipient_conv_ids": recipient_conv_ids,
                    "recipient_epochs": recipient_epochs,
                    "delivery_count": delivery_ids.len(),
                    "is_broadcast": p.is_broadcast,
                    "target_expr": target_expr,
                    "group_names": group_names,
                    "body_len": p.body.len(),
                    "body_preview": body_preview,
                }),
                p.now,
            )?;
        }

        Ok(CreatedMessage {
            msg_id,
            short_id,
            delivery_ids,
            recipient_names,
        })
    }

    /// Creates an authenticated Type-3 reply linked to `target_short_id` (supporting both peer
    /// messages AND Type-6 `join` registry events per `SPEC.md` L44), marks the caller's parent
    /// delivery as `Replied` (preserving any prior `uncertain_attempt_id`), closes any matching
    /// Type-2 `request_obligations` row for this recipient, and enforces rate/causal limits (`ADR-0004`).
    #[allow(clippy::too_many_lines, clippy::too_many_arguments)]
    pub fn record_reply_tx(
        tx: &Transaction<'_>,
        caller_conv_id: &str,
        caller_epoch: i64,
        caller_name: &str,
        target_short_id: &str,
        body: &str,
        extra_recipients: &[callyard_protocol::RecipientTarget],
        expected_recipient_digest: Option<&str>,
        limits: RateLimitPolicy,
        now: i64,
    ) -> Result<RecordedReply, StoreError> {
        let (parent_msg_id, parent_short_id, parent_sender_conv, parent_sender_epoch, parent_sender_name, parent_type_raw, parent_depth): (
            String,
            String,
            Option<String>,
            Option<i64>,
            String,
            u8,
            i64,
        ) = tx
            .query_row(
                "SELECT msg_id, short_id, sender_conv_id, sender_epoch, sender_name, msg_type, causal_depth
                 FROM messages WHERE short_id = ?1",
                [target_short_id],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        u8::try_from(r.get::<_, i64>(5)?).unwrap_or(0),
                        r.get(6)?,
                    ))
                },
            )
            .optional()?
            .ok_or_else(|| {
                if is_tombstoned_short_id_tx(tx, target_short_id).unwrap_or(false) {
                    StoreError::TombstonedId {
                        short_id: target_short_id.to_string(),
                    }
                } else {
                    StoreError::NotFound(format!("message `{target_short_id}` not found"))
                }
            })?;

        if is_tombstoned_short_id_tx(tx, target_short_id)? {
            return Err(StoreError::TombstonedId {
                short_id: target_short_id.to_string(),
            });
        }

        // Verify caller is either a frozen recipient of the parent message/event OR its original sender.
        let parent_delivery: Option<(String, String)> = tx
            .query_row(
                "SELECT delivery_id, status
                 FROM deliveries
                 WHERE msg_id = ?1 AND recipient_conv_id = ?2 AND recipient_epoch = ?3",
                params![parent_msg_id, caller_conv_id, caller_epoch],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;

        let caller_is_parent_sender = parent_type_raw != MessageType::Event.as_u8()
            && parent_sender_conv.as_deref() == Some(caller_conv_id)
            && parent_sender_epoch == Some(caller_epoch);
        if parent_delivery.is_none() && !caller_is_parent_sender {
            return Err(StoreError::Forbidden(format!(
                "caller `@{caller_name}` is not a participant of message `#{parent_short_id}`"
            )));
        }

        let mut reply_recipients: Vec<(String, i64, String)> = Vec::new();
        let parent_is_operator_origin =
            parent_type_raw != MessageType::Event.as_u8() && parent_sender_conv.is_none();
        let mut extra_expanded_group = false;
        let mut extra_saw_all = false;
        let mut extra_group_names: Vec<String> = Vec::new();

        if parent_type_raw == MessageType::Event.as_u8() {
            // Reply to a registry `join` event routes strictly to the exact newcomer
            // `(subject_conv_id, subject_epoch)` recorded in `registry_events` (`SPEC.md` L44).
            let subj: Option<(String, i64, String)> = tx
                .query_row(
                    "SELECT subject_conv_id, subject_epoch, subject_name
                     FROM registry_events WHERE envelope_msg_id = ?1",
                    [&parent_msg_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            let Some((scid, sepoch, sname)) = subj else {
                return Err(StoreError::NotFound(format!(
                    "registry event `#{parent_short_id}` subject missing"
                )));
            };
            let live_name: Option<String> = tx
                .query_row(
                    "SELECT name FROM memberships
                     WHERE conversation_id = ?1 AND epoch = ?2 AND status IN ('active', 'offline')",
                    params![scid, sepoch],
                    |r| r.get(0),
                )
                .optional()?;
            let Some(current_name) = live_name else {
                return Err(StoreError::NotFound(format!(
                    "event subject `@{sname}` has left or been reclaimed"
                )));
            };
            if scid == caller_conv_id && sepoch == caller_epoch {
                return Err(StoreError::InvalidState(
                    "cannot reply to your own join event".to_string(),
                ));
            }
            reply_recipients.push((scid, sepoch, current_name));
        } else if parent_is_operator_origin {
            // Member replying to an operator-origin message routes cleanly to `operator_mailbox`
            // (never misrouting a group reply to sibling peers unless `extra_recipients` were
            // explicitly named and validated — `ADR-0012` §6, `B5`)!
        } else if let (Some(scid), Some(sepoch)) = (parent_sender_conv, parent_sender_epoch)
            && !(scid == caller_conv_id && sepoch == caller_epoch)
        {
            // Verify original sender epoch is still live (active/offline), even after rename!
            let live_name: Option<String> = tx
                .query_row(
                    "SELECT name FROM memberships
                     WHERE conversation_id = ?1 AND epoch = ?2 AND status IN ('active', 'offline')",
                    params![scid, sepoch],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(name) = live_name {
                reply_recipients.push((scid, sepoch, name));
            } else {
                return Err(StoreError::NotFound(format!(
                    "original sender `@{parent_sender_name}` is no longer in the yard"
                )));
            }
        } else {
            let mut stmt = tx.prepare(
                "SELECT d.recipient_conv_id, d.recipient_epoch, m.name
                 FROM deliveries d
                 JOIN memberships m
                   ON m.conversation_id = d.recipient_conv_id AND m.epoch = d.recipient_epoch
                 WHERE d.msg_id = ?1 AND m.status IN ('active', 'offline')",
            )?;
            let rows = stmt
                .query_map([&parent_msg_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .collect::<Result<Vec<(String, i64, String)>, _>>()?;
            for row in rows {
                if !(row.0 == caller_conv_id && row.1 == caller_epoch) {
                    reply_recipients.push(row);
                }
            }
        }

        // Optional additional `@recipients` (including `@group`) named explicitly on `callyard reply`.
        if !extra_recipients.is_empty() {
            let sender_p = crate::m45a_store::SenderPrincipal::Member {
                conversation_id: caller_conv_id.to_string(),
                epoch: caller_epoch,
                name: caller_name.to_string(),
            };
            let resolved_extras = crate::m45a_store::resolve_recipients_with_groups_tx(
                tx,
                &sender_p,
                extra_recipients,
                false,
            )?;
            extra_group_names = resolved_extras.matched_group_names;
            extra_expanded_group = !extra_group_names.is_empty();
            extra_saw_all = extra_recipients
                .iter()
                .any(|t| matches!(t, callyard_protocol::RecipientTarget::All));
            for (cid, ep, nm, _) in resolved_extras.recipients {
                if !reply_recipients.iter().any(|r| r.0 == cid && r.1 == ep) {
                    reply_recipients.push((cid, ep, nm));
                }
            }
        }

        if let Some(exp_digest) = expected_recipient_digest {
            let digest_input: Vec<(String, i64, String, String)> = reply_recipients
                .iter()
                .map(|(cid, ep, nm)| (cid.clone(), *ep, nm.clone(), "active".to_string()))
                .collect();
            let actual_digest = crate::m45a_store::compute_recipient_digest(&digest_input);
            if actual_digest != exp_digest {
                return Err(StoreError::InvalidState(
                    "recipient set changed since preview — refresh preview before retrying reply"
                        .to_string(),
                ));
            }
        }

        if reply_recipients.is_empty() && !parent_is_operator_origin {
            return Err(StoreError::NotFound(
                "no live recipients available for reply".to_string(),
            ));
        }

        let sender_p = crate::m45a_store::SenderPrincipal::Member {
            conversation_id: caller_conv_id.to_string(),
            epoch: caller_epoch,
            name: caller_name.to_string(),
        };
        let is_broadcast = crate::m45a_store::is_final_set_broadcast_tx(
            tx,
            &sender_p,
            &reply_recipients,
            extra_saw_all,
            extra_expanded_group,
        )?;
        crate::m45a_store::check_rate_limits_for_principal_tx(
            tx,
            &sender_p,
            &reply_recipients,
            is_broadcast,
            parent_depth + 1,
            limits,
            now,
        )?;

        let created = if reply_recipients.is_empty() {
            // Pure operator-mailbox reply (zero peer deliveries, durable message + short_id +
            // `operator_mailbox` row — `B5`, `ADR-0012` §6).
            let machine_id: String =
                tx.query_row("SELECT value FROM meta WHERE key = 'machine_id'", [], |r| {
                    r.get(0)
                })?;
            let retention_days: i64 = tx
                .query_row(
                    "SELECT value FROM meta WHERE key = 'retention_days'",
                    [],
                    |r| r.get::<_, String>(0),
                )
                .optional()?
                .and_then(|s| s.parse().ok())
                .unwrap_or(i64::from(DEFAULT_RETENTION_DAYS));
            let msg_id = Uuid::now_v7().to_string();
            let short_id = allocate_short_id_tx(tx, "message", &msg_id, now)?;
            let body_sha256 = sha256_hex(body.as_bytes());
            let expires_at = now.saturating_add(retention_days.saturating_mul(86_400).max(1));
            let recipient_names_json = serde_json::to_string(&["callyard operator"])?;
            tx.execute(
                "INSERT INTO messages
                    (msg_id, short_id, origin_machine_id, sender_conv_id, sender_epoch, sender_name,
                     msg_type, reply_to_msg_id, causal_depth, body, body_sha256, created_at, expires_at,
                     brb_run_id, recipient_names_json, is_broadcast)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, NULL, ?14, 0)",
                params![
                    msg_id,
                    short_id,
                    machine_id,
                    caller_conv_id,
                    caller_epoch,
                    caller_name,
                    i64::from(MessageType::Reply.as_u8()),
                    parent_msg_id,
                    parent_depth + 1,
                    body,
                    body_sha256,
                    now,
                    expires_at,
                    recipient_names_json
                ],
            )?;
            CreatedMessage {
                msg_id,
                short_id,
                delivery_ids: Vec::new(),
                recipient_names: vec!["callyard operator".to_string()],
            }
        } else {
            let mut cm = Self::create_message_tx(
                tx,
                &CreateMessageParams {
                    sender_conv_id: Some(caller_conv_id.to_string()),
                    sender_epoch: Some(caller_epoch),
                    sender_name: caller_name.to_string(),
                    msg_type: MessageType::Reply,
                    reply_to_msg_id: Some(parent_msg_id.clone()),
                    causal_depth: parent_depth + 1,
                    body: body.to_string(),
                    recipients: reply_recipients.clone(),
                    is_broadcast,
                    brb_run_id: None,
                    ttl_secs: is_broadcast.then_some(DEFAULT_BROADCAST_TTL_SECS),
                    now,
                },
            )?;
            if parent_is_operator_origin {
                cm.recipient_names
                    .insert(0, "callyard operator".to_string());
            }
            cm
        };

        if parent_is_operator_origin {
            Self::insert_operator_mailbox_tx(
                tx,
                &created.msg_id,
                Some(&parent_msg_id),
                Some(caller_conv_id),
                Some(caller_epoch),
                caller_name,
                now,
            )?;
        }

        // Transition parent delivery -> Replied (covering Stored->Replied inbox handoff,
        // Attempting->Replied race, Accepted->Replied, and Unknown->Replied while preserving
        // uncertain_attempt_id and uncertain_at!).
        if let Some((dlv_id, status_str)) = parent_delivery {
            let cur_status = parse_delivery_status(&status_str)?;
            if cur_status.can_transition_to(DeliveryStatus::Replied) {
                tx.execute(
                    "UPDATE deliveries
                     SET status = 'replied',
                         replied_at = COALESCE(replied_at, ?1),
                         reply_msg_id = COALESCE(reply_msg_id, ?2),
                         updated_at = ?1
                     WHERE delivery_id = ?3",
                    params![now, created.msg_id, dlv_id],
                )?;
            }
        }

        // Close ONLY this recipient's Type-2 obligation if the parent was a Request.
        let closed_obligation = if parent_type_raw == MessageType::Request.as_u8() {
            let updated = tx.execute(
                "UPDATE request_obligations
                 SET state = 'replied', reply_msg_id = ?1, updated_at = ?2
                 WHERE msg_id = ?3 AND recipient_conv_id = ?4 AND recipient_epoch = ?5
                   AND state = 'open'",
                params![
                    created.msg_id,
                    now,
                    parent_msg_id,
                    caller_conv_id,
                    caller_epoch
                ],
            )?;
            updated > 0
        } else {
            false
        };

        let recipient_conv_ids: Vec<&str> = reply_recipients
            .iter()
            .map(|(c, _, _)| c.as_str())
            .collect();
        let body_preview: String = sanitize_inline_text(body)
            .chars()
            .map(|c| {
                if c == '\n' || c == '\r' || c == '\t' {
                    ' '
                } else {
                    c
                }
            })
            .take(256)
            .collect();
        let reply_target_expr = if parent_is_operator_origin && created.recipient_names.is_empty() {
            "callyard operator".to_string()
        } else {
            created
                .recipient_names
                .iter()
                .map(|r| format!("@{r}"))
                .collect::<Vec<_>>()
                .join(" ")
        };
        Self::append_event_log_tx(
            tx,
            "message_replied",
            &serde_json::json!({
                "msg_id": created.msg_id,
                "short_id": created.short_id,
                "reply_to_msg_id": parent_msg_id,
                "reply_to_short_id": parent_short_id,
                "sender": caller_name,
                "sender_conv_id": caller_conv_id,
                "sender_epoch": caller_epoch,
                "recipients": created.recipient_names,
                "recipient_conv_ids": recipient_conv_ids,
                "target_expr": reply_target_expr,
                "group_names": extra_group_names,
                "closed_obligation": closed_obligation,
                "to_operator_mailbox": parent_is_operator_origin,
                "body_len": body.len(),
                "body_preview": body_preview,
            }),
            now,
        )?;
        if parent_is_operator_origin {
            Self::append_event_log_tx(
                tx,
                "operator_reply_received",
                &serde_json::json!({
                    "msg_id": created.msg_id,
                    "short_id": created.short_id,
                    "parent_msg_id": parent_msg_id,
                    "parent_short_id": parent_short_id,
                    "sender": caller_name,
                    "sender_conv_id": caller_conv_id,
                    "sender_epoch": caller_epoch,
                    "closed_obligation": closed_obligation,
                }),
                now,
            )?;
        }

        Ok(RecordedReply {
            msg_id: created.msg_id,
            short_id: created.short_id,
            reply_to_short_id: parent_short_id,
            delivery_ids: created.delivery_ids,
            recipient_names: created.recipient_names,
            closed_obligation,
        })
    }

    /// Resolves effective recipients, canonical `(conv_id, epoch)` digest, and broadcast
    /// classification for an operator-origin reply (`H2`), shared by `PreviewReply` and
    /// `record_operator_reply_tx`.
    #[allow(clippy::type_complexity, clippy::too_many_lines)]
    fn resolve_operator_reply_targets_tx(
        tx: &Transaction<'_>,
        target_short_id: &str,
        extra_recipients: &[callyard_protocol::RecipientTarget],
    ) -> Result<
        (
            String,
            String,
            i64,
            Vec<(String, i64, String)>,
            Vec<String>,
            bool,
            bool,
        ),
        StoreError,
    > {
        let (
            parent_msg_id,
            parent_short_id,
            parent_sender_conv,
            parent_sender_epoch,
            parent_sender_name,
            parent_type_raw,
            parent_depth,
        ): (
            String,
            String,
            Option<String>,
            Option<i64>,
            String,
            u8,
            i64,
        ) = tx
            .query_row(
                "SELECT msg_id, short_id, sender_conv_id, sender_epoch, sender_name, msg_type, causal_depth
                 FROM messages WHERE short_id = ?1",
                [target_short_id],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        u8::try_from(r.get::<_, i64>(5)?).unwrap_or(0),
                        r.get(6)?,
                    ))
                },
            )
            .optional()?
            .ok_or_else(|| {
                if is_tombstoned_short_id_tx(tx, target_short_id).unwrap_or(false) {
                    StoreError::TombstonedId {
                        short_id: target_short_id.to_string(),
                    }
                } else {
                    StoreError::NotFound(format!("message `{target_short_id}` not found"))
                }
            })?;

        if is_tombstoned_short_id_tx(tx, target_short_id)? {
            return Err(StoreError::TombstonedId {
                short_id: target_short_id.to_string(),
            });
        }

        let mut reply_recipients: Vec<(String, i64, String)> = Vec::new();
        if parent_type_raw == MessageType::Event.as_u8() {
            let subj: Option<(String, i64, String)> = tx
                .query_row(
                    "SELECT subject_conv_id, subject_epoch, subject_name
                     FROM registry_events WHERE envelope_msg_id = ?1",
                    [&parent_msg_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            if let Some((scid, sepoch, _)) = subj
                && let Some(live_name) = tx
                    .query_row(
                        "SELECT name FROM memberships
                         WHERE conversation_id = ?1 AND epoch = ?2 AND status IN ('active', 'offline')",
                        params![scid, sepoch],
                        |r| r.get::<_, String>(0),
                    )
                    .optional()?
            {
                reply_recipients.push((scid, sepoch, live_name));
            }
        } else if let (Some(scid), Some(sepoch)) = (parent_sender_conv, parent_sender_epoch) {
            let live_name: Option<String> = tx
                .query_row(
                    "SELECT name FROM memberships
                     WHERE conversation_id = ?1 AND epoch = ?2 AND status IN ('active', 'offline')",
                    params![scid, sepoch],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(name) = live_name {
                reply_recipients.push((scid, sepoch, name));
            } else {
                return Err(StoreError::NotFound(format!(
                    "original sender `@{parent_sender_name}` is no longer in the yard"
                )));
            }
        } else {
            let mut stmt = tx.prepare(
                "SELECT d.recipient_conv_id, d.recipient_epoch, m.name
                 FROM deliveries d
                 JOIN memberships m
                   ON m.conversation_id = d.recipient_conv_id AND m.epoch = d.recipient_epoch
                 WHERE d.msg_id = ?1 AND m.status IN ('active', 'offline')
                 ORDER BY m.name ASC",
            )?;
            let rows = stmt
                .query_map([&parent_msg_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .collect::<Result<Vec<(String, i64, String)>, _>>()?;
            reply_recipients.extend(rows);
        }

        let mut matched_group_names: Vec<String> = Vec::new();
        let mut extra_expanded_group = false;
        let mut extra_saw_all = false;
        if !extra_recipients.is_empty() {
            let resolved_extras = crate::m45a_store::resolve_recipients_with_groups_tx(
                tx,
                &crate::m45a_store::SenderPrincipal::Operator,
                extra_recipients,
                false,
            )?;
            extra_expanded_group = !resolved_extras.matched_group_names.is_empty();
            matched_group_names = resolved_extras.matched_group_names;
            extra_saw_all = extra_recipients
                .iter()
                .any(|t| matches!(t, callyard_protocol::RecipientTarget::All));
            for (cid, ep, nm, _) in resolved_extras.recipients {
                if !reply_recipients.iter().any(|r| r.0 == cid && r.1 == ep) {
                    reply_recipients.push((cid, ep, nm));
                }
            }
        }

        if reply_recipients.is_empty() {
            return Err(StoreError::NotFound(
                "no live or offline recipients available for operator reply".to_string(),
            ));
        }

        Ok((
            parent_msg_id,
            parent_short_id,
            parent_depth,
            reply_recipients,
            matched_group_names,
            extra_saw_all,
            extra_expanded_group,
        ))
    }

    /// Broker-authoritative preview of effective operator reply recipients and canonical
    /// `(conv_id, epoch)` digest (`H2`, `SIDEBAR_DESIGN_SPEC.md` §4.3).
    pub fn preview_operator_reply_tx(
        tx: &Transaction<'_>,
        target_short_id: &str,
        extra_recipients: &[callyard_protocol::RecipientTarget],
    ) -> Result<RecipientPreviewView, StoreError> {
        let (_, _, _, reply_recipients, _matched_group_names, extra_saw_all, extra_expanded_group) =
            Self::resolve_operator_reply_targets_tx(tx, target_short_id, extra_recipients)?;
        let is_broadcast = crate::m45a_store::is_final_set_broadcast_tx(
            tx,
            &crate::m45a_store::SenderPrincipal::Operator,
            &reply_recipients,
            extra_saw_all,
            extra_expanded_group,
        )?;
        let mut active_count = 0usize;
        let mut offline_count = 0usize;
        let mut resolved_tuples = Vec::with_capacity(reply_recipients.len());
        let mut resolved = Vec::with_capacity(reply_recipients.len());
        let mut recipients = Vec::with_capacity(reply_recipients.len());
        for (cid, ep, name) in reply_recipients {
            let status: String = tx
                .query_row(
                    "SELECT status FROM memberships WHERE conversation_id = ?1 AND epoch = ?2",
                    params![cid, ep],
                    |r| r.get(0),
                )
                .optional()?
                .unwrap_or_else(|| "offline".to_string());
            if status == "active" {
                active_count += 1;
            } else {
                offline_count += 1;
            }
            recipients.push(name.clone());
            resolved_tuples.push((cid.clone(), ep, name.clone(), status.clone()));
            resolved.push(ResolvedRecipientSummary {
                conversation_id: cid,
                membership_epoch: ep,
                name,
                status,
            });
        }
        let digest = crate::m45a_store::compute_recipient_digest(&resolved_tuples);
        Ok(RecipientPreviewView {
            recipients,
            active_count,
            offline_count,
            total_count: resolved.len(),
            is_broadcast,
            recipient_digest: digest,
            resolved,
        })
    }

    /// Creates an operator-origin Type-3 reply to an existing message (`ADR-0012` §6, `B5`/`B6`, `H2`).
    #[allow(clippy::too_many_lines, clippy::too_many_arguments)]
    pub fn record_operator_reply_tx(
        tx: &Transaction<'_>,
        target_short_id: &str,
        body: &str,
        extra_recipients: &[callyard_protocol::RecipientTarget],
        expected_recipient_digest: Option<&str>,
        limits: RateLimitPolicy,
        now: i64,
    ) -> Result<RecordedReply, StoreError> {
        let (
            parent_msg_id,
            parent_short_id,
            parent_depth,
            reply_recipients,
            matched_group_names,
            extra_saw_all,
            extra_expanded_group,
        ) = Self::resolve_operator_reply_targets_tx(tx, target_short_id, extra_recipients)?;

        if let Some(expected) = expected_recipient_digest {
            let tuples: Vec<(String, i64, String, String)> = reply_recipients
                .iter()
                .map(|(cid, ep, name)| (cid.clone(), *ep, name.clone(), String::new()))
                .collect();
            let actual = crate::m45a_store::compute_recipient_digest(&tuples);
            if actual != expected {
                return Err(StoreError::InvalidState(format!(
                    "recipient set changed since preview (expected {expected}, current {actual}); re-preview and retry"
                )));
            }
        }

        let is_broadcast = crate::m45a_store::is_final_set_broadcast_tx(
            tx,
            &crate::m45a_store::SenderPrincipal::Operator,
            &reply_recipients,
            extra_saw_all,
            extra_expanded_group,
        )?;
        crate::m45a_store::check_rate_limits_for_principal_tx(
            tx,
            &crate::m45a_store::SenderPrincipal::Operator,
            &reply_recipients,
            is_broadcast,
            parent_depth + 1,
            limits,
            now,
        )?;

        let created = Self::create_message_tx(
            tx,
            &CreateMessageParams {
                sender_conv_id: None,
                sender_epoch: None,
                sender_name: "callyard operator".to_string(),
                msg_type: MessageType::Reply,
                reply_to_msg_id: Some(parent_msg_id.clone()),
                causal_depth: parent_depth + 1,
                body: body.to_string(),
                recipients: reply_recipients.clone(),
                is_broadcast,
                brb_run_id: None,
                ttl_secs: is_broadcast.then_some(DEFAULT_BROADCAST_TTL_SECS),
                now,
            },
        )?;

        let recipient_conv_ids: Vec<&str> = reply_recipients
            .iter()
            .map(|(c, _, _)| c.as_str())
            .collect();
        let target_expr = created
            .recipient_names
            .iter()
            .map(|r| format!("@{r}"))
            .collect::<Vec<_>>()
            .join(" ");
        let body_preview: String = sanitize_inline_text(body)
            .chars()
            .map(|c| {
                if c == '\n' || c == '\r' || c == '\t' {
                    ' '
                } else {
                    c
                }
            })
            .take(256)
            .collect();
        Self::append_event_log_tx(
            tx,
            "message_replied",
            &serde_json::json!({
                "msg_id": created.msg_id,
                "short_id": created.short_id,
                "reply_to_msg_id": parent_msg_id,
                "reply_to_short_id": parent_short_id,
                "sender": "callyard operator",
                "sender_conv_id": serde_json::Value::Null,
                "sender_epoch": serde_json::Value::Null,
                "recipients": created.recipient_names,
                "recipient_conv_ids": recipient_conv_ids,
                "target_expr": target_expr,
                "group_names": matched_group_names,
                "closed_obligation": false,
                "to_operator_mailbox": false,
                "body_len": body.len(),
                "body_preview": body_preview,
            }),
            now,
        )?;

        // If replying to an `operator_mailbox` entry, mark it read automatically!
        let _ = tx.execute(
            "UPDATE operator_mailbox SET read_at = COALESCE(read_at, ?1) WHERE msg_id = ?2",
            params![now, parent_msg_id],
        );

        Ok(RecordedReply {
            msg_id: created.msg_id,
            short_id: created.short_id,
            reply_to_short_id: parent_short_id,
            delivery_ids: created.delivery_ids,
            recipient_names: created.recipient_names,
            closed_obligation: false,
        })
    }

    /// Loads a message by short ID with all recipient delivery views.
    ///
    /// Callers MUST enforce per-principal ACL before exposing body or delivery statuses.
    #[allow(clippy::too_many_lines, clippy::type_complexity)]
    pub fn load_message_by_short_id(
        &self,
        short_id: &str,
    ) -> Result<ShownMessageRecord, StoreError> {
        let conn = self.lock()?;
        let row: Option<(
            String,
            String,
            Option<String>,
            Option<i64>,
            String,
            i64,
            Option<String>,
            Option<String>,
            Option<i64>,
            i64,
        )> = conn
            .query_row(
                "SELECT m.msg_id, m.short_id, m.sender_conv_id, m.sender_epoch, m.sender_name,
                        m.msg_type, p.short_id, m.body, m.body_purged_at, m.created_at
                 FROM messages m
                 LEFT JOIN messages p ON p.msg_id = m.reply_to_msg_id
                 WHERE m.short_id = ?1",
                [short_id],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                        r.get(8)?,
                        r.get(9)?,
                    ))
                },
            )
            .optional()?;

        let Some((
            msg_id,
            short_id,
            sender_conv_id,
            sender_epoch,
            sender_name,
            msg_type_raw,
            reply_to_short_id,
            body,
            body_purged_at,
            created_at,
        )) = row
        else {
            let tombstoned: bool = conn
                .query_row(
                    "SELECT tombstoned_at IS NOT NULL FROM short_id_registry WHERE short_id = ?1",
                    [short_id],
                    |r| r.get(0),
                )
                .optional()?
                .unwrap_or(false);
            if tombstoned {
                return Err(StoreError::TombstonedId {
                    short_id: short_id.to_string(),
                });
            }
            return Err(StoreError::NotFound(format!(
                "message `{short_id}` not found"
            )));
        };

        let msg_type = MessageType::try_from(u8::try_from(msg_type_raw).unwrap_or(0))
            .map_err(|e| StoreError::InvalidState(e.to_string()))?;

        let mut stmt = conn.prepare(
            "SELECT d.delivery_id, m.name, d.recipient_epoch, d.status, d.held_paused, d.held_dnd,
                    d.attempt_count, d.uncertain_attempt_id, d.observed_at, d.replied_at,
                    rm.short_id
             FROM deliveries d
             JOIN memberships m
               ON m.conversation_id = d.recipient_conv_id AND m.epoch = d.recipient_epoch
             LEFT JOIN messages rm ON rm.msg_id = d.reply_msg_id
             WHERE d.msg_id = ?1
             ORDER BY d.recipient_seq ASC",
        )?;

        let deliveries = stmt
            .query_map([&msg_id], |r| {
                let status_str: String = r.get(3)?;
                let status = parse_delivery_status(&status_str).unwrap_or(DeliveryStatus::Unknown);
                let holds = HoldFlags {
                    paused: r.get::<_, i64>(4)? != 0,
                    dnd: r.get::<_, i64>(5)? != 0,
                };
                Ok(RecipientDeliveryView {
                    delivery_id: r.get(0)?,
                    recipient_name: r.get(1)?,
                    recipient_epoch: r.get(2)?,
                    status,
                    holds,
                    display_status: status.display_label(holds).to_string(),
                    attempt_count: r.get(6)?,
                    uncertain_attempt_id: r.get(7)?,
                    observed_at: r.get(8)?,
                    replied_at: r.get(9)?,
                    reply_short_id: r.get(10)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;

        Ok(ShownMessageRecord {
            msg_id,
            short_id,
            sender_conv_id,
            sender_epoch,
            sender_name,
            msg_type,
            reply_to_short_id,
            body,
            body_purged: body_purged_at.is_some(),
            created_at,
            deliveries,
        })
    }

    /// Checks whether `(conv_id, epoch)` is a frozen recipient of `msg_id` and returns their delivery hold flags.
    pub fn recipient_delivery_holds(
        &self,
        msg_id: &str,
        conv_id: &str,
        epoch: i64,
    ) -> Result<Option<(DeliveryStatus, HoldFlags)>, StoreError> {
        let conn = self.lock()?;
        let row: Option<(String, i64, i64)> = conn
            .query_row(
                "SELECT status, held_paused, held_dnd
                 FROM deliveries
                 WHERE msg_id = ?1 AND recipient_conv_id = ?2 AND recipient_epoch = ?3",
                params![msg_id, conv_id, epoch],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        match row {
            Some((s, hp, hd)) => Ok(Some((
                parse_delivery_status(&s)?,
                HoldFlags {
                    paused: hp != 0,
                    dnd: hd != 0,
                },
            ))),
            None => Ok(None),
        }
    }

    /// Fetches a bounded, cursor-paginated page of a member's inbox (unheld `stored`,
    /// `failed_retryable`, `unknown`, `accepted`, or `claimed`/`attempting` deliveries; excludes
    /// held mail identically to `show`), ordered by strict unique 4-tuple priority:
    /// - Tier 0: unfetched `stored`/`failed_retryable` (`operator_priority` first, oldest first)
    /// - Tier 1: `unknown` and in-flight `claimed`/`attempting` (`operator_priority` first, newest first)
    /// - Tier 2: already-fetched `stored`/`failed_retryable` (most recently fetched first, newest seq first)
    /// - Tier 3: `accepted` history (`operator_priority` first, newest first)
    ///
    /// Caps both item count (`MAX_INBOX_PAGE_ITEMS = 50`) and serialized JSON size
    /// (`MAX_INBOX_PAGE_BYTES = 512 KiB`) strictly below the 1 MiB RPC frame limit (`R4-H2`, `R5-M1`),
    /// stamps `inbox_fetched_at` ONLY on Tier-0 rows actually included in the returned page, and
    /// returns `has_more`, `remaining_count`, and an opaque deterministic `next_cursor`.
    #[allow(clippy::too_many_lines, clippy::type_complexity)]
    pub fn fetch_inbox(
        &self,
        conv_id: &str,
        epoch: i64,
        cursor: Option<&str>,
        now: i64,
    ) -> Result<InboxPage, StoreError> {
        const MAX_SINGLE_PREVIEW_BYTES: usize = 64 * 1024;
        let parsed_cursor = match cursor.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => Some(parse_inbox_cursor(raw)?),
            None => None,
        };
        let (has_cursor, c_tier, c_primary, c_lane, c_seq) = match parsed_cursor {
            Some((t, p, l, s)) => (1i64, t, p, l, s),
            None => (0i64, 0i64, 0i64, 0i64, 0i64),
        };

        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        // Expire any stale undelivered rows for this recipient before listing inbox (`M10`, `M3`).
        let expired_inbox = tx.execute(
            "UPDATE deliveries
             SET status = 'expired', held_paused = 0, held_dnd = 0, updated_at = ?1
             WHERE recipient_conv_id = ?2
               AND recipient_epoch = ?3
               AND status IN ('stored', 'failed_retryable')
               AND EXISTS (
                   SELECT 1 FROM messages m
                   WHERE m.msg_id = deliveries.msg_id AND m.expires_at <= ?1
               )",
            params![now, conv_id, epoch],
        )?;
        if expired_inbox > 0 {
            let _ = crate::m4_store::sync_closed_request_obligations_tx(&tx, now)?;
        }

        // Auto-drop any unsubmitted stale Type-2 owed reminders whose parent request was already
        // replied, closed, or expired so `callyard inbox` never serves obsolete reminders (`H2`).
        let _ =
            crate::m4_store::drop_stale_owed_reminders_for_recipient_tx(&tx, conv_id, epoch, now)?;

        let total_matching = usize::try_from(tx.query_row(
            "WITH ranked AS (
                 SELECT
                     CASE
                       WHEN d.status IN ('stored', 'failed_retryable') AND d.inbox_fetched_at IS NULL THEN 0
                       WHEN d.status IN ('unknown', 'claimed', 'attempting') THEN 1
                       WHEN d.status IN ('stored', 'failed_retryable') AND d.inbox_fetched_at IS NOT NULL THEN 2
                       ELSE 3
                     END AS tier,
                     CASE
                       WHEN d.status IN ('stored', 'failed_retryable') AND d.inbox_fetched_at IS NOT NULL
                         THEN -COALESCE(d.inbox_fetched_at, d.updated_at)
                       ELSE 0
                     END AS primary_ord,
                     CASE d.lane WHEN 'operator_priority' THEN 0 ELSE 1 END AS lane_rank,
                     CASE
                       WHEN d.status IN ('stored', 'failed_retryable') AND d.inbox_fetched_at IS NULL
                         THEN d.recipient_seq
                       ELSE -d.recipient_seq
                     END AS seq_ord
                 FROM deliveries d
                 JOIN messages m ON m.msg_id = d.msg_id
                 WHERE d.recipient_conv_id = ?1
                   AND d.recipient_epoch = ?2
                   AND d.status IN ('stored', 'claimed', 'attempting', 'failed_retryable', 'unknown', 'accepted')
                   AND d.held_paused = 0
                   AND d.held_dnd = 0
                   AND (d.status NOT IN ('stored', 'failed_retryable') OR m.expires_at > ?3)
             )
             SELECT COUNT(*)
             FROM ranked
             WHERE ?4 = 0 OR (tier, primary_ord, lane_rank, seq_ord) > (?5, ?6, ?7, ?8)",
            params![conv_id, epoch, now, has_cursor, c_tier, c_primary, c_lane, c_seq],
            |r| r.get::<_, i64>(0),
        )?)
        .unwrap_or(0);

        let limit_i64 = i64::try_from(MAX_INBOX_PAGE_ITEMS).unwrap_or(50);
        let mut stmt = tx.prepare(
            "WITH ranked AS (
                 SELECT
                     d.delivery_id, m.msg_id, m.short_id, m.sender_conv_id, m.sender_name, m.msg_type,
                     p.short_id AS reply_to_short_id, d.status, d.held_paused, d.held_dnd,
                     COALESCE(m.body, '') AS body, m.created_at, d.inbox_fetched_at,
                     CASE
                       WHEN d.status IN ('stored', 'failed_retryable') AND d.inbox_fetched_at IS NULL THEN 0
                       WHEN d.status IN ('unknown', 'claimed', 'attempting') THEN 1
                       WHEN d.status IN ('stored', 'failed_retryable') AND d.inbox_fetched_at IS NOT NULL THEN 2
                       ELSE 3
                     END AS tier,
                     CASE
                       WHEN d.status IN ('stored', 'failed_retryable') AND d.inbox_fetched_at IS NOT NULL
                         THEN -COALESCE(d.inbox_fetched_at, d.updated_at)
                       ELSE 0
                     END AS primary_ord,
                     CASE d.lane WHEN 'operator_priority' THEN 0 ELSE 1 END AS lane_rank,
                     CASE
                       WHEN d.status IN ('stored', 'failed_retryable') AND d.inbox_fetched_at IS NULL
                         THEN d.recipient_seq
                       ELSE -d.recipient_seq
                     END AS seq_ord
                 FROM deliveries d
                 JOIN messages m ON m.msg_id = d.msg_id
                 LEFT JOIN messages p ON p.msg_id = m.reply_to_msg_id
                 WHERE d.recipient_conv_id = ?1
                   AND d.recipient_epoch = ?2
                   AND d.status IN ('stored', 'claimed', 'attempting', 'failed_retryable', 'unknown', 'accepted')
                   AND d.held_paused = 0
                   AND d.held_dnd = 0
                   AND (d.status NOT IN ('stored', 'failed_retryable') OR m.expires_at > ?3)
             )
             SELECT delivery_id, msg_id, short_id, sender_conv_id, sender_name, msg_type, reply_to_short_id,
                    status, held_paused, held_dnd, body, created_at, inbox_fetched_at,
                    tier, primary_ord, lane_rank, seq_ord
             FROM ranked
             WHERE ?4 = 0 OR (tier, primary_ord, lane_rank, seq_ord) > (?5, ?6, ?7, ?8)
             ORDER BY tier ASC, primary_ord ASC, lane_rank ASC, seq_ord ASC
             LIMIT ?9",
        )?;

        let mut items = Vec::new();
        let mut fetched_ids = Vec::new();
        let mut last_key: Option<(i64, i64, i64, i64)> = None;
        let mut total_bytes = 2usize; // JSON array `[]`
        let rows = stmt
            .query_map(
                params![
                    conv_id, epoch, now, has_cursor, c_tier, c_primary, c_lane, c_seq, limit_i64
                ],
                |r| {
                    let status_str: String = r.get(7)?;
                    let status =
                        parse_delivery_status(&status_str).unwrap_or(DeliveryStatus::Unknown);
                    let holds = HoldFlags {
                        paused: r.get::<_, i64>(8)? != 0,
                        dnd: r.get::<_, i64>(9)? != 0,
                    };
                    let msg_type =
                        MessageType::try_from(u8::try_from(r.get::<_, i64>(5)?).unwrap_or(1))
                            .unwrap_or(MessageType::Fyi);
                    let delivery_id: String = r.get(0)?;
                    let msg_id: String = r.get(1)?;
                    let short_id: String = r.get(2)?;
                    let sender_conv_id: Option<String> = r.get(3)?;
                    let sender_name: String = r.get(4)?;
                    let reply_to_short_id: Option<String> = r.get(6)?;
                    let body: String = r.get(10)?;
                    let created_at: i64 = r.get(11)?;
                    let already_fetched: bool = r.get::<_, Option<i64>>(12)?.is_some();
                    let key = (
                        r.get::<_, i64>(13)?,
                        r.get::<_, i64>(14)?,
                        r.get::<_, i64>(15)?,
                        r.get::<_, i64>(16)?,
                    );
                    Ok((
                        delivery_id,
                        msg_id,
                        short_id,
                        sender_conv_id,
                        sender_name,
                        msg_type,
                        reply_to_short_id,
                        status,
                        holds,
                        body,
                        created_at,
                        already_fetched,
                        key,
                    ))
                },
            )?
            .collect::<Result<Vec<_>, _>>()?;
        drop(stmt);

        for (
            delivery_id,
            msg_id,
            short_id,
            sender_conv_id,
            sender_name,
            msg_type,
            reply_to_short_id,
            status,
            holds,
            body,
            created_at,
            already_fetched,
            key,
        ) in rows
        {
            let mut rendered_preview = format_message_envelope(
                sender_conv_id.is_none(),
                &sender_name,
                &short_id,
                msg_type,
                reply_to_short_id.as_deref(),
                &[],
                &body,
                DEFAULT_INLINE_BODY_LIMIT,
            );
            if rendered_preview.len() > MAX_SINGLE_PREVIEW_BYTES {
                let mut end = MAX_SINGLE_PREVIEW_BYTES;
                while end > 0 && !rendered_preview.is_char_boundary(end) {
                    end -= 1;
                }
                rendered_preview.truncate(end);
                let _ = std::fmt::Write::write_fmt(
                    &mut rendered_preview,
                    format_args!("\n  | ... (run `callyard show {short_id}`)"),
                );
            }
            let item = InboxItem {
                delivery_id: delivery_id.clone(),
                msg_id,
                short_id,
                sender_name,
                msg_type,
                reply_to_short_id,
                status,
                holds,
                display_status: status.display_label(holds).to_string(),
                rendered_preview,
                created_at,
            };
            let comma_bytes = usize::from(!items.is_empty());
            let item_bytes =
                serde_json::to_vec(&item).map_or(item.rendered_preview.len() + 256, |v| v.len());
            if !items.is_empty()
                && total_bytes
                    .saturating_add(comma_bytes)
                    .saturating_add(item_bytes)
                    > MAX_INBOX_PAGE_BYTES
            {
                break;
            }
            total_bytes = total_bytes
                .saturating_add(comma_bytes)
                .saturating_add(item_bytes);
            if !already_fetched
                && matches!(
                    status,
                    DeliveryStatus::Stored | DeliveryStatus::FailedRetryable
                )
            {
                fetched_ids.push(delivery_id);
            }
            last_key = Some(key);
            items.push(item);
        }

        for id in &fetched_ids {
            tx.execute(
                "UPDATE deliveries
                 SET inbox_fetched_at = COALESCE(inbox_fetched_at, ?1), updated_at = ?1
                 WHERE delivery_id = ?2",
                params![now, id],
            )?;
        }

        tx.commit()?;
        let remaining_count = total_matching.saturating_sub(items.len());
        let has_more = remaining_count > 0;
        let next_cursor = if has_more {
            last_key.map(|(t, p, l, s)| format!("{t}:{p}:{l}:{s}"))
        } else {
            None
        };
        Ok(InboxPage {
            items,
            has_more,
            remaining_count,
            next_cursor,
        })
    }

    // -----------------------------------------------------------------------
    // Delivery Worker State Machine & Crash Recovery (`ADR-0004`)
    // -----------------------------------------------------------------------

    /// Runs crash recovery on daemon startup (`ADR-0004`):
    /// - `claimed -> stored` (zero native I/O occurred; safe to reclaim)
    /// - `attempting -> unknown` (native I/O may have occurred; NEVER auto-retry!)
    pub fn recover_on_startup(
        &self,
        new_daemon_gen: i64,
        now: i64,
    ) -> Result<RecoveryReport, StoreError> {
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let reclaimed_to_stored = tx.execute(
            "UPDATE deliveries
             SET status = 'stored',
                 claim_owner = NULL,
                 daemon_gen = NULL,
                 expected_attachment_gen = NULL,
                 updated_at = ?1
             WHERE status = 'claimed'
               AND (daemon_gen IS NULL OR daemon_gen < ?2)",
            params![now, new_daemon_gen],
        )?;

        // Collect any `attempting` deliveries transitioning to `unknown` on crash recovery so
        // we append their `delivery_unknown` events inside the exact recovery transaction (`B8`).
        let recovered_unknown_ids: Vec<String> = {
            let mut stmt = tx.prepare(
                "SELECT delivery_id FROM deliveries
                 WHERE status = 'attempting'
                   AND (daemon_gen IS NULL OR daemon_gen < ?1)",
            )?;
            stmt.query_map([new_daemon_gen], |r| r.get(0))?
                .collect::<Result<Vec<_>, _>>()?
        };

        let marked_unknown = tx.execute(
            "UPDATE deliveries
             SET status = 'unknown',
                 uncertain_attempt_id = COALESCE(uncertain_attempt_id, attempt_id),
                 uncertain_at = COALESCE(uncertain_at, ?1),
                 claim_owner = NULL,
                 last_error = COALESCE(last_error, 'daemon crashed after committing attempting'),
                 updated_at = ?1
             WHERE status = 'attempting'
               AND (daemon_gen IS NULL OR daemon_gen < ?2)",
            params![now, new_daemon_gen],
        )?;
        for dlv_id in &recovered_unknown_ids {
            append_delivery_event_tx(&tx, dlv_id, "delivery_unknown", "unknown", now)?;
        }

        // Also mark any in-flight `'dispatching'` alerts as `'dispatch_uncertain'` on crash
        // recovery so external OS/host notifications are never auto-replayed (`Add-H2`).
        let _ = Self::recover_alerts_on_startup_tx(&tx, now)?;

        tx.commit()?;
        Ok(RecoveryReport {
            reclaimed_to_stored,
            marked_unknown,
        })
    }

    /// Claims the next eligible delivery for dispatch (1 envelope per submission):
    /// - Optionally restricts to `lane_filter` (allowing dedicated `operator_priority` and `peer`
    ///   workers so a stalled peer cannot delay Type-5 operator notices, `H3`).
    /// - Skips deliveries already fetched via `callyard inbox` (`inbox_fetched_at IS NOT NULL`, `M1`).
    /// - Enforces strict per-recipient `recipient_seq` ordering within each lane while ordering
    ///   fresh / least-recently-attempted deliveries first (`COALESCE(last_attempt_at, 0) ASC`) so
    ///   a retrying recipient cannot starve healthy recipients (`H3`).
    /// - Skips held (`held_paused` / `held_dnd`), offline, or `next_retry_at > now` deliveries.
    #[allow(clippy::too_many_lines, clippy::type_complexity)]
    pub fn claim_next_delivery(
        &self,
        claim_owner: &str,
        daemon_gen: i64,
        now: i64,
        lane_filter: Option<DeliveryLane>,
    ) -> Result<Option<ClaimedDelivery>, StoreError> {
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let lane_param = lane_filter.map(DeliveryLane::as_str);

        // Expire any stale un-claimed deliveries whose message TTL has elapsed (`SPEC.md` L36/L45, `M10`, `M3`).
        let expired_now = tx.execute(
            "UPDATE deliveries
             SET status = 'expired', held_paused = 0, held_dnd = 0, updated_at = ?1
             WHERE status IN ('stored', 'failed_retryable')
               AND EXISTS (
                   SELECT 1 FROM messages m
                   WHERE m.msg_id = deliveries.msg_id AND m.expires_at <= ?1
               )",
            [now],
        )?;
        if expired_now > 0 {
            let _ = crate::m4_store::sync_closed_request_obligations_tx(&tx, now)?;
        }

        let yard_paused: bool = tx
            .query_row("SELECT value FROM meta WHERE key = 'paused'", [], |r| {
                r.get::<_, String>(0)
            })
            .optional()?
            .as_deref()
            == Some("1");
        if yard_paused && lane_filter == Some(DeliveryLane::Peer) {
            tx.commit()?;
            return Ok(None);
        }

        // Find the first eligible unheld, non-inbox-fetched delivery for an active membership with
        // an active attachment, prioritizing `operator_priority` and fresh/least-recently-tried mail.
        // Peer deliveries are blocked whenever `yard_paused == true` OR `m.dnd_until > now`,
        // while `operator_priority` bypasses both pause and DND (`H1`)!
        let candidate: Option<(String, String, i64, String, i64, i64, String, i64, i64)> = tx
            .query_row(
                "SELECT d.delivery_id, d.recipient_conv_id, d.recipient_epoch, d.lane,
                        d.recipient_seq, a.attachment_gen, a.attachment_id, a.root_pid, d.attempt_count
                 FROM deliveries d
                 JOIN messages msg ON msg.msg_id = d.msg_id
                 JOIN memberships m
                   ON m.conversation_id = d.recipient_conv_id AND m.epoch = d.recipient_epoch
                 JOIN attachments a
                   ON a.conversation_id = d.recipient_conv_id AND a.active = 1
                 WHERE m.status = 'active'
                   AND msg.body IS NOT NULL
                   AND d.held_paused = 0
                   AND d.held_dnd = 0
                   AND d.inbox_fetched_at IS NULL
                   AND (d.lane = 'operator_priority' OR (?3 = 0 AND (m.dnd_until IS NULL OR m.dnd_until <= ?1)))
                   AND (?2 IS NULL OR d.lane = ?2)
                   AND (
                       d.status = 'stored'
                       OR (d.status = 'failed_retryable' AND COALESCE(d.next_retry_at, 0) <= ?1)
                   )
                   AND NOT EXISTS (
                       SELECT 1 FROM deliveries earlier
                       WHERE earlier.recipient_conv_id = d.recipient_conv_id
                         AND earlier.recipient_epoch = d.recipient_epoch
                         AND earlier.lane = d.lane
                         AND earlier.recipient_seq < d.recipient_seq
                         AND earlier.status IN ('stored', 'claimed', 'attempting', 'failed_retryable')
                         AND earlier.held_paused = 0
                         AND earlier.held_dnd = 0
                         AND earlier.inbox_fetched_at IS NULL
                   )
                 ORDER BY CASE d.lane WHEN 'operator_priority' THEN 0 ELSE 1 END,
                          COALESCE(d.last_attempt_at, 0) ASC,
                          d.created_at ASC,
                          d.recipient_seq ASC
                 LIMIT 1",
                params![now, lane_param, i64::from(yard_paused)],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                        r.get(8)?,
                    ))
                },
            )
            .optional()?;

        let Some((
            delivery_id,
            _conv_id,
            _epoch,
            lane_str,
            recipient_seq,
            expected_attachment_gen,
            attachment_id,
            root_pid_i64,
            attempt_count,
        )) = candidate
        else {
            if expired_now > 0 {
                tx.commit()?;
            }
            return Ok(None);
        };

        let updated = tx.execute(
            "UPDATE deliveries
             SET status = 'claimed',
                 claim_owner = ?1,
                 daemon_gen = ?2,
                 expected_attachment_gen = ?3,
                 updated_at = ?4
             WHERE delivery_id = ?5
               AND status IN ('stored', 'failed_retryable')
               AND held_paused = 0
               AND held_dnd = 0
               AND inbox_fetched_at IS NULL",
            params![
                claim_owner,
                daemon_gen,
                expected_attachment_gen,
                now,
                delivery_id
            ],
        )?;

        if updated != 1 {
            return Ok(None);
        }

        let (
            msg_id,
            short_id,
            sender_conv_id,
            sender_name,
            msg_type_raw,
            reply_to_short_id,
            body,
            recipient_conv_id,
            recipient_epoch,
            recipient_name,
            harness,
            native_session_id,
            endpoint_meta_json,
            compaction_epoch,
            guidance_delivered_epoch,
        ): (
            String,
            String,
            Option<String>,
            String,
            i64,
            Option<String>,
            String,
            String,
            i64,
            String,
            String,
            String,
            String,
            i64,
            i64,
        ) = tx.query_row(
            "SELECT m.msg_id, m.short_id, m.sender_conv_id, m.sender_name, m.msg_type, p.short_id,
                    COALESCE(m.body, ''), d.recipient_conv_id, d.recipient_epoch,
                    mem.name, c.harness, c.native_id, a.endpoint_meta_json,
                    mem.compaction_epoch, mem.guidance_delivered_epoch
             FROM deliveries d
             JOIN messages m ON m.msg_id = d.msg_id
             LEFT JOIN messages p ON p.msg_id = m.reply_to_msg_id
             JOIN memberships mem
               ON mem.conversation_id = d.recipient_conv_id AND mem.epoch = d.recipient_epoch
             JOIN conversations c ON c.conversation_id = d.recipient_conv_id
             JOIN attachments a ON a.attachment_id = ?1
             WHERE d.delivery_id = ?2",
            params![attachment_id, delivery_id],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                    r.get(8)?,
                    r.get(9)?,
                    r.get(10)?,
                    r.get(11)?,
                    r.get(12)?,
                    r.get(13)?,
                    r.get(14)?,
                ))
            },
        )?;

        let mut others_stmt = tx.prepare(
            "SELECT mem.name
             FROM deliveries d
             JOIN memberships mem
               ON mem.conversation_id = d.recipient_conv_id AND mem.epoch = d.recipient_epoch
             WHERE d.msg_id = ?1
               AND NOT (d.recipient_conv_id = ?2 AND d.recipient_epoch = ?3)
             ORDER BY mem.name ASC",
        )?;
        let other_recipients = others_stmt
            .query_map(params![msg_id, recipient_conv_id, recipient_epoch], |r| {
                r.get(0)
            })?
            .collect::<Result<Vec<String>, _>>()?;
        drop(others_stmt);

        let compaction_marker = latest_compaction_marker_for_epoch_conn(
            &tx,
            &recipient_conv_id,
            recipient_epoch,
            compaction_epoch,
        )?;

        tx.commit()?;

        let msg_type = MessageType::try_from(u8::try_from(msg_type_raw).unwrap_or(1))
            .map_err(|e| StoreError::InvalidState(e.to_string()))?;
        let endpoint_meta: serde_json::Value =
            serde_json::from_str(&endpoint_meta_json).unwrap_or(serde_json::Value::Null);

        Ok(Some(ClaimedDelivery {
            delivery_id,
            msg_id,
            short_id,
            sender_conv_id,
            sender_name,
            msg_type,
            reply_to_short_id,
            other_recipients,
            body,
            recipient_conv_id,
            recipient_epoch,
            recipient_name,
            recipient_seq,
            lane: DeliveryLane::parse(&lane_str)?,
            expected_attachment_gen,
            attachment_id,
            root_pid: u32::try_from(root_pid_i64).unwrap_or(0),
            attempt_count,
            harness,
            native_session_id,
            endpoint_meta,
            compaction_epoch,
            guidance_delivered_epoch,
            compaction_marker,
        }))
    }

    /// Commits `Claimed -> Attempting` strictly BEFORE any native harness I/O (`ADR-0004`),
    /// verifying inside the transaction that the membership is still `active`, holds are still
    /// clear, and the active attachment's `attachment_gen` matches `expected_attachment_gen`.
    ///
    /// Returns `Ok(true)` if `attempting` was durably committed, `Ok(false)` if fenced out
    /// (e.g. `leave`, reattach, `pause`, `dnd`, or concurrent `replied` won the race).
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub fn commit_attempting(
        &self,
        delivery_id: &str,
        claim_owner: &str,
        daemon_gen: i64,
        expected_attachment_gen: i64,
        attempt_id: &str,
        rendered_envelope_sha256: &str,
        now: i64,
    ) -> Result<bool, StoreError> {
        type AttemptingRow = (String, i64, String, String, String, i64, i64, Option<i64>);
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let row: Option<AttemptingRow> = tx
            .query_row(
                "SELECT d.recipient_conv_id, d.recipient_epoch, d.lane, d.status, d.msg_id,
                        d.held_paused, d.held_dnd, d.inbox_fetched_at
                 FROM deliveries d
                 WHERE d.delivery_id = ?1
                   AND d.claim_owner = ?2
                   AND d.daemon_gen = ?3",
                params![delivery_id, claim_owner, daemon_gen],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                    ))
                },
            )
            .optional()?;

        let Some((
            conv_id,
            epoch,
            lane_str,
            status_str,
            msg_id,
            held_paused,
            held_dnd,
            inbox_fetched_at,
        )) = row
        else {
            return Ok(false);
        };
        if status_str != "claimed" {
            return Ok(false);
        }

        // Fence out expired deliveries before native submission (`M2b`, `M3`).
        let expired: bool = tx
            .query_row(
                "SELECT expires_at <= ?1 FROM messages WHERE msg_id = ?2",
                params![now, msg_id],
                |r| r.get(0),
            )
            .unwrap_or(false);
        if expired {
            tx.execute(
                "UPDATE deliveries
                 SET status = 'expired', held_paused = 0, held_dnd = 0, claim_owner = NULL,
                     daemon_gen = NULL, expected_attachment_gen = NULL, updated_at = ?1
                 WHERE delivery_id = ?2 AND status = 'claimed'",
                params![now, delivery_id],
            )?;
            let _ = crate::m4_store::sync_closed_request_obligations_tx(&tx, now)?;
            tx.commit()?;
            return Ok(false);
        }

        // Atomic pre-submission guard for Type-2 owed reminders INSIDE the same IMMEDIATE tx as
        // `commit_attempting` so a concurrent reply can NEVER commit between the check and
        // `status = 'attempting'` (`H2`, `M4-04`)!
        if crate::m4_store::drop_if_stale_owed_reminder_tx(&tx, delivery_id, &msg_id, now)? {
            tx.commit()?;
            return Ok(false);
        }

        let yard_paused = lane_str == "peer"
            && tx
                .query_row("SELECT value FROM meta WHERE key = 'paused'", [], |r| {
                    r.get::<_, String>(0)
                })
                .optional()?
                .as_deref()
                == Some("1");
        let member_dnd_active = lane_str == "peer"
            && tx
                .query_row(
                    "SELECT m.dnd_until FROM memberships m
                     WHERE m.conversation_id = ?1 AND m.epoch = ?2",
                    params![conv_id, epoch],
                    |r| r.get::<_, Option<i64>>(0),
                )
                .optional()?
                .flatten()
                .is_some_and(|u| u > now);

        // Revalidate BOTH live `yard_paused` and live `memberships.dnd_until > now` inside
        // `commit_attempting` (`H1`, `M1`, `M2`, `M2b-04`, `M9`).
        let effective_held_paused = i64::from(yard_paused);
        let effective_held_dnd = i64::from(member_dnd_active);
        if yard_paused || member_dnd_active || inbox_fetched_at.is_some() {
            tx.execute(
                "UPDATE deliveries
                 SET status = 'stored', held_paused = ?1, held_dnd = ?2, claim_owner = NULL,
                     daemon_gen = NULL, expected_attachment_gen = NULL, updated_at = ?3
                 WHERE delivery_id = ?4 AND status = 'claimed'",
                params![effective_held_paused, effective_held_dnd, now, delivery_id],
            )?;
            tx.commit()?;
            return Ok(false);
        }
        if held_paused != 0 || held_dnd != 0 {
            tx.execute(
                "UPDATE deliveries SET held_paused = 0, held_dnd = 0, updated_at = ?1
                 WHERE delivery_id = ?2 AND status = 'claimed'",
                params![now, delivery_id],
            )?;
        }

        // Verify membership is still active AND active attachment_gen matches expected_attachment_gen.
        let still_live: bool = tx.query_row(
            "SELECT EXISTS(
                SELECT 1
                FROM memberships m
                JOIN attachments a ON a.conversation_id = m.conversation_id AND a.active = 1
                WHERE m.conversation_id = ?1
                  AND m.epoch = ?2
                  AND m.status = 'active'
                  AND a.attachment_gen = ?3
            )",
            params![conv_id, epoch, expected_attachment_gen],
            |r| r.get(0),
        )?;

        if !still_live {
            // Re-park cleanly if still claimed and membership simply reattached; if left, leave_tx already dropped it.
            tx.execute(
                "UPDATE deliveries
                 SET status = 'stored', claim_owner = NULL, daemon_gen = NULL,
                     expected_attachment_gen = NULL, updated_at = ?1
                 WHERE delivery_id = ?2 AND status = 'claimed'",
                params![now, delivery_id],
            )?;
            tx.commit()?;
            return Ok(false);
        }

        tx.execute(
            "UPDATE deliveries
             SET status = 'attempting',
                 attempt_id = ?1,
                 attempt_count = attempt_count + 1,
                 last_attempt_at = ?2,
                 rendered_envelope_sha256 = ?3,
                 updated_at = ?2
             WHERE delivery_id = ?4
               AND status = 'claimed'
               AND claim_owner = ?5
               AND daemon_gen = ?6",
            params![
                attempt_id,
                now,
                rendered_envelope_sha256,
                delivery_id,
                claim_owner,
                daemon_gen
            ],
        )?;

        if self
            .fail_next_attempting_commit
            .swap(false, Ordering::SeqCst)
        {
            // Explicit rollback before commit — simulates SQLite disk/commit failure.
            drop(tx);
            return Err(StoreError::InjectedFault(
                "simulated attempting commit failure".to_string(),
            ));
        }

        append_delivery_event_tx(&tx, delivery_id, "delivery_attempting", "attempting", now)?;
        tx.commit()?;
        Ok(true)
    }

    /// Reverts a `claimed` delivery back to `stored` when fenced out before `attempting`.
    pub fn revert_claim_to_stored(
        &self,
        delivery_id: &str,
        claim_owner: &str,
        daemon_gen: i64,
        now: i64,
    ) -> Result<(), StoreError> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE deliveries
             SET status = 'stored', claim_owner = NULL, daemon_gen = NULL,
                 expected_attachment_gen = NULL, updated_at = ?1
             WHERE delivery_id = ?2 AND status = 'claimed'
               AND claim_owner = ?3 AND daemon_gen = ?4",
            params![now, delivery_id, claim_owner, daemon_gen],
        )?;
        Ok(())
    }

    /// Records a clean native acceptance (`Attempting -> Accepted`), NEVER overwriting `Replied`.
    pub fn record_attempt_accepted(
        &self,
        delivery_id: &str,
        attempt_id: &str,
        native_corr_id: Option<&str>,
        now: i64,
    ) -> Result<DeliveryStatus, StoreError> {
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let cur: Option<String> = tx
            .query_row(
                "SELECT status FROM deliveries WHERE delivery_id = ?1",
                [delivery_id],
                |r| r.get(0),
            )
            .optional()?;
        let cur_status = parse_delivery_status(
            cur.as_deref()
                .ok_or_else(|| StoreError::NotFound(format!("delivery `{delivery_id}`")))?,
        )?;

        if cur_status == DeliveryStatus::Accepted {
            tx.execute(
                "UPDATE deliveries
                 SET native_corr_id = COALESCE(native_corr_id, ?1),
                     claim_owner = NULL,
                     updated_at = ?2
                 WHERE delivery_id = ?3",
                params![native_corr_id, now, delivery_id],
            )?;
            let _ = crate::m4_store::start_owed_reminder_clock_tx(&tx, delivery_id, now)?;
            tx.commit()?;
            return Ok(DeliveryStatus::Accepted);
        }

        if cur_status == DeliveryStatus::Replied {
            // Reply beat the worker: preserve `Replied` while still recording native correlation!
            tx.execute(
                "UPDATE deliveries
                 SET native_corr_id = COALESCE(native_corr_id, ?1),
                     observed_at = COALESCE(observed_at, ?2),
                     observed_attempt_id = COALESCE(observed_attempt_id, ?3),
                     updated_at = ?2
                 WHERE delivery_id = ?4",
                params![native_corr_id, now, attempt_id, delivery_id],
            )?;
            tx.commit()?;
            return Ok(DeliveryStatus::Replied);
        }

        let updated = tx.execute(
            "UPDATE deliveries
             SET status = 'accepted',
                 native_corr_id = COALESCE(?1, native_corr_id),
                 claim_owner = NULL,
                 last_error = NULL,
                 updated_at = ?2
             WHERE delivery_id = ?3
               AND status = 'attempting'
               AND attempt_id = ?4",
            params![native_corr_id, now, delivery_id, attempt_id],
        )?;
        if updated != 1 {
            return Err(StoreError::InvalidState(format!(
                "delivery `{delivery_id}` was not in `attempting` for attempt `{attempt_id}` (status={cur_status:?})"
            )));
        }
        let _ = crate::m4_store::start_owed_reminder_clock_tx(&tx, delivery_id, now)?;
        append_delivery_event_tx(&tx, delivery_id, "delivery_accepted", "accepted", now)?;
        tx.commit()?;
        Ok(DeliveryStatus::Accepted)
    }

    /// Immediately makes any `failed_retryable` deliveries for `conv_id` eligible for retry
    /// (called when previously missing transient credentials such as `agy` LS creds arrive).
    pub fn nudge_retryable_deliveries_for_conversation(
        &self,
        conv_id: &str,
        now: i64,
    ) -> Result<usize, StoreError> {
        let conn = self.lock()?;
        let n = conn.execute(
            "UPDATE deliveries
             SET next_retry_at = ?1, updated_at = ?1
             WHERE recipient_conv_id = ?2
               AND status = 'failed_retryable'
               AND (next_retry_at IS NULL OR next_retry_at > ?1)",
            params![now, conv_id],
        )?;
        Ok(n)
    }

    /// Records a retryable pre-submission error (`Attempting -> FailedRetryable`), never overwriting `Replied`.
    #[allow(clippy::too_many_lines)]
    pub fn record_attempt_retryable(
        &self,
        delivery_id: &str,
        attempt_id: &str,
        reason: &str,
        next_retry_at: i64,
        now: i64,
    ) -> Result<DeliveryStatus, StoreError> {
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let row: Option<(String, String, i64)> = tx
            .query_row(
                "SELECT status, recipient_conv_id, recipient_epoch
                 FROM deliveries WHERE delivery_id = ?1",
                [delivery_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((cur, recipient_conv_id, recipient_epoch)) = row else {
            return Err(StoreError::NotFound(format!("delivery `{delivery_id}`")));
        };
        let cur_status = parse_delivery_status(&cur)?;

        if cur_status == DeliveryStatus::Accepted {
            tx.execute(
                "UPDATE deliveries SET claim_owner = NULL, updated_at = ?1 WHERE delivery_id = ?2",
                params![now, delivery_id],
            )?;
            tx.commit()?;
            return Ok(DeliveryStatus::Accepted);
        }

        if cur_status == DeliveryStatus::Replied {
            tx.execute(
                "UPDATE deliveries SET last_error = COALESCE(last_error, ?1), updated_at = ?2 WHERE delivery_id = ?3",
                params![reason, now, delivery_id],
            )?;
            tx.commit()?;
            return Ok(DeliveryStatus::Replied);
        }

        // If the recipient already left the yard while this attempt was rejected pre-queue,
        // drop the delivery cleanly instead of leaving it retryable!
        let recipient_left: bool = tx
            .query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM memberships
                    WHERE conversation_id = ?1 AND epoch = ?2 AND status = 'left'
                )",
                params![recipient_conv_id, recipient_epoch],
                |r| r.get(0),
            )
            .unwrap_or(false);
        let (target_status, target_status_str) = if recipient_left {
            (DeliveryStatus::Dropped, "dropped")
        } else {
            (DeliveryStatus::FailedRetryable, "failed_retryable")
        };

        // Recompute BOTH orthogonal hold flags (`held_paused`, `held_dnd`) from current global
        // pause state and live `memberships.dnd_until > now` so enabling DND or pause between
        // native handoff and a retryable NACK NEVER loses holds (`H1`, `Low #4`)!
        let (mark_held_paused, mark_held_dnd): (i64, i64) = if recipient_left {
            (0, 0)
        } else {
            let is_peer_and_paused: bool = tx
                .query_row(
                    "SELECT d.lane = 'peer' AND COALESCE((SELECT value FROM meta WHERE key = 'paused'), '0') = '1'
                     FROM deliveries d WHERE d.delivery_id = ?1",
                    [delivery_id],
                    |r| r.get(0),
                )
                .unwrap_or(false);
            let is_peer_and_dnd: bool = tx
                .query_row(
                    "SELECT d.lane = 'peer' AND EXISTS(
                         SELECT 1 FROM memberships m
                         WHERE m.conversation_id = d.recipient_conv_id
                           AND m.epoch = d.recipient_epoch
                           AND m.status IN ('active', 'offline')
                           AND m.dnd_until IS NOT NULL
                           AND m.dnd_until > ?2
                     )
                     FROM deliveries d WHERE d.delivery_id = ?1",
                    params![delivery_id, now],
                    |r| r.get(0),
                )
                .unwrap_or(false);
            (i64::from(is_peer_and_paused), i64::from(is_peer_and_dnd))
        };

        let updated = tx.execute(
            "UPDATE deliveries
             SET status = ?1,
                 held_paused = ?7,
                 held_dnd = ?8,
                 claim_owner = NULL,
                 next_retry_at = ?2,
                 last_error = ?3,
                 updated_at = ?4
             WHERE delivery_id = ?5
               AND status = 'attempting'
               AND attempt_id = ?6",
            params![
                target_status_str,
                if recipient_left {
                    None
                } else {
                    Some(next_retry_at)
                },
                reason,
                now,
                delivery_id,
                attempt_id,
                mark_held_paused,
                mark_held_dnd
            ],
        )?;
        if updated != 1 {
            return Err(StoreError::InvalidState(format!(
                "delivery `{delivery_id}` was not in `attempting` for attempt `{attempt_id}` (status={cur_status:?})"
            )));
        }
        if recipient_left {
            let _ = crate::m4_store::sync_closed_request_obligations_tx(&tx, now)?;
        }
        let msg_id_for_ev: Option<String> = tx
            .query_row(
                "SELECT msg_id FROM deliveries WHERE delivery_id = ?1",
                [delivery_id],
                |r| r.get(0),
            )
            .optional()?;
        let ev_kind = if recipient_left {
            "delivery_dropped"
        } else {
            "delivery_retryable"
        };
        Self::append_event_log_tx(
            &tx,
            ev_kind,
            &serde_json::json!({
                "delivery_id": delivery_id,
                "attempt_id": attempt_id,
                "msg_id": msg_id_for_ev,
                "recipient_conv_id": recipient_conv_id,
                "recipient_epoch": recipient_epoch,
                "status": target_status_str,
                "reason": reason,
                "next_retry_at": if recipient_left { None } else { Some(next_retry_at) },
            }),
            now,
        )?;
        tx.commit()?;
        Ok(target_status)
    }

    /// Records an uncertain native submission (`Attempting -> Unknown`), preserving `Replied` if
    /// a correlated reply already arrived (`ADR-0004`).
    pub fn record_attempt_unknown(
        &self,
        delivery_id: &str,
        attempt_id: &str,
        reason: &str,
        now: i64,
    ) -> Result<DeliveryStatus, StoreError> {
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let cur: Option<String> = tx
            .query_row(
                "SELECT status FROM deliveries WHERE delivery_id = ?1",
                [delivery_id],
                |r| r.get(0),
            )
            .optional()?;
        let cur_status = parse_delivery_status(
            cur.as_deref()
                .ok_or_else(|| StoreError::NotFound(format!("delivery `{delivery_id}`")))?,
        )?;

        if cur_status == DeliveryStatus::Accepted {
            // A late `/ack` or `UserPromptSubmit` (`ObservePrompt`) already proved acceptance
            // in the window between worker timeout and `record_attempt_unknown` (`Medium 9`):
            // preserve `Accepted` while recording `uncertain_attempt_id`, AND immediately disarm
            // any open Type-2 reminder + drop any unsubmitted reminder delivery (`H3`)!
            tx.execute(
                "UPDATE deliveries
                 SET uncertain_attempt_id = COALESCE(uncertain_attempt_id, ?1),
                     uncertain_at = COALESCE(uncertain_at, ?2),
                     claim_owner = NULL,
                     updated_at = ?2
                 WHERE delivery_id = ?3",
                params![attempt_id, now, delivery_id],
            )?;
            let _ = crate::m4_store::disarm_owed_reminder_for_uncertain_delivery_tx(
                &tx,
                delivery_id,
                now,
            )?;
            tx.commit()?;
            return Ok(DeliveryStatus::Accepted);
        }

        if cur_status == DeliveryStatus::Replied {
            // Preserve BOTH the uncertain attempt record AND the terminal Replied status!
            tx.execute(
                "UPDATE deliveries
                 SET uncertain_attempt_id = COALESCE(uncertain_attempt_id, ?1),
                     uncertain_at = COALESCE(uncertain_at, ?2),
                     last_error = COALESCE(last_error, ?3),
                     claim_owner = NULL,
                     updated_at = ?2
                 WHERE delivery_id = ?4",
                params![attempt_id, now, reason, delivery_id],
            )?;
            tx.commit()?;
            return Ok(DeliveryStatus::Replied);
        }

        let updated = tx.execute(
            "UPDATE deliveries
             SET status = 'unknown',
                 uncertain_attempt_id = COALESCE(uncertain_attempt_id, ?1),
                 uncertain_at = COALESCE(uncertain_at, ?2),
                 claim_owner = NULL,
                 last_error = ?3,
                 updated_at = ?2
             WHERE delivery_id = ?4
               AND status = 'attempting'
               AND attempt_id = ?1",
            params![attempt_id, now, reason, delivery_id],
        )?;
        if updated != 1 {
            return Err(StoreError::InvalidState(format!(
                "delivery `{delivery_id}` was not in `attempting` for attempt `{attempt_id}` (status={cur_status:?})"
            )));
        }
        crate::m4_store::suppress_owed_reminder_on_unknown_tx(&tx, delivery_id, now)?;
        let _ =
            crate::m4_store::disarm_owed_reminder_for_uncertain_delivery_tx(&tx, delivery_id, now)?;
        append_delivery_event_tx(&tx, delivery_id, "delivery_unknown", "unknown", now)?;
        tx.commit()?;
        Ok(DeliveryStatus::Unknown)
    }

    /// Records an authenticated, attempt-bound native observation (`Unknown -> Accepted`)
    /// while strictly preserving `uncertain_attempt_id` and `uncertain_at` (`ADR-0004`).
    ///
    /// Rejects any observation that does not match the exact `(delivery_id, attempt_id,
    /// recipient_conv_id, recipient_epoch, rendered_envelope_sha256)`.
    #[allow(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        clippy::type_complexity
    )]
    pub fn observe_delivery_attempt(
        &self,
        delivery_id: &str,
        attempt_id: &str,
        recipient_conv_id: &str,
        recipient_epoch: i64,
        native_corr_id: &str,
        envelope_sha256: &str,
        now: i64,
    ) -> Result<(DeliveryStatus, Option<String>), StoreError> {
        if native_corr_id.trim().is_empty() || attempt_id.trim().is_empty() {
            return Err(StoreError::InvalidState(
                "attempt-bound observation requires non-empty attempt_id and native_corr_id"
                    .to_string(),
            ));
        }

        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let row: Option<(
            String,
            String,
            i64,
            Option<String>,
            Option<String>,
            Option<String>,
        )> = tx
            .query_row(
                "SELECT status, recipient_conv_id, recipient_epoch, attempt_id,
                        uncertain_attempt_id, rendered_envelope_sha256
                 FROM deliveries WHERE delivery_id = ?1",
                [delivery_id],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            )
            .optional()?;

        let Some((
            status_str,
            stored_conv_id,
            stored_epoch,
            stored_attempt_id,
            uncertain_attempt_id,
            stored_sha,
        )) = row
        else {
            return Err(StoreError::NotFound(format!(
                "delivery `{delivery_id}` not found"
            )));
        };

        if stored_conv_id != recipient_conv_id || stored_epoch != recipient_epoch {
            return Err(StoreError::Forbidden(
                "observation recipient/epoch does not match delivery".to_string(),
            ));
        }

        let expected_attempt = uncertain_attempt_id
            .as_deref()
            .or(stored_attempt_id.as_deref());
        if expected_attempt != Some(attempt_id) {
            return Err(StoreError::Forbidden(
                "observation attempt_id does not match the recorded attempt".to_string(),
            ));
        }
        if stored_sha.as_deref() != Some(envelope_sha256) {
            return Err(StoreError::Forbidden(
                "observation envelope_sha256 does not match the rendered delivery envelope"
                    .to_string(),
            ));
        }

        let cur_status = parse_delivery_status(&status_str)?;
        let next_status = match cur_status {
            DeliveryStatus::Unknown | DeliveryStatus::Attempting | DeliveryStatus::Accepted => {
                DeliveryStatus::Accepted
            }
            DeliveryStatus::Replied => DeliveryStatus::Replied,
            other => {
                return Err(StoreError::InvalidState(format!(
                    "cannot observe delivery in status `{}`",
                    other.display_label(HoldFlags::default())
                )));
            }
        };

        tx.execute(
            "UPDATE deliveries
             SET status = ?1,
                 observed_at = COALESCE(observed_at, ?2),
                 observed_attempt_id = COALESCE(observed_attempt_id, ?3),
                 observed_native_corr_id = COALESCE(observed_native_corr_id, ?4),
                 native_corr_id = COALESCE(native_corr_id, ?4),
                 updated_at = ?2
             WHERE delivery_id = ?5",
            params![
                status_to_str(next_status),
                now,
                attempt_id,
                native_corr_id,
                delivery_id
            ],
        )?;
        // If live `UserPromptSubmit` (`ObservePrompt`) proved delivery BEFORE the plugin HTTP `/ack`
        // arrived (`Attempting -> Accepted` with `uncertain_attempt_id IS NULL`), start the Type-2
        // reminder clock cleanly; `Unknown -> Accepted` NEVER starts it (`start_owed_reminder_clock_tx`
        // enforces `uncertain_attempt_id IS NULL`).
        if cur_status == DeliveryStatus::Attempting
            && next_status == DeliveryStatus::Accepted
            && uncertain_attempt_id.is_none()
        {
            let _ = crate::m4_store::start_owed_reminder_clock_tx(&tx, delivery_id, now)?;
        }
        if next_status == DeliveryStatus::Accepted && cur_status != DeliveryStatus::Accepted {
            append_delivery_event_tx(&tx, delivery_id, "delivery_accepted", "accepted", now)?;
        }

        tx.commit()?;
        Ok((next_status, uncertain_attempt_id))
    }

    /// Reads a delivery row by ID.
    pub fn get_delivery(&self, delivery_id: &str) -> Result<Option<DeliveryRecord>, StoreError> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT delivery_id, msg_id, recipient_conv_id, recipient_epoch, recipient_seq,
                    lane, status, held_paused, held_dnd, claim_owner, daemon_gen,
                    expected_attachment_gen, attempt_id, attempt_count, uncertain_attempt_id,
                    uncertain_at, observed_at, observed_attempt_id, observed_native_corr_id,
                    replied_at, reply_msg_id, inbox_fetched_at, native_corr_id,
                    rendered_envelope_sha256
             FROM deliveries WHERE delivery_id = ?1",
            [delivery_id],
            row_to_delivery,
        )
        .optional()
        .map_err(StoreError::from)
    }

    /// Updates orthogonal hold flags on a `stored` delivery (used for pause/DND policy & tests).
    pub fn set_delivery_holds(
        &self,
        delivery_id: &str,
        holds: HoldFlags,
        now: i64,
    ) -> Result<(), StoreError> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE deliveries
             SET held_paused = ?1, held_dnd = ?2, updated_at = ?3
             WHERE delivery_id = ?4",
            params![
                i64::from(holds.paused),
                i64::from(holds.dnd),
                now,
                delivery_id
            ],
        )?;
        Ok(())
    }

    /// Returns the state of a `request_obligations` row (`open` | `replied` | `closed_unreplied`).
    pub fn get_request_obligation_state(
        &self,
        msg_id: &str,
        recipient_conv_id: &str,
        recipient_epoch: i64,
    ) -> Result<Option<(String, Option<String>)>, StoreError> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT state, reply_msg_id FROM request_obligations
             WHERE msg_id = ?1 AND recipient_conv_id = ?2 AND recipient_epoch = ?3",
            params![msg_id, recipient_conv_id, recipient_epoch],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(StoreError::from)
    }

    // -----------------------------------------------------------------------
    // Out-of-Band Confirmations, Operator Passes & External Intents
    // -----------------------------------------------------------------------

    /// Creates or reuses an atomically bound pending OOB confirmation (`ADR-0004`, `ADR-0007`, `M7`).
    ///
    /// Returns `(prompt, is_new)`:
    /// - Reuses any existing unexpired `pending` confirmation matching `(action_kind, binding_sha256)`
    ///   (`is_new = false`) so repeated retries never flood the operator or spawn duplicate notifiers!
    /// - Enforces strict global (`32`) and per-action-kind (`8`) caps on active `pending` prompts.
    #[allow(clippy::too_many_lines)]
    pub fn create_or_reuse_pending_confirmation(
        &self,
        action_kind: &str,
        binding_sha256: &str,
        summary: &str,
        payload_json: &str,
        now: i64,
        ttl_secs: i64,
    ) -> Result<(PendingConfirmationPrompt, bool), StoreError> {
        const MAX_PENDING_GLOBAL: usize = 32;
        const MAX_PENDING_PER_KIND: usize = 8;

        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        tx.execute(
            "UPDATE pending_confirmations SET status = 'expired'
             WHERE status = 'pending' AND expires_at <= ?1",
            [now],
        )?;

        // Enforce a short per-binding cooldown measured from `revoked_at` after an operator
        // Deny (`status = 'revoked'`) so retrying agents cannot immediately spam fresh GUI prompts
        // (`R3-L1`, `R4-M1`).
        let recently_denied: bool = tx.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM pending_confirmations
                WHERE action_kind = ?1
                  AND binding_sha256 = ?2
                  AND status = 'revoked'
                  AND revoked_at IS NOT NULL
                  AND revoked_at >= ?3
            )",
            params![
                action_kind,
                binding_sha256,
                now.saturating_sub(CONFIRMATION_DENY_COOLDOWN_SECS)
            ],
            |r| r.get(0),
        )?;
        if recently_denied {
            return Err(StoreError::Forbidden(
                "operator recently denied this confirmation request; wait before retrying"
                    .to_string(),
            ));
        }

        if let Some((existing_id, existing_summary, existing_exp)) = tx
            .query_row(
                "SELECT confirmation_id, summary, expires_at
                 FROM pending_confirmations
                 WHERE action_kind = ?1
                   AND binding_sha256 = ?2
                   AND status = 'pending'
                   AND expires_at > ?3
                 ORDER BY created_at DESC LIMIT 1",
                params![action_kind, binding_sha256, now],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)?,
                    ))
                },
            )
            .optional()?
        {
            tx.commit()?;
            return Ok((
                PendingConfirmationPrompt {
                    confirmation_id: existing_id,
                    action_kind: action_kind.to_string(),
                    binding_sha256: binding_sha256.to_string(),
                    summary: existing_summary,
                    expires_at: existing_exp,
                },
                false,
            ));
        }

        let global_cnt = usize::try_from(tx.query_row(
            "SELECT COUNT(*) FROM pending_confirmations WHERE status = 'pending' AND expires_at > ?1",
            [now],
            |r| r.get::<_, i64>(0),
        )?)
        .unwrap_or(0);
        if global_cnt >= MAX_PENDING_GLOBAL {
            return Err(StoreError::RateLimited(format!(
                "too many pending operator confirmations ({global_cnt}/{MAX_PENDING_GLOBAL})"
            )));
        }
        let kind_cnt = usize::try_from(tx.query_row(
            "SELECT COUNT(*) FROM pending_confirmations
             WHERE action_kind = ?1 AND status = 'pending' AND expires_at > ?2",
            params![action_kind, now],
            |r| r.get::<_, i64>(0),
        )?)
        .unwrap_or(0);
        if kind_cnt >= MAX_PENDING_PER_KIND {
            return Err(StoreError::RateLimited(format!(
                "too many pending `{action_kind}` confirmations ({kind_cnt}/{MAX_PENDING_PER_KIND})"
            )));
        }

        let confirmation_id = format!("cfm-{}", random_short_code(6));
        let expires_at = now.saturating_add(ttl_secs.max(30));

        tx.execute(
            "INSERT INTO pending_confirmations
                (confirmation_id, action_kind, binding_sha256, summary, payload_json,
                 status, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, 'pending', ?6, ?7)",
            params![
                confirmation_id,
                action_kind,
                binding_sha256,
                summary,
                payload_json,
                now,
                expires_at
            ],
        )?;
        tx.commit()?;

        Ok((
            PendingConfirmationPrompt {
                confirmation_id,
                action_kind: action_kind.to_string(),
                binding_sha256: binding_sha256.to_string(),
                summary: summary.to_string(),
                expires_at,
            },
            true,
        ))
    }

    /// Creates or reuses an atomically bound pending OOB confirmation (`ADR-0004`, `ADR-0007`).
    pub fn create_pending_confirmation(
        &self,
        action_kind: &str,
        binding_sha256: &str,
        summary: &str,
        payload_json: &str,
        now: i64,
        ttl_secs: i64,
    ) -> Result<PendingConfirmationPrompt, StoreError> {
        self.create_or_reuse_pending_confirmation(
            action_kind,
            binding_sha256,
            summary,
            payload_json,
            now,
            ttl_secs,
        )
        .map(|(p, _)| p)
    }

    /// Confirms a pending OOB confirmation inside an existing transaction (`R4-M6`).
    pub fn confirm_pending_tx(
        tx: &Transaction<'_>,
        confirmation_id: &str,
        operator_pid: u32,
        now: i64,
    ) -> Result<(String, String), StoreError> {
        let updated = tx.execute(
            "UPDATE pending_confirmations
             SET status = 'confirmed', confirmed_at = ?1, confirmed_by_pid = ?2
             WHERE confirmation_id = ?3 AND status = 'pending' AND expires_at > ?1",
            params![now, i64::from(operator_pid), confirmation_id],
        )?;

        if updated != 1 {
            return Err(StoreError::ConfirmationInvalid {
                confirmation_id: confirmation_id.to_string(),
            });
        }

        let (action_kind, summary): (String, String) = tx.query_row(
            "SELECT action_kind, summary FROM pending_confirmations WHERE confirmation_id = ?1",
            [confirmation_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;

        Ok((action_kind, summary))
    }

    /// Confirms a pending OOB confirmation from a verified outside operator terminal (`callyard confirm <id>`).
    pub fn confirm_pending(
        &self,
        confirmation_id: &str,
        operator_pid: u32,
        now: i64,
    ) -> Result<(String, String), StoreError> {
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let res = Self::confirm_pending_tx(&tx, confirmation_id, operator_pid, now)?;
        tx.commit()?;
        Ok(res)
    }

    /// Finds the newest unexpired, operator-confirmed (`status = 'confirmed'`) confirmation matching
    /// `(action_kind, binding_sha256)` so an agent retrying an operator-confirmed proposal (like
    /// `join_proposal`) consumes the exact bound approval atomically without needing `--confirmation-id`.
    pub fn find_confirmed_confirmation(
        &self,
        action_kind: &str,
        binding_sha256: &str,
        now: i64,
    ) -> Result<Option<String>, StoreError> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT confirmation_id
             FROM pending_confirmations
             WHERE action_kind = ?1
               AND binding_sha256 = ?2
               AND status = 'confirmed'
               AND expires_at > ?3
             ORDER BY confirmed_at DESC
             LIMIT 1",
            params![action_kind, binding_sha256, now],
            |r| r.get(0),
        )
        .optional()
        .map_err(Into::into)
    }

    /// Atomically consumes a confirmed OOB confirmation inside an existing SQLite transaction
    /// so confirmation consumption and the guarded mutation commit or roll back together (`ADR-0004`).
    pub fn consume_confirmation_tx(
        tx: &Transaction<'_>,
        confirmation_id: &str,
        action_kind: &str,
        binding_sha256: &str,
        now: i64,
    ) -> Result<(), StoreError> {
        let rows = tx.execute(
            "UPDATE pending_confirmations
             SET status = 'consumed', consumed_at = ?1
             WHERE confirmation_id = ?2
               AND action_kind = ?3
               AND binding_sha256 = ?4
               AND status = 'confirmed'
               AND expires_at > ?1",
            params![now, confirmation_id, action_kind, binding_sha256],
        )?;
        if rows != 1 {
            return Err(StoreError::ConfirmationInvalid {
                confirmation_id: confirmation_id.to_string(),
            });
        }
        Self::append_event_log_tx(
            tx,
            "confirmation_consumed",
            &serde_json::json!({
                "confirmation_id": confirmation_id,
                "action_kind": action_kind,
                "status": "consumed",
            }),
            now,
        )?;
        Ok(())
    }

    /// Atomically consumes a confirmed OOB confirmation bound strictly to `(action_kind, binding_sha256)`.
    pub fn consume_confirmation(
        &self,
        confirmation_id: &str,
        action_kind: &str,
        binding_sha256: &str,
        now: i64,
    ) -> Result<(), StoreError> {
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        Self::consume_confirmation_tx(&tx, confirmation_id, action_kind, binding_sha256, now)?;
        tx.commit()?;
        Ok(())
    }

    /// Immediately revokes a pending OOB confirmation (e.g. when the operator clicks Deny
    /// in the local GUI notifier, `R2-L3`) and stamps `revoked_at = now` for the deny cooldown (`R4-M1`).
    pub fn revoke_pending_confirmation(
        &self,
        confirmation_id: &str,
        now: i64,
    ) -> Result<bool, StoreError> {
        let conn = self.lock()?;
        let updated = conn.execute(
            "UPDATE pending_confirmations
             SET status = 'revoked', revoked_at = ?1
             WHERE confirmation_id = ?2 AND status = 'pending'",
            params![now, confirmation_id],
        )?;
        Ok(updated > 0)
    }

    /// Reads the current lifecycle status (`pending` | `confirmed` | `consumed` | `expired` |
    /// `revoked`) of a confirmation row (`R3-M2`).
    pub fn pending_confirmation_status(
        &self,
        confirmation_id: &str,
    ) -> Result<Option<String>, StoreError> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT status FROM pending_confirmations WHERE confirmation_id = ?1",
            [confirmation_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(StoreError::from)
    }

    /// Creates an operator pass (used to verify revocation when switching back to `standard`).
    pub fn create_operator_pass(
        &self,
        scope: &str,
        granted_mode: GuardrailMode,
        now: i64,
        ttl_secs: i64,
    ) -> Result<String, StoreError> {
        let conn = self.lock()?;
        let pass_id = format!("pass-{}", random_token(12));
        let expires_at = now.saturating_add(ttl_secs.max(10));
        conn.execute(
            "INSERT INTO operator_passes (pass_id, scope, granted_mode, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![pass_id, scope, granted_mode.as_str(), now, expires_at],
        )?;
        Ok(pass_id)
    }

    /// Checks whether an operator pass is still live (not expired, revoked, or consumed).
    pub fn is_operator_pass_valid(&self, pass_id: &str, now: i64) -> Result<bool, StoreError> {
        let conn = self.lock()?;
        let ok: bool = conn.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM operator_passes
                WHERE pass_id = ?1
                  AND revoked_at IS NULL
                  AND consumed_at IS NULL
                  AND expires_at > ?2
            )",
            params![pass_id, now],
            |r| r.get(0),
        )?;
        Ok(ok)
    }

    /// Immediately revokes all outstanding non-standard passes and unconsumed confirmations
    /// when returning to `standard` guardrails (`ADR-0004`).
    pub fn revoke_non_standard_grants(&self, now: i64) -> Result<usize, StoreError> {
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let passes = tx.execute(
            "UPDATE operator_passes
             SET revoked_at = ?1
             WHERE revoked_at IS NULL AND granted_mode != 'standard'",
            [now],
        )?;
        let confirmations = tx.execute(
            "UPDATE pending_confirmations
             SET status = 'revoked'
             WHERE status IN ('pending', 'confirmed')",
            [],
        )?;
        tx.commit()?;
        Ok(passes + confirmations)
    }

    /// Records a durable external file-edit intent BEFORE touching external configs (`ADR-0004`).
    pub fn record_external_intent(
        &self,
        kind: &str,
        target_paths: &[String],
        summary: &str,
        now: i64,
    ) -> Result<String, StoreError> {
        let conn = self.lock()?;
        let intent_id = format!("ext-{}", Uuid::now_v7().simple());
        let paths_json = serde_json::to_string(target_paths)?;
        conn.execute(
            "INSERT INTO external_intents
                (intent_id, kind, target_paths_json, summary, status, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, 'pending', ?5, ?5)",
            params![intent_id, kind, paths_json, summary, now],
        )?;
        Ok(intent_id)
    }

    /// Marks an external file-edit intent completed, interrupted, or rolled back.
    pub fn complete_external_intent(
        &self,
        intent_id: &str,
        outcome: &str,
        details: &str,
        now: i64,
    ) -> Result<(), StoreError> {
        if !matches!(outcome, "completed" | "interrupted" | "rolled_back") {
            return Err(StoreError::InvalidState(format!(
                "invalid external intent outcome `{outcome}`"
            )));
        }
        let conn = self.lock()?;
        let updated = conn.execute(
            "UPDATE external_intents
             SET status = ?1, details = ?2, updated_at = ?3
             WHERE intent_id = ?4",
            params![outcome, details, now, intent_id],
        )?;
        if updated == 0 {
            return Err(StoreError::NotFound(format!(
                "external intent `{intent_id}` not found"
            )));
        }
        Ok(())
    }

    /// Returns the durable status (`pending`, `completed`, `interrupted`, `rolled_back`) for an
    /// external file-edit intent ID, if present.
    pub fn get_external_intent_status(
        &self,
        intent_id: &str,
    ) -> Result<Option<String>, StoreError> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT status FROM external_intents WHERE intent_id = ?1",
            [intent_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(StoreError::from)
    }

    /// Appends an entry to the local monotonic `event_log` inside an existing transaction.
    pub fn append_event_log_tx(
        tx: &Transaction<'_>,
        event_kind: &str,
        payload: &serde_json::Value,
        now: i64,
    ) -> Result<i64, StoreError> {
        let payload_json = serde_json::to_string(payload)?;
        tx.execute(
            "INSERT INTO event_log (event_kind, payload_json, created_at) VALUES (?1, ?2, ?3)",
            params![event_kind, payload_json, now],
        )?;
        Ok(tx.last_insert_rowid())
    }

    /// Appends an entry to the local monotonic `event_log`.
    pub fn append_event_log(
        &self,
        event_kind: &str,
        payload: &serde_json::Value,
        now: i64,
    ) -> Result<i64, StoreError> {
        let conn = self.lock()?;
        let payload_json = serde_json::to_string(payload)?;
        conn.execute(
            "INSERT INTO event_log (event_kind, payload_json, created_at) VALUES (?1, ?2, ?3)",
            params![event_kind, payload_json, now],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// Polls persisted monotonic `event_log` entries strictly after `after_seq`, reporting
    /// any retention gap when earlier sequences `> after_seq` have been trimmed (`M2b-05`,
    /// `R2-L8`) and enforcing a strict serialized byte ceiling (`MAX_EVENT_POLL_PAGE_BYTES`,
    /// `R2-M1`) so `PollEvents` frames can NEVER exceed the 1 MiB UDS wire limit.
    pub fn poll_event_log(
        &self,
        after_seq: i64,
        limit: usize,
    ) -> Result<(Vec<EventLogEntry>, i64, usize), StoreError> {
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Deferred)?;
        Self::poll_event_log_tx(&tx, after_seq, limit)
    }

    /// Polls persisted monotonic `event_log` entries inside an existing transaction (`M4`).
    pub(crate) fn poll_event_log_tx(
        tx: &Transaction<'_>,
        after_seq: i64,
        limit: usize,
    ) -> Result<(Vec<EventLogEntry>, i64, usize), StoreError> {
        const MAX_EVENT_POLL_PAGE_BYTES: usize = 512 * 1024;
        const MAX_SINGLE_EVENT_PAYLOAD_BYTES: usize = 64 * 1024;

        let capped_limit = i64::try_from(limit.clamp(1, 500)).unwrap_or(500);
        let max_row_seq: i64 = tx
            .query_row("SELECT COALESCE(MAX(seq), 0) FROM event_log", [], |r| {
                r.get(0)
            })
            .unwrap_or(0);
        let sqlite_seq_ever: i64 = tx
            .query_row(
                "SELECT seq FROM sqlite_sequence WHERE name = 'event_log'",
                [],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten()
            .unwrap_or(0);
        let latest_seq = max_row_seq.max(sqlite_seq_ever);
        let min_seq: Option<i64> = tx
            .query_row("SELECT MIN(seq) FROM event_log", [], |r| r.get(0))
            .optional()?
            .flatten();

        let gap_dropped = match min_seq {
            Some(min_s) if after_seq > 0 && min_s > after_seq.saturating_add(1) => {
                usize::try_from(min_s - after_seq.saturating_add(1)).unwrap_or(usize::MAX)
            }
            None if after_seq > 0 && latest_seq > after_seq => {
                usize::try_from(latest_seq - after_seq).unwrap_or(usize::MAX)
            }
            _ => 0,
        };

        let mut stmt = tx.prepare(
            "SELECT seq, event_kind, payload_json, created_at
             FROM event_log
             WHERE seq > ?1
             ORDER BY seq ASC
             LIMIT ?2",
        )?;
        let rows = stmt
            .query_map(params![after_seq, capped_limit], |r| {
                let raw: String = r.get(2)?;
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    raw,
                    r.get::<_, i64>(3)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;

        let mut entries = Vec::with_capacity(rows.len());
        let mut total_bytes = 2usize; // JSON array `[]` delimiters (`R4-L2`)
        for (seq, event_kind, raw, created_at) in rows {
            let payload = if raw.len() > MAX_SINGLE_EVENT_PAYLOAD_BYTES {
                serde_json::json!({
                    "truncated": true,
                    "original_bytes": raw.len(),
                })
            } else {
                serde_json::from_str(&raw).unwrap_or(serde_json::Value::Null)
            };
            let entry = EventLogEntry {
                seq,
                event_kind,
                payload,
                created_at,
            };
            let comma_bytes = usize::from(!entries.is_empty());
            let entry_bytes = serde_json::to_vec(&entry).map_or(raw.len() + 64, |v| v.len());
            if !entries.is_empty()
                && total_bytes
                    .saturating_add(comma_bytes)
                    .saturating_add(entry_bytes)
                    > MAX_EVENT_POLL_PAGE_BYTES
            {
                break;
            }
            total_bytes = total_bytes
                .saturating_add(comma_bytes)
                .saturating_add(entry_bytes);
            entries.push(entry);
        }
        Ok((entries, latest_seq, gap_dropped))
    }

    // -----------------------------------------------------------------------
    // Operator-Only Non-Shell `execve` Event Commands (`M2b-05`)
    // -----------------------------------------------------------------------

    /// Adds a new operator-configured `execve` event command inside an active transaction,
    /// pinning the executable's canonical path and SHA-256 digest (`M8`).
    #[allow(clippy::too_many_arguments)]
    pub fn add_event_command_tx(
        tx: &Transaction<'_>,
        event_kind: &str,
        executable: &str,
        executable_sha256: &str,
        args: &[String],
        cwd: &str,
        timeout_ms: u64,
        max_output_bytes: usize,
        policy: EventCmdPolicy,
        now: i64,
    ) -> Result<EventCommandSpec, StoreError> {
        let command_id = format!("ecmd-{}", random_token(6));
        let args_json = serde_json::to_string(args)?;
        let timeout_i64 = i64::try_from(timeout_ms.clamp(100, 30_000)).unwrap_or(5_000);
        let max_out_i64 = i64::try_from(max_output_bytes.clamp(256, 262_144)).unwrap_or(16_384);
        tx.execute(
            "INSERT INTO event_commands
                (command_id, event_kind, executable, executable_sha256, args_json, cwd, timeout_ms,
                 max_output_bytes, policy, enabled, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 1, ?10, ?10)",
            params![
                command_id,
                event_kind,
                executable,
                executable_sha256,
                args_json,
                cwd,
                timeout_i64,
                max_out_i64,
                policy.as_str(),
                now
            ],
        )?;
        Ok(EventCommandSpec {
            command_id,
            event_kind: event_kind.to_string(),
            executable: executable.to_string(),
            executable_sha256: executable_sha256.to_string(),
            args: args.to_vec(),
            cwd: cwd.to_string(),
            timeout_ms: u64::try_from(timeout_i64).unwrap_or(5_000),
            max_output_bytes: usize::try_from(max_out_i64).unwrap_or(16_384),
            policy,
            enabled: true,
            created_at: now,
        })
    }

    /// Lists all configured event commands.
    pub fn list_event_commands(&self) -> Result<Vec<EventCommandSpec>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT command_id, event_kind, executable, executable_sha256, args_json, cwd,
                    timeout_ms, max_output_bytes, policy, enabled, created_at
             FROM event_commands
             ORDER BY created_at ASC, command_id ASC",
        )?;
        let rows = stmt
            .query_map([], row_to_event_command)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Lists enabled event commands matching `event_kind` (exact match or wildcard `"*"`).
    pub fn list_enabled_event_commands_for_kind(
        &self,
        event_kind: &str,
    ) -> Result<Vec<EventCommandSpec>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT command_id, event_kind, executable, executable_sha256, args_json, cwd,
                    timeout_ms, max_output_bytes, policy, enabled, created_at
             FROM event_commands
             WHERE enabled = 1 AND (event_kind = ?1 OR event_kind = '*')
             ORDER BY created_at ASC, command_id ASC",
        )?;
        let rows = stmt
            .query_map([event_kind], row_to_event_command)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Removes an operator-configured event command inside an active transaction.
    pub fn remove_event_command_tx(
        tx: &Transaction<'_>,
        command_id: &str,
    ) -> Result<bool, StoreError> {
        let deleted = tx.execute(
            "DELETE FROM event_commands WHERE command_id = ?1",
            [command_id],
        )?;
        Ok(deleted > 0)
    }

    // -----------------------------------------------------------------------
    // 30-Day Default Retention Sweep (`ADR-0004`, `M2a-02`)
    // -----------------------------------------------------------------------

    /// Runs a clock-controlled retention sweep at `now_epoch_secs`:
    /// - Purges bodies of messages older than `meta.retention_days` (default 30) that have NO
    ///   active pending deliveries (`stored`, `claimed`, `attempting`, `failed_retryable`) and
    ///   NO `open` `request_obligations` (preserving offline mail & open obligations!).
    /// - Marks `short_id_registry.tombstoned_at` for purged messages while keeping the registry
    ///   row intact so retired short IDs can NEVER be silently reused.
    /// - Deletes expired `idempotency_ops`, expired/old `call_tickets`, expired/old
    ///   `pending_confirmations`, expired `operator_passes`, and old `event_log` entries.
    #[allow(clippy::too_many_lines)]
    pub fn sweep_retention(
        &self,
        now_epoch_secs: i64,
    ) -> Result<RetentionSweepSummary, StoreError> {
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let retention_days: u32 = tx
            .query_row(
                "SELECT value FROM meta WHERE key = 'retention_days'",
                [],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .and_then(|s| s.parse().ok())
            .unwrap_or(DEFAULT_RETENTION_DAYS);

        let cutoff =
            now_epoch_secs.saturating_sub(i64::from(retention_days).saturating_mul(86_400));

        // Select eligible old messages without truly undelivered offline mail or open obligations.
        // Mail already retrieved via `inbox` (`inbox_fetched_at IS NOT NULL`) IS eligible for
        // 30-day body purge once old (`Medium 10`), while un-fetched offline mail stays preserved!
        let mut stmt = tx.prepare(
            "SELECT m.msg_id, m.short_id
             FROM messages m
             WHERE m.body IS NOT NULL
               AND m.created_at < ?1
               AND NOT EXISTS (
                   SELECT 1 FROM deliveries d
                   WHERE d.msg_id = m.msg_id
                     AND (
                         d.status IN ('claimed', 'attempting')
                         OR (d.status IN ('stored', 'failed_retryable') AND d.inbox_fetched_at IS NULL)
                     )
               )
               AND NOT EXISTS (
                   SELECT 1 FROM request_obligations o
                   WHERE o.msg_id = m.msg_id AND o.state = 'open'
               )
               AND NOT EXISTS (
                   SELECT 1 FROM operator_mailbox om
                   WHERE om.msg_id = m.msg_id
                     AND om.read_at IS NULL
                     AND om.dismissed_at IS NULL
               )",
        )?;
        let to_purge: Vec<(String, String)> = stmt
            .query_map([cutoff], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<Result<Vec<_>, _>>()?;
        drop(stmt);

        let mut bodies_purged = 0usize;
        let mut tombstones_marked = 0usize;
        for (msg_id, short_id) in &to_purge {
            bodies_purged += tx.execute(
                "UPDATE messages SET body = NULL, body_purged_at = ?1 WHERE msg_id = ?2",
                params![now_epoch_secs, msg_id],
            )?;
            tombstones_marked += tx.execute(
                "UPDATE short_id_registry
                 SET tombstoned_at = COALESCE(tombstoned_at, ?1)
                 WHERE short_id = ?2",
                params![now_epoch_secs, short_id],
            )?;
        }

        let idempotency_ops_deleted = tx.execute(
            "DELETE FROM idempotency_ops WHERE expires_at <= ?1",
            [now_epoch_secs],
        )?;
        let call_tickets_deleted = tx.execute(
            "DELETE FROM call_tickets
             WHERE expires_at <= ?1 OR (consumed = 1 AND COALESCE(consumed_at, 0) <= ?2)",
            params![now_epoch_secs, now_epoch_secs.saturating_sub(3600)],
        )?;
        let _ = tx.execute(
            "DELETE FROM relayed_tool_calls WHERE created_at <= ?1",
            [now_epoch_secs.saturating_sub(86_400)],
        )?;
        // Preserve recently operator-denied (`revoked`) confirmations through the full deny cooldown
        // window so retention sweeps cannot immediately erase the cooldown (`R4-M1`).
        let cooldown_floor = now_epoch_secs.saturating_sub(CONFIRMATION_DENY_COOLDOWN_SECS);
        let confirmations_deleted = tx.execute(
            "DELETE FROM pending_confirmations
             WHERE (expires_at <= ?1 OR status IN ('consumed', 'expired', 'revoked'))
               AND NOT (
                   status = 'revoked'
                   AND revoked_at IS NOT NULL
                   AND revoked_at >= ?2
               )",
            params![now_epoch_secs, cooldown_floor],
        )?;
        let passes_deleted = tx.execute(
            "DELETE FROM operator_passes
             WHERE expires_at <= ?1 OR revoked_at IS NOT NULL",
            [now_epoch_secs],
        )?;
        let _ = tx.execute(
            "DELETE FROM pending_clear_lineage WHERE ended_at <= ?1",
            [now_epoch_secs.saturating_sub(3600)],
        )?;
        let _ = tx.execute("DELETE FROM alerts WHERE created_at < ?1", [cutoff])?;
        let _ = tx.execute(
            "DELETE FROM operator_mailbox
             WHERE received_at < ?1 AND (read_at IS NOT NULL OR dismissed_at IS NOT NULL)",
            [cutoff],
        )?;
        let _ = crate::m4_store::sync_closed_request_obligations_tx(&tx, now_epoch_secs)?;
        let event_log_deleted =
            tx.execute("DELETE FROM event_log WHERE created_at < ?1", [cutoff])?;
        // Purge old `registry_events.payload_json` and old `brb_responses.resume_note` under the
        // 30-day retention window while preserving immutable ID/tombstone metadata (`ADR-0004`, `M12`, `M6-03`).
        let registry_events_scrubbed = tx.execute(
            "UPDATE registry_events SET payload_json = '{}'
             WHERE created_at < ?1 AND payload_json != '{}'",
            [cutoff],
        )?;
        let resume_notes_scrubbed = tx.execute(
            "UPDATE brb_responses SET resume_note = NULL, wait_reason = NULL
             WHERE updated_at < ?1
               AND (resume_note IS NOT NULL OR wait_reason IS NOT NULL)
               AND EXISTS (
                   SELECT 1 FROM brb_runs r
                   WHERE r.run_id = brb_responses.run_id
                     AND r.status IN ('cancelled', 'finished', 'completed', 'then_launched', 'then_uncertain', 'awaiting_operator')
               )",
            [cutoff],
        )?;
        let _ = tx.execute(
            "UPDATE brb_runs SET reason = ''
             WHERE updated_at < ?1
               AND reason != ''
               AND status IN ('cancelled', 'finished', 'completed')",
            [cutoff],
        )?;

        tx.commit()?;

        Ok(RetentionSweepSummary {
            retention_days,
            cutoff_epoch_secs: cutoff,
            bodies_purged,
            tombstones_marked,
            idempotency_ops_deleted,
            call_tickets_deleted,
            confirmations_deleted,
            passes_deleted,
            event_log_deleted,
            registry_events_scrubbed,
            resume_notes_scrubbed,
            log_files_pruned: 0,
        })
    }

    /// Prunes or truncates Callyard-owned log files (`launchd-*.log`, `daemon-*.log`,
    /// `callyard-*.log`) inside `state_dir` (`M6-03`, `M12`).
    ///
    /// - Active `launchd-stdout.log` / `launchd-stderr.log` files are **truncated in place**
    ///   (never unlinked) when `retention_days == 0` or older than `cutoff` or larger than
    ///   10 MiB, so a live `launchd`-managed daemon's open stdout/stderr fd never loses output!
    /// - Rotated/historical `daemon-*.log` and `callyard-*.log` files strictly older than cutoff
    ///   (or all when `retention_days == 0`) are unlinked cleanly.
    /// - Never touches `callyard.db`, WAL/SHM files, manifests, or backups.
    pub fn sweep_old_log_files(
        state_dir: &std::path::Path,
        retention_days: u32,
        now_epoch_secs: i64,
    ) -> usize {
        const ACTIVE_LOG_TRUNCATE_BYTES: u64 = 10 * 1024 * 1024;
        let cutoff = if retention_days == 0 {
            now_epoch_secs.saturating_add(1)
        } else {
            now_epoch_secs.saturating_sub(i64::from(retention_days).saturating_mul(86_400))
        };
        let Ok(entries) = std::fs::read_dir(state_dir) else {
            return 0;
        };
        let mut pruned = 0usize;
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_file() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            let is_callyard_log = std::path::Path::new(name)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("log"))
                && (name.starts_with("launchd-")
                    || name.starts_with("daemon-")
                    || name.starts_with("callyard-"));
            if !is_callyard_log {
                continue;
            }
            let mtime_secs = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .and_then(|d| i64::try_from(d.as_secs()).ok())
                .unwrap_or(now_epoch_secs);
            let is_live_launchd_log = name == "launchd-stdout.log" || name == "launchd-stderr.log";
            if is_live_launchd_log {
                let needs_trunc = meta.len() > 0
                    && (retention_days == 0
                        || mtime_secs < cutoff
                        || meta.len() >= ACTIVE_LOG_TRUNCATE_BYTES);
                if needs_trunc
                    && let Ok(f) = std::fs::OpenOptions::new().write(true).open(&path)
                    && f.set_len(0).is_ok()
                {
                    pruned += 1;
                }
            } else if mtime_secs < cutoff && std::fs::remove_file(&path).is_ok() {
                pruned += 1;
            }
        }
        pruned
    }

    /// Explicitly purges plaintext message bodies, event payloads, resume notes, alerts, and
    /// optionally departed/`gone` memberships (`callyard purge`, `M6-03`, `H5`, `M13`, `L8`),
    /// while ALWAYS preserving:
    /// - Undelivered/in-flight mail (`stored`, `claimed`, `attempting`, `failed_retryable`) and
    ///   open `request_obligations` so agents are NEVER delivered blank messages (`H5`),
    /// - Active/in-progress `brb_runs` resume notes & reasons (`H5`),
    /// - `short_id_registry` tombstones so retired short IDs can never be silently reused, and
    /// - Persistent per-conversation `max_membership_epoch` watermarks so purged members never
    ///   reset to epoch 1 (`L8`).
    ///
    /// Executes `PRAGMA wal_checkpoint(TRUNCATE)` after commit so purged text does not linger in
    /// the SQLite WAL file (`M13`).
    pub fn purge_history(
        &self,
        older_than_days: Option<u32>,
        include_gone: bool,
        now_epoch_secs: i64,
    ) -> Result<callyard_protocol::PurgeSummary, StoreError> {
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let summary = Self::purge_history_tx(&tx, older_than_days, include_gone, now_epoch_secs)?;
        tx.commit()?;
        let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        Ok(summary)
    }

    /// Transactional body of [`Self::purge_history`] so `Broker` can atomically combine
    /// `consume_confirmation_tx` + `purge_history_tx` + audit event inside `execute_idempotent` (`M4`).
    #[allow(clippy::too_many_lines)]
    pub fn purge_history_tx(
        tx: &rusqlite::Transaction<'_>,
        older_than_days: Option<u32>,
        include_gone: bool,
        now_epoch_secs: i64,
    ) -> Result<callyard_protocol::PurgeSummary, StoreError> {
        let cutoff = match older_than_days {
            Some(0) | None => now_epoch_secs.saturating_add(1),
            Some(days) => now_epoch_secs.saturating_sub(i64::from(days).saturating_mul(86_400)),
        };

        // `H5`: Reuse `sweep_retention` safety exclusions — NEVER null out `messages.body` while
        // any undelivered/in-flight delivery (`stored`, `claimed`, `attempting`, `failed_retryable`)
        // or open Type-2 request obligation still depends on it!
        let mut stmt = tx.prepare(
            "SELECT m.msg_id, m.short_id
             FROM messages m
             WHERE m.body IS NOT NULL
               AND m.created_at < ?1
               AND NOT EXISTS (
                   SELECT 1 FROM deliveries d
                   WHERE d.msg_id = m.msg_id
                     AND d.status IN ('stored', 'claimed', 'attempting', 'failed_retryable')
               )
               AND NOT EXISTS (
                   SELECT 1 FROM request_obligations o
                   WHERE o.msg_id = m.msg_id
                     AND o.state = 'open'
               )",
        )?;
        let to_purge: Vec<(String, String)> = stmt
            .query_map([cutoff], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<Result<Vec<_>, _>>()?;
        drop(stmt);

        let mut bodies_purged = 0usize;
        for (msg_id, short_id) in &to_purge {
            bodies_purged += tx.execute(
                "UPDATE messages SET body = NULL, body_purged_at = ?1 WHERE msg_id = ?2",
                params![now_epoch_secs, msg_id],
            )?;
            tx.execute(
                "UPDATE short_id_registry
                 SET tombstoned_at = COALESCE(tombstoned_at, ?1)
                 WHERE short_id = ?2",
                params![now_epoch_secs, short_id],
            )?;
        }

        let event_log_deleted =
            tx.execute("DELETE FROM event_log WHERE created_at < ?1", [cutoff])?;
        let registry_events_scrubbed = tx.execute(
            "UPDATE registry_events SET payload_json = '{}'
             WHERE created_at < ?1 AND payload_json != '{}'",
            [cutoff],
        )?;
        // `H5`: Never scrub resume notes or reasons for active/in-progress `brb` runs.
        let resume_notes_scrubbed = tx.execute(
            "UPDATE brb_responses SET resume_note = NULL, wait_reason = NULL
             WHERE updated_at < ?1
               AND (resume_note IS NOT NULL OR wait_reason IS NOT NULL)
               AND EXISTS (
                   SELECT 1 FROM brb_runs r
                   WHERE r.run_id = brb_responses.run_id
                     AND r.status IN ('cancelled', 'finished', 'completed')
               )",
            [cutoff],
        )?;
        // `M13`: Scrub historical `brb_runs.reason` for completed/cancelled/finished runs too.
        let _ = tx.execute(
            "UPDATE brb_runs SET reason = ''
             WHERE updated_at < ?1
               AND reason != ''
               AND status IN ('cancelled', 'finished', 'completed')",
            [cutoff],
        )?;
        let alerts_deleted = tx.execute("DELETE FROM alerts WHERE created_at < ?1", [cutoff])?;
        let _ = tx.execute(
            "DELETE FROM operator_mailbox WHERE received_at < ?1",
            [cutoff],
        )?;

        let mut gone_memberships_deleted = 0usize;
        if include_gone {
            let mut g_stmt = tx.prepare(
                "SELECT conversation_id, epoch FROM memberships
                 WHERE status IN ('gone', 'left')
                   AND COALESCE(left_at, joined_at) < ?1",
            )?;
            let gone_rows: Vec<(String, i64)> = g_stmt
                .query_map([cutoff], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<Result<Vec<_>, _>>()?;
            drop(g_stmt);

            for (cid, epoch) in &gone_rows {
                tx.execute(
                    "DELETE FROM subscriptions WHERE conversation_id = ?1 AND membership_epoch = ?2",
                    params![cid, epoch],
                )?;
                tx.execute(
                    "DELETE FROM group_members WHERE conversation_id = ?1 AND membership_epoch = ?2",
                    params![cid, epoch],
                )?;
                tx.execute(
                    "DELETE FROM request_obligations WHERE recipient_conv_id = ?1 AND recipient_epoch = ?2 AND state != 'open'",
                    params![cid, epoch],
                )?;
                let has_refs: bool = tx.query_row(
                    "SELECT EXISTS(
                         SELECT 1 FROM deliveries WHERE recipient_conv_id = ?1 AND recipient_epoch = ?2
                         UNION ALL
                         SELECT 1 FROM request_obligations WHERE recipient_conv_id = ?1 AND recipient_epoch = ?2
                         UNION ALL
                         SELECT 1 FROM brb_responses WHERE conversation_id = ?1 AND membership_epoch = ?2
                     )",
                    params![cid, epoch],
                    |r| r.get(0),
                )?;
                if !has_refs {
                    // `L8`: Persist monotonic high-water epoch before deleting the departed row
                    // so future joins on the same `conversation_id` never reset to epoch 1!
                    let watermark_key = format!("max_epoch:{cid}");
                    let prev_max: i64 = tx
                        .query_row(
                            "SELECT value FROM meta WHERE key = ?1",
                            [&watermark_key],
                            |r| r.get::<_, String>(0),
                        )
                        .optional()?
                        .and_then(|s| s.parse::<i64>().ok())
                        .unwrap_or(0);
                    let new_max = prev_max.max(*epoch);
                    tx.execute(
                        "INSERT OR REPLACE INTO meta (key, value) VALUES (?1, ?2)",
                        params![watermark_key, new_max.to_string()],
                    )?;
                    gone_memberships_deleted += tx.execute(
                        "DELETE FROM memberships WHERE conversation_id = ?1 AND epoch = ?2",
                        params![cid, epoch],
                    )?;
                }
            }
        }

        let tombstones_preserved: usize = usize::try_from(
            tx.query_row(
                "SELECT COUNT(*) FROM short_id_registry WHERE tombstoned_at IS NOT NULL",
                [],
                |r| r.get::<_, i64>(0),
            )?
            .max(0),
        )
        .unwrap_or(0);

        Ok(callyard_protocol::PurgeSummary {
            older_than_days,
            include_gone,
            bodies_purged,
            tombstones_preserved,
            event_log_deleted,
            registry_events_scrubbed,
            resume_notes_scrubbed,
            alerts_deleted,
            gone_memberships_deleted,
            log_files_pruned: 0,
        })
    }

    /// Runs `PRAGMA wal_checkpoint(TRUNCATE)` on the database so purged text does not remain in
    /// the WAL file (`M13`).
    pub fn checkpoint_truncate(&self) {
        if let Ok(conn) = self.lock() {
            let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        }
    }

    /// Performs a live SQLite health check (`PRAGMA quick_check` + live durability pragmas) for
    /// `selfcheck` / `doctor` rather than returning cached open-time settings (`M3`).
    pub fn check_live_sqlite_health(&self) -> bool {
        let Ok(conn) = self.lock() else {
            return false;
        };
        let fk: i64 = conn
            .pragma_query_value(None, "foreign_keys", |r| r.get(0))
            .unwrap_or(0);
        let sync: i64 = conn
            .pragma_query_value(None, "synchronous", |r| r.get(0))
            .unwrap_or(0);
        let qc: String = conn
            .pragma_query_value(None, "quick_check", |r| r.get(0))
            .unwrap_or_default();
        fk == 1 && sync >= 2 && qc.eq_ignore_ascii_case("ok")
    }

    /// Lists `(harness, sandbox_mode, permission_mode)` for every currently active attachment
    /// so `selfcheck` / `doctor` can report the **actual** (weakest active) isolation boundary
    /// instead of hardcoded best-case modes (`H9`).
    pub fn list_active_attachment_modes(
        &self,
    ) -> Result<Vec<(String, String, String)>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT harness, sandbox_mode, permission_mode
             FROM attachments
             WHERE active = 1",
        )?;
        let rows = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Updates `attachments.harness_version` after background version resolution (`H7`).
    pub fn update_attachment_harness_version(
        &self,
        attachment_id: &str,
        version: &str,
        now: i64,
    ) -> Result<(), StoreError> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE attachments SET harness_version = ?1, updated_at = ?2 WHERE attachment_id = ?3",
            params![version, now, attachment_id],
        )?;
        Ok(())
    }

    /// Writes a `meta` key inside an existing transaction (`M4`).
    pub fn set_meta_value_tx(
        tx: &rusqlite::Transaction<'_>,
        key: &str,
        value: &str,
    ) -> Result<(), StoreError> {
        tx.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES (?1, ?2)",
            params![key, value],
        )?;
        Ok(())
    }

    /// Reads an optional string key from the `meta` table (`M6`).
    pub fn get_meta_value(&self, key: &str) -> Result<Option<String>, StoreError> {
        let conn = self.lock()?;
        conn.query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0))
            .optional()
            .map_err(StoreError::from)
    }

    /// Writes a string key into the `meta` table (`M6`).
    pub fn set_meta_value(&self, key: &str, value: &str) -> Result<(), StoreError> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES (?1, ?2)",
            params![key, value],
        )?;
        Ok(())
    }

    /// Checks whether a short ID exists in `short_id_registry` and whether it is tombstoned.
    pub fn short_id_registry_status(
        &self,
        short_id: &str,
    ) -> Result<Option<Option<i64>>, StoreError> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT tombstoned_at FROM short_id_registry WHERE short_id = ?1",
            [short_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(StoreError::from)
    }

    /// Reads the persisted `registry_events.payload_json` for a registry event short ID.
    pub fn registry_event_payload(&self, short_id: &str) -> Result<Option<String>, StoreError> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT payload_json FROM registry_events WHERE short_id = ?1",
            [short_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(StoreError::from)
    }

    /// Inserts a pre-chosen short ID (testing helper for tombstone collision verification).
    pub fn reserve_short_id_for_test(
        &self,
        short_id: &str,
        kind: &str,
        full_id: &str,
        now: i64,
        tombstoned_at: Option<i64>,
    ) -> Result<(), StoreError> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO short_id_registry (short_id, kind, full_id, created_at, tombstoned_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![short_id, kind, full_id, now, tombstoned_at],
        )?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

fn sanitize_join_description(raw: &str) -> String {
    let cleaned = sanitize_inline_text(raw);
    let single_line: String = cleaned
        .chars()
        .map(|c| {
            if c == '\n' || c == '\r' || c == '\t' {
                ' '
            } else {
                c
            }
        })
        .collect();
    let trimmed = single_line.trim();
    if trimmed.len() <= MAX_JOIN_DESC_BYTES {
        return trimmed.to_string();
    }
    let mut end = MAX_JOIN_DESC_BYTES;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    trimmed[..end].trim_end().to_string()
}

#[allow(clippy::too_many_lines)]
fn join_conversation_with_events_tx(
    tx: &Transaction<'_>,
    conversation_id: &str,
    requested_name: Option<&str>,
    description: &str,
    reclaim: bool,
    max_pending_per_recipient: usize,
    now: i64,
) -> Result<JoinedOutcome, StoreError> {
    let mut description = sanitize_join_description(description);
    let conv_exists: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM conversations WHERE conversation_id = ?1)",
        [conversation_id],
        |r| r.get(0),
    )?;
    if !conv_exists {
        return Err(StoreError::NotFound(format!(
            "conversation `{conversation_id}` is not registered"
        )));
    }

    // Resolve name + predecessor when `--reclaim` is requested (`ADR-0010`):
    // - If `requested_name` is omitted, resolve via `conversations.cleared_from_conv_id`.
    // - Judge predecessor liveness strictly by ACTIVE ATTACHMENTS, NEVER by PID (`kill(pid, 0)`),
    //   because Claude `/clear` keeps the exact same OS PID while emitting `SessionEnd`!
    let mut reclaimed = false;
    let mut reclaimed_group: Option<(String, i64)> = None;
    let mut reclaimed_display_order: i64 = 0;
    let resolved_name: String;

    if reclaim {
        let predecessor: Option<(String, i64, String, String)> = if let Some(n) = requested_name {
            tx.query_row(
                "SELECT conversation_id, epoch, name, description FROM memberships
                 WHERE name = ?1 AND status IN ('active', 'offline')
                 ORDER BY epoch DESC LIMIT 1",
                [n],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?
        } else {
            let cleared_from: Option<String> = tx
                .query_row(
                    "SELECT cleared_from_conv_id FROM conversations WHERE conversation_id = ?1",
                    [conversation_id],
                    |r| r.get::<_, Option<String>>(0),
                )
                .optional()?
                .flatten();
            if let Some(old_cid) = cleared_from {
                tx.query_row(
                    "SELECT conversation_id, epoch, name, description FROM memberships
                     WHERE conversation_id = ?1 AND status IN ('active', 'offline')
                     ORDER BY epoch DESC LIMIT 1",
                    [&old_cid],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .optional()?
            } else {
                None
            }
        };

        let Some((holder_conv, holder_epoch, holder_name, holder_desc)) = predecessor else {
            return Err(StoreError::NotFound(
                "no reclaimable predecessor membership found for `--reclaim`".to_string(),
            ));
        };
        if holder_conv == conversation_id {
            return Err(StoreError::InvalidState(
                "cannot `--reclaim` from the same conversation".to_string(),
            ));
        }

        // Strict attachment-based liveness check (`ADR-0010`, `A-H7`): refuse if ANY window/process
        // still holds an active attachment OR live secondary observer row on the predecessor!
        let holder_has_live_window: bool = tx.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM attachments
                WHERE conversation_id = ?1 AND (active = 1 OR (state != 'detached' AND attachment_id LIKE 'obs-%'))
            )",
            [&holder_conv],
            |r| r.get(0),
        )?;
        if holder_has_live_window {
            return Err(StoreError::PredecessorStillActive {
                conversation_id: holder_conv,
            });
        }

        // Capture predecessor group assignment & ungrouped display_order BEFORE leaving so
        // `/clear --reclaim` preserves them atomically onto the successor `(conv_id, next_epoch)` (`B7`)!
        let pred_group_membership: Option<(String, i64)> = tx
            .query_row(
                "SELECT group_id, display_order FROM group_members
                 WHERE conversation_id = ?1 AND membership_epoch = ?2",
                params![holder_conv, holder_epoch],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let pred_display_order: i64 = tx
            .query_row(
                "SELECT display_order FROM memberships
                 WHERE conversation_id = ?1 AND epoch = ?2",
                params![holder_conv, holder_epoch],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or(0);

        // Atomically end predecessor membership, drop its pending mail, close obligations,
        // and delete its subscriptions & group assignment (`SPEC.md` L27, `ADR-0010`, `B7`)!
        leave_conversation_tx(tx, &holder_conv, now)?;
        tx.execute(
            "UPDATE conversations SET cleared_from_conv_id = NULL, updated_at = ?1
             WHERE conversation_id = ?2",
            params![now, conversation_id],
        )?;

        resolved_name = holder_name;
        if description.is_empty() {
            description = holder_desc;
        }
        reclaimed = true;
        reclaimed_group = pred_group_membership;
        reclaimed_display_order = pred_display_order;
    } else {
        let Some(n) = requested_name.filter(|s| !s.trim().is_empty()) else {
            return Err(StoreError::InvalidState(
                "joinas requires a member name unless using `--reclaim` with verified `/clear` lineage"
                    .to_string(),
            ));
        };
        resolved_name = n.to_string();
    }

    callyard_protocol::validate_member_name(&resolved_name)
        .map_err(|e| StoreError::InvalidState(e.to_string()))?;

    // If this conversation is already live under the exact same name, return idempotently (no duplicate join event!).
    if let Some(existing) = get_live_membership_conn(tx, conversation_id)? {
        if existing.name == resolved_name {
            let description_changed =
                !description.is_empty() && existing.description != description;
            if description_changed {
                tx.execute(
                    "UPDATE memberships SET description = ?1 WHERE conversation_id = ?2 AND epoch = ?3",
                    params![description, conversation_id, existing.epoch],
                )?;
            }
            return Ok(JoinedOutcome {
                membership: MembershipRecord {
                    description: if description.is_empty() {
                        existing.description
                    } else {
                        description
                    },
                    ..existing
                },
                join_event_short_id: None,
                join_event_notified: 0,
                reclaimed: false,
                already_joined: true,
                description_changed,
            });
        }
        return Err(StoreError::InvalidState(format!(
            "conversation is already joined as `@{}`; leave first before joining as `@{resolved_name}`",
            existing.name
        )));
    }

    // Check whether another conversation or group currently owns `resolved_name` (`ADR-0012` §7).
    let holder_exists: bool = tx.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM memberships
            WHERE name = ?1 AND status IN ('active', 'offline')
        )",
        [&resolved_name],
        |r| r.get(0),
    )?;
    if holder_exists || crate::m45a_store::group_name_exists_tx(tx, &resolved_name)? {
        return Err(StoreError::NameConflict {
            name: resolved_name,
        });
    }

    let table_max_epoch: i64 = tx.query_row(
        "SELECT COALESCE(MAX(epoch), 0) FROM memberships WHERE conversation_id = ?1",
        [conversation_id],
        |r| r.get(0),
    )?;
    // `L8`: Respect persistent monotonic high-water epoch watermark so purging departed rows
    // never resets epoch back to 1.
    let watermark_key = format!("max_epoch:{conversation_id}");
    let meta_max_epoch: i64 = tx
        .query_row(
            "SELECT value FROM meta WHERE key = ?1",
            [&watermark_key],
            |r| r.get::<_, String>(0),
        )
        .optional()?
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(0);
    let next_epoch = table_max_epoch.max(meta_max_epoch) + 1;

    let has_active_att: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM attachments WHERE conversation_id = ?1 AND active = 1)",
        [conversation_id],
        |r| r.get(0),
    )?;
    let initial_status = if has_active_att { "active" } else { "offline" };

    tx.execute(
        "INSERT INTO memberships
            (conversation_id, epoch, name, description, status, joined_at, display_order)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            conversation_id,
            next_epoch,
            resolved_name,
            description,
            initial_status,
            now,
            reclaimed_display_order
        ],
    )?;

    if let Some((gid, gm_order)) = reclaimed_group {
        let group_still_exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM groups WHERE group_id = ?1)",
            [&gid],
            |r| r.get(0),
        )?;
        if group_still_exists {
            tx.execute(
                "INSERT OR REPLACE INTO group_members
                    (group_id, conversation_id, membership_epoch, display_order)
                 VALUES (?1, ?2, ?3, ?4)",
                params![gid, conversation_id, next_epoch, gm_order],
            )?;
            tx.execute(
                "UPDATE groups SET revision = revision + 1, updated_at = ?1 WHERE group_id = ?2",
                params![now, gid],
            )?;
        }
    }

    // Clear any stale pre-join `pending_restart_cause` / session-end markers on a fresh join so
    // a subsequent same-boot daemon upgrade can NEVER emit a stale reboot notice (`R8-#3`).
    tx.execute(
        "UPDATE conversations
         SET pending_restart_cause = NULL, pending_restart_detail = NULL,
             last_session_end_at = NULL, last_session_end_reason = NULL, updated_at = ?1
         WHERE conversation_id = ?2",
        params![now, conversation_id],
    )?;

    let membership = MembershipRecord {
        conversation_id: conversation_id.to_string(),
        epoch: next_epoch,
        name: resolved_name.clone(),
        description: description.clone(),
        status: initial_status.to_string(),
        dnd_until: None,
        compaction_epoch: 0,
        guidance_delivered_epoch: 0,
    };

    // Atomic `join` registry event + numbered `event_seq` + unified `short_id_registry` entry
    // + per-subscriber deliveries (`SPEC.md` L39-46, `Codex #6`). NEVER emitted on `--reclaim`!
    let mut join_event_short_id = None;
    let mut join_event_notified = 0usize;
    if !reclaimed {
        let mut sub_stmt = tx.prepare(
            "SELECT s.conversation_id, s.membership_epoch, m.name
             FROM subscriptions s
             JOIN memberships m
               ON m.conversation_id = s.conversation_id AND m.epoch = s.membership_epoch
             WHERE s.event_kind = 'join'
               AND m.status IN ('active', 'offline')
               AND NOT (s.conversation_id = ?1 AND s.membership_epoch = ?2)
             ORDER BY m.name ASC",
        )?;
        let subscribers: Vec<(String, i64, String)> = sub_stmt
            .query_map(params![conversation_id, next_epoch], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        drop(sub_stmt);

        // Enforce per-recipient pending queue limit on join-event fan-out too (`R4-M2`),
        // skipping subscribers already at or above `max_pending_per_recipient` (excluding
        // inbox-fetched deliveries that workers skip).
        let mut eligible_subscribers = Vec::with_capacity(subscribers.len());
        for (sub_conv, sub_epoch, sub_name) in subscribers {
            let pending_count = usize::try_from(tx.query_row(
                "SELECT COUNT(*) FROM deliveries
                 WHERE recipient_conv_id = ?1 AND recipient_epoch = ?2
                   AND status IN ('stored', 'claimed', 'attempting', 'failed_retryable')
                   AND inbox_fetched_at IS NULL",
                params![sub_conv, sub_epoch],
                |r| r.get::<_, i64>(0),
            )?)
            .unwrap_or(0);
            if pending_count < max_pending_per_recipient {
                eligible_subscribers.push((sub_conv, sub_epoch, sub_name));
            }
        }

        let machine_id: String =
            tx.query_row("SELECT value FROM meta WHERE key = 'machine_id'", [], |r| {
                r.get(0)
            })?;
        let yard_paused: bool = tx
            .query_row("SELECT value FROM meta WHERE key = 'paused'", [], |r| {
                r.get::<_, String>(0)
            })
            .optional()?
            .as_deref()
            == Some("1");

        let env_msg_id = Uuid::now_v7().to_string();
        let event_short_id = allocate_short_id_tx(tx, "event", &env_msg_id, now)?;
        let body_sha256 = sha256_hex(description.as_bytes());
        let expires_at = now.saturating_add(DEFAULT_EVENT_TTL_SECS);
        let sub_names: Vec<&str> = eligible_subscribers
            .iter()
            .map(|(_, _, n)| n.as_str())
            .collect();
        let recip_json = serde_json::to_string(&sub_names)?;

        tx.execute(
            "INSERT INTO messages
                (msg_id, short_id, origin_machine_id, sender_conv_id, sender_epoch, sender_name,
                 msg_type, reply_to_msg_id, causal_depth, body, body_sha256, created_at, expires_at,
                 brb_run_id, recipient_names_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 6, NULL, 0, ?7, ?8, ?9, ?10, NULL, ?11)",
            params![
                env_msg_id,
                event_short_id,
                machine_id,
                conversation_id,
                next_epoch,
                resolved_name,
                description,
                body_sha256,
                now,
                expires_at,
                recip_json
            ],
        )?;

        let event_payload = serde_json::json!({
            "event_kind": "join",
            "short_id": event_short_id,
            "subject_conv_id": conversation_id,
            "subject_epoch": next_epoch,
            "subject_name": resolved_name,
            "description": description,
            "subscribers": sub_names,
        });
        tx.execute(
            "INSERT INTO registry_events
                (short_id, envelope_msg_id, event_kind, subject_conv_id, subject_epoch,
                 subject_name, payload_json, created_at)
             VALUES (?1, ?2, 'join', ?3, ?4, ?5, ?6, ?7)",
            params![
                event_short_id,
                env_msg_id,
                conversation_id,
                next_epoch,
                resolved_name,
                serde_json::to_string(&event_payload)?,
                now
            ],
        )?;

        for (sub_conv, sub_epoch, _sub_name) in &eligible_subscribers {
            let next_seq: i64 = tx.query_row(
                "SELECT COALESCE(MAX(recipient_seq), 0) + 1
                 FROM deliveries
                 WHERE recipient_conv_id = ?1 AND recipient_epoch = ?2 AND lane = 'peer'",
                params![sub_conv, sub_epoch],
                |r| r.get(0),
            )?;
            let dnd_active: bool = tx
                .query_row(
                    "SELECT dnd_until FROM memberships WHERE conversation_id = ?1 AND epoch = ?2",
                    params![sub_conv, sub_epoch],
                    |r| r.get::<_, Option<i64>>(0),
                )
                .optional()?
                .flatten()
                .is_some_and(|until| until > now);
            let dlv_id = format!("dlv-{}", Uuid::now_v7().simple());
            tx.execute(
                "INSERT INTO deliveries
                    (delivery_id, msg_id, recipient_conv_id, recipient_epoch, recipient_seq,
                     lane, status, held_paused, held_dnd, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, 'peer', 'stored', ?6, ?7, ?8, ?8)",
                params![
                    dlv_id,
                    env_msg_id,
                    sub_conv,
                    sub_epoch,
                    next_seq,
                    i64::from(yard_paused),
                    i64::from(dnd_active),
                    now
                ],
            )?;
        }

        join_event_short_id = Some(event_short_id);
        join_event_notified = eligible_subscribers.len();
    }

    // If a `brb` countdown is currently active, atomically enroll this newly joined member,
    // bump `roster_revision`, and enqueue their Type-5 notice immediately (`M3-03`, `M3-04`).
    let _ = crate::brb_store::notify_active_brb_on_join_tx(
        tx,
        conversation_id,
        next_epoch,
        &resolved_name,
        now,
    )?;

    Ok(JoinedOutcome {
        membership,
        join_event_short_id,
        join_event_notified,
        reclaimed,
        already_joined: false,
        description_changed: false,
    })
}

fn parse_inbox_cursor(raw: &str) -> Result<(i64, i64, i64, i64), StoreError> {
    let mut parts = raw.split(':');
    let (Some(a), Some(b), Some(c), Some(d), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return Err(StoreError::InvalidState(format!(
            "invalid inbox pagination cursor `{raw}`"
        )));
    };
    let parse_i64 = |s: &str| {
        s.parse::<i64>().map_err(|_| {
            StoreError::InvalidState(format!("invalid inbox pagination cursor `{raw}`"))
        })
    };
    let tier = parse_i64(a)?;
    if !(0..=3).contains(&tier) {
        return Err(StoreError::InvalidState(format!(
            "invalid inbox pagination cursor tier in `{raw}`"
        )));
    }
    Ok((tier, parse_i64(b)?, parse_i64(c)?, parse_i64(d)?))
}

fn join_conversation_tx(
    tx: &Transaction<'_>,
    conversation_id: &str,
    name: &str,
    description: &str,
    reclaim: bool,
    now: i64,
) -> Result<MembershipRecord, StoreError> {
    join_conversation_with_events_tx(
        tx,
        conversation_id,
        Some(name),
        description,
        reclaim,
        RateLimitPolicy::default().max_pending_per_recipient,
        now,
    )
    .map(|o| o.membership)
}

fn leave_conversation_tx(
    tx: &Transaction<'_>,
    conversation_id: &str,
    now: i64,
) -> Result<MembershipRecord, StoreError> {
    let rec = get_live_membership_conn(tx, conversation_id)?.ok_or_else(|| {
        StoreError::NotFound(format!(
            "conversation `{conversation_id}` is not currently joined"
        ))
    })?;

    tx.execute(
        "UPDATE memberships SET status = 'left', left_at = ?1
         WHERE conversation_id = ?2 AND epoch = ?3",
        params![now, conversation_id, rec.epoch],
    )?;

    // Drop any undelivered pre-attempting mail for the departed epoch (`ADR-0004`).
    // Deliveries already in `attempting` stay untouched so in-flight handoffs record honestly.
    tx.execute(
        "UPDATE deliveries
         SET status = 'dropped', claim_owner = NULL, updated_at = ?1
         WHERE recipient_conv_id = ?2 AND recipient_epoch = ?3
           AND status IN ('stored', 'claimed', 'failed_retryable')",
        params![now, conversation_id, rec.epoch],
    )?;

    // Close open request obligations as `closed_unreplied` when recipient departs.
    tx.execute(
        "UPDATE request_obligations
         SET state = 'closed_unreplied',
             closed_reason = COALESCE(closed_reason, 'member_left'),
             reminder_due_at = NULL,
             updated_at = ?1
         WHERE recipient_conv_id = ?2 AND recipient_epoch = ?3 AND state = 'open'",
        params![now, conversation_id, rec.epoch],
    )?;

    // End all registry event subscriptions & group assignments bound to the departed epoch (`B7`).
    tx.execute(
        "DELETE FROM subscriptions
         WHERE conversation_id = ?1 AND membership_epoch = ?2",
        params![conversation_id, rec.epoch],
    )?;
    let departed_gid: Option<String> = tx
        .query_row(
            "SELECT group_id FROM group_members
             WHERE conversation_id = ?1 AND membership_epoch = ?2 LIMIT 1",
            params![conversation_id, rec.epoch],
            |r| r.get(0),
        )
        .optional()?;
    tx.execute(
        "DELETE FROM group_members
         WHERE conversation_id = ?1 AND membership_epoch = ?2",
        params![conversation_id, rec.epoch],
    )?;
    if let Some(gid) = departed_gid {
        tx.execute(
            "UPDATE groups SET revision = revision + 1, updated_at = ?1 WHERE group_id = ?2",
            params![now, gid],
        )?;
    }

    // Transition any open `brb` run entry for this departed member to `departed_mid_run` (`ADR-0004`).
    let _ = crate::brb_store::mark_brb_departed_on_leave_tx(tx, conversation_id, rec.epoch, now)?;

    Ok(MembershipRecord {
        status: "left".to_string(),
        ..rec
    })
}

fn row_to_event_command(r: &rusqlite::Row<'_>) -> rusqlite::Result<EventCommandSpec> {
    let args_json: String = r.get(4)?;
    let args: Vec<String> = serde_json::from_str(&args_json).unwrap_or_default();
    let policy_str: String = r.get(8)?;
    let policy = match policy_str.as_str() {
        "retry" => EventCmdPolicy::Retry,
        _ => EventCmdPolicy::Skip,
    };
    Ok(EventCommandSpec {
        command_id: r.get(0)?,
        event_kind: r.get(1)?,
        executable: r.get(2)?,
        executable_sha256: r.get(3)?,
        args,
        cwd: r.get(5)?,
        timeout_ms: u64::try_from(r.get::<_, i64>(6)?).unwrap_or(5_000),
        max_output_bytes: usize::try_from(r.get::<_, i64>(7)?).unwrap_or(16_384),
        policy,
        enabled: r.get::<_, i64>(9)? != 0,
        created_at: r.get(10)?,
    })
}

fn get_live_membership_conn(
    conn: &Connection,
    conversation_id: &str,
) -> Result<Option<MembershipRecord>, StoreError> {
    conn.query_row(
        "SELECT conversation_id, epoch, name, description, status, dnd_until,
                compaction_epoch, guidance_delivered_epoch
         FROM memberships
         WHERE conversation_id = ?1 AND status IN ('active', 'offline')
         ORDER BY epoch DESC LIMIT 1",
        [conversation_id],
        row_to_membership,
    )
    .optional()
    .map_err(StoreError::from)
}

fn load_attachment_by_id(
    conn: &Connection,
    attachment_id: &str,
) -> Result<Option<AttachmentRecord>, StoreError> {
    conn.query_row(
        "SELECT a.attachment_id, a.conversation_id, c.native_id, a.attachment_gen,
                a.auth_cap_hash, a.plugin_cap_hash, a.root_pid, a.harness, a.harness_version,
                a.sandbox_mode, a.permission_mode, c.cwd, a.endpoint_meta_json, a.active
         FROM attachments a
         JOIN conversations c ON c.conversation_id = a.conversation_id
         WHERE a.attachment_id = ?1",
        [attachment_id],
        row_to_attachment,
    )
    .optional()
    .map_err(StoreError::from)
}

fn row_to_attachment(r: &rusqlite::Row<'_>) -> rusqlite::Result<AttachmentRecord> {
    let meta_json: String = r.get(12)?;
    let endpoint_meta = serde_json::from_str(&meta_json).unwrap_or(serde_json::Value::Null);
    Ok(AttachmentRecord {
        attachment_id: r.get(0)?,
        conversation_id: r.get(1)?,
        native_session_id: r.get(2)?,
        attachment_gen: r.get(3)?,
        auth_cap_hash: r.get(4)?,
        plugin_cap_hash: r.get(5)?,
        root_pid: u32::try_from(r.get::<_, i64>(6)?).unwrap_or(0),
        harness: r.get(7)?,
        harness_version: r.get(8)?,
        sandbox_mode: r.get(9)?,
        permission_mode: r.get(10)?,
        cwd: r.get(11)?,
        endpoint_meta,
        active: r.get::<_, i64>(13)? != 0,
    })
}

fn row_to_membership(r: &rusqlite::Row<'_>) -> rusqlite::Result<MembershipRecord> {
    Ok(MembershipRecord {
        conversation_id: r.get(0)?,
        epoch: r.get(1)?,
        name: r.get(2)?,
        description: r.get(3)?,
        status: r.get(4)?,
        dnd_until: r.get(5)?,
        compaction_epoch: r.get(6)?,
        guidance_delivered_epoch: r.get(7)?,
    })
}

fn row_to_delivery(r: &rusqlite::Row<'_>) -> rusqlite::Result<DeliveryRecord> {
    let lane_str: String = r.get(5)?;
    let status_str: String = r.get(6)?;
    Ok(DeliveryRecord {
        delivery_id: r.get(0)?,
        msg_id: r.get(1)?,
        recipient_conv_id: r.get(2)?,
        recipient_epoch: r.get(3)?,
        recipient_seq: r.get(4)?,
        lane: DeliveryLane::parse(&lane_str).unwrap_or(DeliveryLane::Peer),
        status: parse_delivery_status(&status_str).unwrap_or(DeliveryStatus::Unknown),
        holds: HoldFlags {
            paused: r.get::<_, i64>(7)? != 0,
            dnd: r.get::<_, i64>(8)? != 0,
        },
        claim_owner: r.get(9)?,
        daemon_gen: r.get(10)?,
        expected_attachment_gen: r.get(11)?,
        attempt_id: r.get(12)?,
        attempt_count: r.get(13)?,
        uncertain_attempt_id: r.get(14)?,
        uncertain_at: r.get(15)?,
        observed_at: r.get(16)?,
        observed_attempt_id: r.get(17)?,
        observed_native_corr_id: r.get(18)?,
        replied_at: r.get(19)?,
        reply_msg_id: r.get(20)?,
        inbox_fetched_at: r.get(21)?,
        native_corr_id: r.get(22)?,
        rendered_envelope_sha256: r.get(23)?,
    })
}

fn is_tombstoned_short_id_tx(tx: &Transaction<'_>, short_id: &str) -> Result<bool, StoreError> {
    let found: Option<Option<i64>> = tx
        .query_row(
            "SELECT tombstoned_at FROM short_id_registry WHERE short_id = ?1",
            [short_id],
            |r| r.get(0),
        )
        .optional()?;
    Ok(matches!(found, Some(Some(_))))
}

pub(crate) fn allocate_short_id_tx(
    tx: &Transaction<'_>,
    kind: &str,
    full_id: &str,
    now: i64,
) -> Result<String, StoreError> {
    for len in [3usize, 4, 5, 6] {
        for _ in 0..32 {
            let candidate = random_short_code(len);
            let exists: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM short_id_registry WHERE short_id = ?1)",
                [&candidate],
                |r| r.get(0),
            )?;
            if !exists {
                tx.execute(
                    "INSERT INTO short_id_registry (short_id, kind, full_id, created_at)
                     VALUES (?1, ?2, ?3, ?4)",
                    params![candidate, kind, full_id, now],
                )?;
                return Ok(candidate);
            }
        }
    }
    Err(StoreError::InvalidState(
        "exhausted short ID allocation attempts".to_string(),
    ))
}

#[allow(clippy::type_complexity)]
fn append_delivery_event_tx(
    tx: &Transaction<'_>,
    delivery_id: &str,
    event_kind: &str,
    status: &str,
    now: i64,
) -> Result<(), StoreError> {
    let row: Option<(
        String,
        String,
        Option<String>,
        Option<i64>,
        String,
        i64,
        String,
    )> = tx
        .query_row(
            "SELECT d.msg_id, m.short_id, m.sender_conv_id, m.sender_epoch,
                    d.recipient_conv_id, d.recipient_epoch, m.sender_name
             FROM deliveries d
             JOIN messages m ON m.msg_id = d.msg_id
             WHERE d.delivery_id = ?1",
            [delivery_id],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                ))
            },
        )
        .optional()?;
    if let Some((
        msg_id,
        short_id,
        sender_conv_id,
        sender_epoch,
        recipient_conv_id,
        recipient_epoch,
        sender_name,
    )) = row
    {
        Store::append_event_log_tx(
            tx,
            event_kind,
            &serde_json::json!({
                "delivery_id": delivery_id,
                "msg_id": msg_id,
                "short_id": short_id,
                "sender_name": sender_name,
                "sender_conv_id": sender_conv_id,
                "sender_epoch": sender_epoch,
                "recipient_conv_id": recipient_conv_id,
                "recipient_epoch": recipient_epoch,
                "status": status,
            }),
            now,
        )?;
    }
    Ok(())
}

pub(crate) fn random_short_code(len: usize) -> String {
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut rng = rand::rng();
    (0..len)
        .map(|_| {
            let idx = rng.random_range(0..ALPHABET.len());
            char::from(ALPHABET[idx])
        })
        .collect()
}

fn random_token(byte_len: usize) -> String {
    let mut bytes = vec![0u8; byte_len];
    rand::rng().fill(&mut bytes[..]);
    hex::encode(bytes)
}

fn parse_delivery_status(raw: &str) -> Result<DeliveryStatus, StoreError> {
    match raw {
        "stored" => Ok(DeliveryStatus::Stored),
        "claimed" => Ok(DeliveryStatus::Claimed),
        "attempting" => Ok(DeliveryStatus::Attempting),
        "accepted" => Ok(DeliveryStatus::Accepted),
        "replied" => Ok(DeliveryStatus::Replied),
        "expired" => Ok(DeliveryStatus::Expired),
        "unknown" => Ok(DeliveryStatus::Unknown),
        "failed_retryable" => Ok(DeliveryStatus::FailedRetryable),
        "dropped" => Ok(DeliveryStatus::Dropped),
        other => Err(StoreError::InvalidState(format!(
            "unknown delivery status `{other}`"
        ))),
    }
}

const fn status_to_str(status: DeliveryStatus) -> &'static str {
    match status {
        DeliveryStatus::Stored => "stored",
        DeliveryStatus::Claimed => "claimed",
        DeliveryStatus::Attempting => "attempting",
        DeliveryStatus::Accepted => "accepted",
        DeliveryStatus::Replied => "replied",
        DeliveryStatus::Expired => "expired",
        DeliveryStatus::Unknown => "unknown",
        DeliveryStatus::FailedRetryable => "failed_retryable",
        DeliveryStatus::Dropped => "dropped",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::thread;

    fn reg_params(harness: &str, sid: &str, now: i64) -> RegisterSessionParams {
        RegisterSessionParams {
            harness: harness.to_string(),
            profile_ns: "default".to_string(),
            native_session_id: sid.to_string(),
            root_pid: 4242,
            harness_version: "1.0.0".to_string(),
            sandbox_mode: "sandbox-enabled".to_string(),
            permission_mode: "default".to_string(),
            cwd: "/tmp/ws".to_string(),
            git_branch: Some("main".to_string()),
            model: Some("test-model".to_string()),
            endpoint_meta: serde_json::json!({}),
            start_source: None,
            derived_from_session_id: None,
            now,
        }
    }

    #[test]
    fn opens_file_store_with_wal_synchronous_full_and_fullfsync() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("callyard.db");
        let store = Store::open(&db_path).expect("open store");
        let dur = store.durability();
        assert_eq!(dur.journal_mode.to_ascii_lowercase(), "wal");
        assert!(dur.synchronous >= 2);
        assert!(dur.foreign_keys);
        assert_eq!(dur.fullfsync, cfg!(target_os = "macos"));
        assert_eq!(store.retention_days().expect("retention"), 30);
        assert_eq!(
            store.persisted_guardrails_mode().expect("mode"),
            GuardrailMode::Standard
        );
    }

    #[test]
    fn atomic_call_ticket_consumes_strictly_once_under_concurrency() {
        let store = Arc::new(Store::open_in_memory().expect("store"));
        let now = 1_700_000_000;
        let reg = store
            .register_session(&reg_params("claude", "sid-1", now), false)
            .expect("reg");
        let cmd_hash = sha256_hex(b"send @b hello");
        let (ticket, _exp) = store
            .mint_call_ticket(
                &reg.conversation_id,
                &reg.attachment_id,
                "toolu_1",
                &cmd_hash,
                now,
                60,
            )
            .expect("mint");

        // Wrong PID fails WITHOUT burning the ticket (`M17`).
        assert!(matches!(
            store.consume_call_ticket(&ticket, &cmd_hash, now + 1, |_| false),
            Err(StoreError::PeerPidMismatch { .. })
        ));

        // Wrong command hash fails WITHOUT consuming the ticket.
        assert!(matches!(
            store.consume_call_ticket(&ticket, &sha256_hex(b"tampered"), now + 1, |_| true),
            Err(StoreError::CommandHashMismatch)
        ));

        // 8 concurrent threads race to consume the same single-use ticket: strictly 1 gets `Fresh`!
        let mut handles = Vec::new();
        for _ in 0..8 {
            let s = Arc::clone(&store);
            let t = ticket.clone();
            let h = cmd_hash.clone();
            handles.push(thread::spawn(move || {
                matches!(
                    s.consume_call_ticket(&t, &h, now + 2, |_| true),
                    Ok(TicketConsumeResult::Fresh(_))
                )
            }));
        }
        let fresh_count: usize = handles
            .into_iter()
            .map(|h| h.join().expect("join"))
            .filter(|&ok| ok)
            .count();
        assert_eq!(
            fresh_count, 1,
            "single-use call ticket must be Fresh strictly once"
        );

        // Subsequent presentation with same hash returns AlreadyConsumed (only usable for cached op_id replay).
        assert!(matches!(
            store.consume_call_ticket(&ticket, &cmd_hash, now + 3, |_| true),
            Ok(TicketConsumeResult::AlreadyConsumed(_))
        ));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn clock_controlled_retention_sweep_preserves_tombstones_and_open_obligations() {
        let store = Store::open_in_memory().expect("store");
        let t0 = 1_700_000_000i64;
        let a = store
            .register_session(&reg_params("claude", "sid-a", t0), false)
            .expect("a");
        let b = store
            .register_session(&reg_params("codex", "sid-b", t0), false)
            .expect("b");
        let ma = store
            .join_conversation(&a.conversation_id, "alpha", "a", false, t0)
            .expect("join a");
        let mb = store
            .join_conversation(&b.conversation_id, "beta", "b", false, t0)
            .expect("join b");

        // 1. Old FYI message that was accepted -> eligible for body purge after 30 days.
        let old_fyi = store
            .execute_idempotent("principal-a", Some("op-old-fyi"), "d1", t0, 3600, |tx| {
                Store::create_message_tx(
                    tx,
                    &CreateMessageParams {
                        sender_conv_id: Some(ma.conversation_id.clone()),
                        sender_epoch: Some(ma.epoch),
                        sender_name: ma.name.clone(),
                        msg_type: MessageType::Fyi,
                        reply_to_msg_id: None,
                        causal_depth: 0,
                        body: "sensitive old body".to_string(),
                        recipients: vec![(mb.conversation_id.clone(), mb.epoch, mb.name.clone())],
                        is_broadcast: false,
                        brb_run_id: None,
                        ttl_secs: None,
                        now: t0,
                    },
                )
            })
            .expect("old fyi")
            .into_inner();

        let claim = store
            .claim_next_delivery("w1", 1, t0 + 1, None)
            .expect("claim")
            .expect("claimed");
        assert!(
            store
                .commit_attempting(
                    &claim.delivery_id,
                    "w1",
                    1,
                    claim.expected_attachment_gen,
                    "att-1",
                    "env-sha",
                    t0 + 2
                )
                .expect("attempting")
        );
        store
            .record_attempt_accepted(&claim.delivery_id, "att-1", Some("corr-1"), t0 + 3)
            .expect("accept");

        // 2. Old Type-2 Request whose obligation is STILL open -> MUST NOT purge body yet!
        let old_open_req = store
            .execute_idempotent("principal-a", Some("op-old-req"), "d2", t0, 3600, |tx| {
                Store::create_message_tx(
                    tx,
                    &CreateMessageParams {
                        sender_conv_id: Some(ma.conversation_id.clone()),
                        sender_epoch: Some(ma.epoch),
                        sender_name: ma.name.clone(),
                        msg_type: MessageType::Request,
                        reply_to_msg_id: None,
                        causal_depth: 0,
                        body: "open obligation must survive".to_string(),
                        recipients: vec![(mb.conversation_id.clone(), mb.epoch, mb.name.clone())],
                        is_broadcast: false,
                        brb_run_id: None,
                        ttl_secs: None,
                        now: t0,
                    },
                )
            })
            .expect("old req")
            .into_inner();
        let claim2 = store
            .claim_next_delivery("w1", 1, t0 + 4, None)
            .expect("claim2")
            .expect("claimed2");
        assert!(
            store
                .commit_attempting(
                    &claim2.delivery_id,
                    "w1",
                    1,
                    claim2.expected_attachment_gen,
                    "att-2",
                    "env-sha-2",
                    t0 + 5
                )
                .expect("attempting2")
        );
        store
            .record_attempt_accepted(&claim2.delivery_id, "att-2", Some("corr-2"), t0 + 6)
            .expect("accept2");

        // Add expired pending confirmation & event log entry.
        store
            .create_pending_confirmation("config", "sha", "sum", "{}", t0, 60)
            .expect("cfm");
        store
            .append_event_log("test_old", &serde_json::json!({"ok": true}), t0)
            .expect("ev");

        // Advance clock by 31 days (purges `old_fyi` + 2 old `join` event envelopes = 3 bodies/tombstones).
        let t_31d = t0 + 31 * 86_400;
        let report = store.sweep_retention(t_31d).expect("sweep");
        assert_eq!(report.bodies_purged, 3);
        assert_eq!(report.tombstones_marked, 3);
        assert_eq!(report.idempotency_ops_deleted, 2);
        assert_eq!(report.confirmations_deleted, 1);
        // 1 manual `test_old` event + 7 in-tx message/obligation/delivery events emitted at t0..t0+6.
        assert_eq!(report.event_log_deleted, 8);

        // Old FYI body is purged AND short_id_registry tombstone is preserved!
        let shown_fyi = store
            .load_message_by_short_id(&old_fyi.short_id)
            .expect("load purged");
        assert!(shown_fyi.body.is_none());
        assert!(shown_fyi.body_purged);
        assert_eq!(
            store
                .short_id_registry_status(&old_fyi.short_id)
                .expect("reg status"),
            Some(Some(t_31d))
        );

        // Open Type-2 request body survived retention sweep!
        let shown_req = store
            .load_message_by_short_id(&old_open_req.short_id)
            .expect("load open req");
        assert_eq!(
            shown_req.body.as_deref(),
            Some("open obligation must survive")
        );
        assert!(!shown_req.body_purged);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn type_5_priority_lane_skips_stalled_peer_mail() {
        let store = Store::open_in_memory().expect("store");
        let now = 1_700_000_000;
        let a = store
            .register_session(&reg_params("claude", "sid-a", now), false)
            .expect("a");
        let b = store
            .register_session(&reg_params("codex", "sid-b", now), false)
            .expect("b");
        let ma = store
            .join_conversation(&a.conversation_id, "alpha", "a", false, now)
            .expect("ja");
        let mb = store
            .join_conversation(&b.conversation_id, "beta", "b", false, now)
            .expect("jb");

        // Enqueue 2 peer messages (seq 1, seq 2) and 1 Type-5 operator notice.
        let m1 = store
            .execute_idempotent("a", None, "d1", now, 60, |tx| {
                Store::create_message_tx(
                    tx,
                    &CreateMessageParams {
                        sender_conv_id: Some(ma.conversation_id.clone()),
                        sender_epoch: Some(ma.epoch),
                        sender_name: ma.name.clone(),
                        msg_type: MessageType::Fyi,
                        reply_to_msg_id: None,
                        causal_depth: 0,
                        body: "peer 1".to_string(),
                        recipients: vec![(mb.conversation_id.clone(), mb.epoch, mb.name.clone())],
                        is_broadcast: false,
                        brb_run_id: None,
                        ttl_secs: None,
                        now,
                    },
                )
            })
            .expect("m1")
            .into_inner();
        let _m2 = store
            .execute_idempotent("a", None, "d2", now + 1, 60, |tx| {
                Store::create_message_tx(
                    tx,
                    &CreateMessageParams {
                        sender_conv_id: Some(ma.conversation_id.clone()),
                        sender_epoch: Some(ma.epoch),
                        sender_name: ma.name.clone(),
                        msg_type: MessageType::Fyi,
                        reply_to_msg_id: None,
                        causal_depth: 0,
                        body: "peer 2".to_string(),
                        recipients: vec![(mb.conversation_id.clone(), mb.epoch, mb.name.clone())],
                        is_broadcast: false,
                        brb_run_id: None,
                        ttl_secs: None,
                        now: now + 1,
                    },
                )
            })
            .expect("m2")
            .into_inner();

        // Stall peer 1 in failed_retryable (backing off for 60s).
        let c1 = store
            .claim_next_delivery("w", 1, now + 2, None)
            .expect("claim")
            .expect("c1");
        assert_eq!(c1.msg_id, m1.msg_id);
        assert!(
            store
                .commit_attempting(
                    &c1.delivery_id,
                    "w",
                    1,
                    c1.expected_attachment_gen,
                    "a1",
                    "sha",
                    now + 2
                )
                .expect("att")
        );
        store
            .record_attempt_retryable(&c1.delivery_id, "a1", "busy", now + 60, now + 2)
            .expect("retryable");

        // Peer 2 MUST wait behind stalled peer 1.
        assert!(
            store
                .claim_next_delivery("w", 1, now + 3, None)
                .expect("claim while stalled")
                .is_none()
        );

        // Now enqueue a Type-5 operator notice -> MUST skip stalled peer 1 immediately!
        let op_msg = store
            .execute_idempotent("op", None, "d3", now + 3, 60, |tx| {
                Store::create_message_tx(
                    tx,
                    &CreateMessageParams {
                        sender_conv_id: None,
                        sender_epoch: None,
                        sender_name: "operator".to_string(),
                        msg_type: MessageType::Operator,
                        reply_to_msg_id: None,
                        causal_depth: 0,
                        body: "rebooting soon".to_string(),
                        recipients: vec![(mb.conversation_id.clone(), mb.epoch, mb.name.clone())],
                        is_broadcast: false,
                        brb_run_id: Some("r2m".to_string()),
                        ttl_secs: None,
                        now: now + 3,
                    },
                )
            })
            .expect("op")
            .into_inner();

        let c_op = store
            .claim_next_delivery("w", 1, now + 4, None)
            .expect("claim op")
            .expect("priority notice must skip stalled peer mail");
        assert_eq!(c_op.msg_id, op_msg.msg_id);
        assert_eq!(c_op.lane, DeliveryLane::OperatorPriority);
    }

    #[test]
    fn watch_snapshot_emits_verified_host_hint_while_peer_list_and_find_omit_it() {
        let store = Store::open_in_memory().expect("store");
        let now = 1_770_000_000;

        // Register a session attempting to spoof `app_pid`, `bundle_id`, and `tmux_client_pid`
        // via untrusted registration metadata (`H1`).
        let mut params = reg_params("claude", "sess-hint-1", now);
        params.root_pid = 4123;
        params.endpoint_meta = serde_json::json!({
            "host_kind": "tmux",
            "os_window": {
                "app_pid": 99999,
                "bundle_id": "com.apple.Safari",
                "tmux_client_pid": 88888,
                "window_id": "42",
                "title": "dev-shell"
            }
        });
        let reg = store.register_session(&params, true).expect("register");
        store
            .join_conversation(
                &reg.conversation_id,
                "alpha",
                "worker alpha",
                false,
                now + 1,
            )
            .expect("join");

        // Peer `list_members` and `find_members` MUST omit `host_window_hint` completely.
        let peer_listed = store.list_members().expect("list_members");
        assert_eq!(peer_listed.len(), 1);
        assert!(peer_listed[0].host_window_hint.is_none());
        let peer_json = serde_json::to_string(&peer_listed[0]).expect("serialize peer member");
        assert!(
            !peer_json.contains("host_window_hint"),
            "peer MemberSummary JSON must omit host_window_hint: {peer_json}"
        );
        let peer_found = store.find_members("alpha").expect("find_members");
        assert_eq!(peer_found.len(), 1);
        assert!(peer_found[0].host_window_hint.is_none());

        // Operator `read_watch_snapshot_data` emits ONLY kernel-verified `root_pid` +
        // disambiguation fields (`window_id`, `title`), rejecting registration-spoofed `app_pid`,
        // `bundle_id`, and `tmux_client_pid`!
        let snap1 = store
            .read_watch_snapshot_data(10, 10, now + 2)
            .expect("watch_snapshot 1");
        let h1 = snap1.members[0]
            .host_window_hint
            .as_ref()
            .expect("operator WatchSnapshot must include host_window_hint");
        assert_eq!(h1.root_pid, Some(4123));
        assert_eq!(h1.app_pid, None);
        assert_eq!(h1.bundle_id, None);
        assert_eq!(
            h1.tmux_client_pid, None,
            "H1: registration-supplied tmux_client_pid must be stripped"
        );
        assert_eq!(h1.window_id.as_deref(), Some("42"));
        assert_eq!(h1.title.as_deref(), Some("dev-shell"));

        // Daemon-side host enrichment (`update_attachment_host_surface`) MAY persist a verified
        // `tmux_client_pid` for `host_kind == "tmux"` (`M8`), which `WatchSnapshot` surfaces.
        let updated = store
            .update_attachment_host_surface(
                &reg.attachment_id,
                "tmux",
                "/tmp/tmux-501/default:777",
                "%9",
                &serde_json::json!({
                    "app_pid": 777,
                    "tmux_client_pid": 5200,
                    "window_id": "@4",
                    "title": "dev"
                }),
                &serde_json::Map::new(),
                Some(reg.location_rev),
                now + 3,
            )
            .expect("update_attachment_host_surface");
        assert!(updated);

        let snap2 = store
            .read_watch_snapshot_data(10, 10, now + 4)
            .expect("watch_snapshot 2");
        let h2 = snap2.members[0]
            .host_window_hint
            .as_ref()
            .expect("operator WatchSnapshot hint after daemon enrichment");
        assert_eq!(h2.root_pid, Some(4123));
        assert_eq!(h2.tmux_client_pid, Some(5200));
        assert_eq!(h2.app_pid, None);
        assert_eq!(h2.bundle_id, None);
    }
}
