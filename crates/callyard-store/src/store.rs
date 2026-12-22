//! Core SQLite store implementation (`M2a-02`).

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use callyard_protocol::{
    DEFAULT_INLINE_BODY_LIMIT, DeliveryStatus, GuardrailMode, HoldFlags, InboxItem,
    IsolationBoundary, MAX_JOIN_DESC_BYTES, MemberSummary, MessageType, PendingConfirmationPrompt,
    RecipientDeliveryView, RetentionSweepSummary, classify_isolation, format_incoming_message,
    format_operator_notice, sanitize_inline_text, sha256_hex,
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
    pub now: i64,
}

/// Result of registering a harness session attachment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredAttachment {
    pub conversation_id: String,
    pub attachment_id: String,
    pub attachment_gen: i64,
    pub hook_token: String,
    pub already_joined_as: Option<String>,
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
    pub brb_run_id: Option<String>,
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
        let tx = conn.transaction()?;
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
        let tx = conn.transaction()?;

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
        let tx = conn.transaction()?;

        let existing_conv: Option<String> = tx
            .query_row(
                "SELECT conversation_id FROM conversations
                 WHERE harness = ?1 AND profile_ns = ?2 AND native_id = ?3",
                params![p.harness, p.profile_ns, p.native_session_id],
                |r| r.get(0),
            )
            .optional()?;

        let conversation_id = if let Some(cid) = existing_conv {
            tx.execute(
                "UPDATE conversations
                 SET cwd = ?1, git_branch = COALESCE(?2, git_branch),
                     model = COALESCE(?3, model), updated_at = ?4
                 WHERE conversation_id = ?5",
                params![p.cwd, p.git_branch, p.model, p.now, cid],
            )?;
            cid
        } else {
            let cid = Uuid::now_v7().to_string();
            tx.execute(
                "INSERT INTO conversations
                    (conversation_id, harness, profile_ns, native_id, cwd, git_branch, model, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8)",
                params![
                    cid,
                    p.harness,
                    p.profile_ns,
                    p.native_session_id,
                    p.cwd,
                    p.git_branch,
                    p.model,
                    p.now
                ],
            )?;
            cid
        };

        // Check for any existing active attachment on this conversation.
        let existing_active: Option<(String, i64, i64, String, String, String, String)> = tx
            .query_row(
                "SELECT attachment_id, attachment_gen, root_pid, endpoint_meta_json,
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
                    ))
                },
            )
            .optional()?;

        let (attachment_id, attachment_gen, hook_token) = if let Some((
            att_id,
            att_gen,
            existing_root_pid,
            old_meta_json,
            old_ver,
            old_sb,
            old_perm,
        )) = existing_active
        {
            if existing_root_pid == i64::from(p.root_pid) {
                // Exact same live OS `root_pid`: co-bind the requested channel token without
                // invalidating the sibling channel, and refresh version/sandbox/permission (`M8`).
                let token = random_token(32);
                let cap_hash = sha256_hex(token.as_bytes());
                let mut merged_meta =
                    serde_json::from_str::<serde_json::Value>(&old_meta_json).unwrap_or_default();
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
                let new_ver = if !p.harness_version.is_empty() && p.harness_version != "unknown" {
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
                if is_plugin_channel {
                    tx.execute(
                        "UPDATE attachments
                         SET plugin_cap_hash = ?1, endpoint_meta_json = ?2,
                             harness_version = ?3, sandbox_mode = ?4, permission_mode = ?5,
                             updated_at = ?6
                         WHERE attachment_id = ?7",
                        params![cap_hash, meta_str, new_ver, new_sb, new_perm, p.now, att_id],
                    )?;
                } else {
                    tx.execute(
                        "UPDATE attachments
                         SET auth_cap_hash = ?1, endpoint_meta_json = ?2,
                             harness_version = ?3, sandbox_mode = ?4, permission_mode = ?5,
                             updated_at = ?6
                         WHERE attachment_id = ?7",
                        params![cap_hash, meta_str, new_ver, new_sb, new_perm, p.now, att_id],
                    )?;
                }
                (att_id, att_gen, token)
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
                         root_pid, harness, harness_version, sandbox_mode, permission_mode, state,
                         endpoint_meta_json, active, created_at, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 'idle', ?11, 1, ?12, ?12)",
                    params![
                        new_att_id,
                        conversation_id,
                        next_gen,
                        auth_hash,
                        plugin_hash,
                        i64::from(p.root_pid),
                        p.harness,
                        p.harness_version,
                        p.sandbox_mode,
                        p.permission_mode,
                        meta_json,
                        p.now
                    ],
                )?;
                (new_att_id, next_gen, token)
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
                     root_pid, harness, harness_version, sandbox_mode, permission_mode, state,
                     endpoint_meta_json, active, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 'idle', ?11, 1, ?12, ?12)",
                params![
                    att_id,
                    conversation_id,
                    next_gen,
                    auth_hash,
                    plugin_hash,
                    i64::from(p.root_pid),
                    p.harness,
                    p.harness_version,
                    p.sandbox_mode,
                    p.permission_mode,
                    meta_json,
                    p.now
                ],
            )?;
            (att_id, next_gen, token)
        };

        let already_joined_as: Option<String> = tx
            .query_row(
                "SELECT name FROM memberships
                 WHERE conversation_id = ?1 AND status IN ('active', 'offline')
                 ORDER BY epoch DESC LIMIT 1",
                [&conversation_id],
                |r| r.get(0),
            )
            .optional()?;

        if already_joined_as.is_some() {
            tx.execute(
                "UPDATE memberships SET status = 'active'
                 WHERE conversation_id = ?1 AND status = 'offline'",
                [&conversation_id],
            )?;
        }

        tx.commit()?;
        Ok(RegisteredAttachment {
            conversation_id,
            attachment_id,
            attachment_gen,
            hook_token,
            already_joined_as,
        })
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

    /// Marks an exited attachment detached and transitions its membership to `'offline'`
    /// if no other active attachment exists (`H3`).
    pub fn mark_attachment_offline(&self, attachment_id: &str, now: i64) -> Result<(), StoreError> {
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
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

    /// Lists `Unknown` and `Attempting` deliveries for a conversation so `UserPromptSubmit`
    /// (`ObservePrompt`) can observe deliveries regardless of whether the worker has settled (`Medium 1`).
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
             WHERE recipient_conv_id = ?1 AND status IN ('unknown', 'attempting')
             ORDER BY created_at ASC",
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
        let tx = conn.transaction()?;
        let rec = join_conversation_tx(&tx, conversation_id, name, description, reclaim, now)?;
        tx.commit()?;
        Ok(rec)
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
        join_conversation_tx(tx, conversation_id, name, description, reclaim, now)
    }

    /// Leaves an active/offline membership for `conversation_id`, marking status `'left'`
    /// and dropping any undelivered `stored` / `failed_retryable` deliveries for that epoch.
    pub fn leave_conversation(
        &self,
        conversation_id: &str,
        now: i64,
    ) -> Result<MembershipRecord, StoreError> {
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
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

    /// Lists all active and offline members with their latest attachment & isolation classification.
    pub fn list_members(&self) -> Result<Vec<MemberSummary>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT m.name, m.description, m.status, c.harness,
                    COALESCE(a.harness_version, 'unknown'),
                    COALESCE(a.sandbox_mode, 'default'),
                    COALESCE(a.permission_mode, 'default'),
                    c.conversation_id, c.native_id, m.epoch,
                    COALESCE(a.attachment_gen, 0), c.cwd
             FROM memberships m
             JOIN conversations c ON c.conversation_id = m.conversation_id
             LEFT JOIN attachments a ON a.conversation_id = m.conversation_id AND a.active = 1
             WHERE m.status IN ('active', 'offline')
             ORDER BY m.name ASC",
        )?;
        let rows = stmt
            .query_map([], |r| {
                let harness: String = r.get(3)?;
                let sandbox_mode: String = r.get(5)?;
                let permission_mode: String = r.get(6)?;
                let isolation: IsolationBoundary =
                    classify_isolation(&harness, &sandbox_mode, &permission_mode);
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
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Increments `compaction_epoch` for a joined conversation (`ADR-0009`).
    pub fn record_compaction(&self, conversation_id: &str) -> Result<i64, StoreError> {
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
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
        let epoch: i64 = tx.query_row(
            "SELECT compaction_epoch FROM memberships
             WHERE conversation_id = ?1 AND status IN ('active', 'offline')
             ORDER BY epoch DESC LIMIT 1",
            [conversation_id],
            |r| r.get(0),
        )?;
        tx.commit()?;
        Ok(epoch)
    }

    /// Checks whether post-compaction guidance must be restored before the next mail (`ADR-0009`).
    pub fn check_guidance(&self, conversation_id: &str) -> Result<(bool, i64, i64), StoreError> {
        let conn = self.lock()?;
        let row: Option<(i64, i64)> = conn
            .query_row(
                "SELECT compaction_epoch, guidance_delivered_epoch
                 FROM memberships
                 WHERE conversation_id = ?1 AND status IN ('active', 'offline')
                 ORDER BY epoch DESC LIMIT 1",
                [conversation_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        match row {
            Some((comp, delivered)) => Ok((delivered < comp, comp, delivered)),
            None => Ok((false, 0, 0)),
        }
    }

    /// Advances `guidance_delivered_epoch` monotonically after post-compaction guidance delivery.
    pub fn ack_guidance(&self, conversation_id: &str, epoch: i64) -> Result<i64, StoreError> {
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        tx.execute(
            "UPDATE memberships
             SET guidance_delivered_epoch = MAX(guidance_delivered_epoch, ?1)
             WHERE conversation_id = ?2 AND status IN ('active', 'offline')",
            params![epoch, conversation_id],
        )?;
        let cur: i64 = tx
            .query_row(
                "SELECT guidance_delivered_epoch FROM memberships
                 WHERE conversation_id = ?1 AND status IN ('active', 'offline')
                 ORDER BY epoch DESC LIMIT 1",
                [conversation_id],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or(0);
        tx.commit()?;
        Ok(cur)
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

    /// Creates a message, registers a unique short ID, enqueues frozen recipient deliveries,
    /// and creates `request_obligations` rows for Type-2 requests (all inside `tx`).
    #[allow(clippy::too_many_lines)]
    pub fn create_message_tx(
        tx: &Transaction<'_>,
        p: &CreateMessageParams,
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
        let expires_at = p.now.saturating_add(retention_days.saturating_mul(86_400));

        tx.execute(
            "INSERT INTO messages
                (msg_id, short_id, origin_machine_id, sender_conv_id, sender_epoch, sender_name,
                 msg_type, reply_to_msg_id, causal_depth, body, body_sha256, created_at, expires_at, brb_run_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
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
                p.brb_run_id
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
            }

            delivery_ids.push(delivery_id);
            recipient_names.push(recip_name.clone());
        }

        Ok(CreatedMessage {
            msg_id,
            short_id,
            delivery_ids,
            recipient_names,
        })
    }

    /// Creates an authenticated Type-3 reply linked to `target_short_id`, marks the caller's
    /// parent delivery as `Replied` (preserving any prior `uncertain_attempt_id`), and closes
    /// any matching Type-2 `request_obligations` row for this recipient (`ADR-0004`).
    #[allow(clippy::too_many_lines)]
    pub fn record_reply_tx(
        tx: &Transaction<'_>,
        caller_conv_id: &str,
        caller_epoch: i64,
        caller_name: &str,
        target_short_id: &str,
        body: &str,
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

        // Verify caller is either a frozen recipient of the parent message OR its original sender.
        let parent_delivery: Option<(String, String)> = tx
            .query_row(
                "SELECT delivery_id, status
                 FROM deliveries
                 WHERE msg_id = ?1 AND recipient_conv_id = ?2 AND recipient_epoch = ?3",
                params![parent_msg_id, caller_conv_id, caller_epoch],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;

        let caller_is_parent_sender = parent_sender_conv.as_deref() == Some(caller_conv_id)
            && parent_sender_epoch == Some(caller_epoch);
        if parent_delivery.is_none() && !caller_is_parent_sender {
            return Err(StoreError::Forbidden(format!(
                "caller `@{caller_name}` is not a participant of message `#{parent_short_id}`"
            )));
        }

        // Route the reply to the original sender (when replying as recipient) or back to the
        // original recipients (when replying as sender as a follow-up).
        let mut reply_recipients: Vec<(String, i64, String)> = Vec::new();
        if let (Some(scid), Some(sepoch)) = (parent_sender_conv, parent_sender_epoch)
            && !(scid == caller_conv_id && sepoch == caller_epoch)
        {
            // Verify original sender epoch is still live (active/offline)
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

        if reply_recipients.is_empty() {
            return Err(StoreError::NotFound(
                "no live recipients available for reply".to_string(),
            ));
        }

        let created = Self::create_message_tx(
            tx,
            &CreateMessageParams {
                sender_conv_id: Some(caller_conv_id.to_string()),
                sender_epoch: Some(caller_epoch),
                sender_name: caller_name.to_string(),
                msg_type: MessageType::Reply,
                reply_to_msg_id: Some(parent_msg_id.clone()),
                causal_depth: parent_depth + 1,
                body: body.to_string(),
                recipients: reply_recipients,
                brb_run_id: None,
                now,
            },
        )?;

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

        Ok(RecordedReply {
            msg_id: created.msg_id,
            short_id: created.short_id,
            reply_to_short_id: parent_short_id,
            delivery_ids: created.delivery_ids,
            recipient_names: created.recipient_names,
            closed_obligation,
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

    /// Fetches a member's inbox (unheld `stored`, `failed_retryable`, `unknown`, `accepted`,
    /// or `claimed` deliveries; excludes `held` mail identically to `show` so held mail cannot
    /// be leaked early via either `inbox` or `show`!) and stamps `inbox_fetched_at` on `stored` items.
    #[allow(clippy::too_many_lines)]
    pub fn fetch_inbox(
        &self,
        conv_id: &str,
        epoch: i64,
        now: i64,
    ) -> Result<Vec<InboxItem>, StoreError> {
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;

        let mut stmt = tx.prepare(
            "SELECT d.delivery_id, m.msg_id, m.short_id, m.sender_name, m.msg_type,
                    p.short_id, d.status, d.held_paused, d.held_dnd, COALESCE(m.body, ''),
                    m.created_at
             FROM deliveries d
             JOIN messages m ON m.msg_id = d.msg_id
             LEFT JOIN messages p ON p.msg_id = m.reply_to_msg_id
             WHERE d.recipient_conv_id = ?1
               AND d.recipient_epoch = ?2
               AND d.status IN ('stored', 'claimed', 'attempting', 'failed_retryable', 'unknown', 'accepted')
               AND d.held_paused = 0
               AND d.held_dnd = 0
             ORDER BY CASE d.lane WHEN 'operator_priority' THEN 0 ELSE 1 END, d.recipient_seq ASC",
        )?;

        let mut items = Vec::new();
        let mut fetched_ids = Vec::new();
        let rows = stmt
            .query_map(params![conv_id, epoch], |r| {
                let status_str: String = r.get(6)?;
                let status = parse_delivery_status(&status_str).unwrap_or(DeliveryStatus::Unknown);
                let holds = HoldFlags {
                    paused: r.get::<_, i64>(7)? != 0,
                    dnd: r.get::<_, i64>(8)? != 0,
                };
                let msg_type =
                    MessageType::try_from(u8::try_from(r.get::<_, i64>(4)?).unwrap_or(1))
                        .unwrap_or(MessageType::Fyi);
                let delivery_id: String = r.get(0)?;
                let msg_id: String = r.get(1)?;
                let short_id: String = r.get(2)?;
                let sender_name: String = r.get(3)?;
                let reply_to_short_id: Option<String> = r.get(5)?;
                let body: String = r.get(9)?;
                let created_at: i64 = r.get(10)?;
                Ok((
                    delivery_id,
                    msg_id,
                    short_id,
                    sender_name,
                    msg_type,
                    reply_to_short_id,
                    status,
                    holds,
                    body,
                    created_at,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        drop(stmt);

        for (
            delivery_id,
            msg_id,
            short_id,
            sender_name,
            msg_type,
            reply_to_short_id,
            status,
            holds,
            body,
            created_at,
        ) in rows
        {
            if matches!(
                status,
                DeliveryStatus::Stored | DeliveryStatus::FailedRetryable
            ) {
                fetched_ids.push(delivery_id.clone());
            }
            let rendered_preview = if msg_type == MessageType::Operator {
                format_operator_notice(&short_id, &body)
            } else {
                format_incoming_message(
                    &sender_name,
                    &short_id,
                    msg_type,
                    reply_to_short_id.as_deref(),
                    &[],
                    &body,
                    DEFAULT_INLINE_BODY_LIMIT,
                )
            };
            items.push(InboxItem {
                delivery_id,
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
            });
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
        Ok(items)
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
        let tx = conn.transaction()?;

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

        // Find the first eligible unheld, non-inbox-fetched delivery for an active membership with
        // an active attachment, prioritizing `operator_priority` and fresh/least-recently-tried mail.
        let candidate: Option<(String, String, i64, String, i64, i64, String, i64, i64)> = tx
            .query_row(
                "SELECT d.delivery_id, d.recipient_conv_id, d.recipient_epoch, d.lane,
                        d.recipient_seq, a.attachment_gen, a.attachment_id, a.root_pid, d.attempt_count
                 FROM deliveries d
                 JOIN memberships m
                   ON m.conversation_id = d.recipient_conv_id AND m.epoch = d.recipient_epoch
                 JOIN attachments a
                   ON a.conversation_id = d.recipient_conv_id AND a.active = 1
                 WHERE m.status = 'active'
                   AND d.held_paused = 0
                   AND d.held_dnd = 0
                   AND d.inbox_fetched_at IS NULL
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
                params![now, lane_param],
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
            "SELECT m.msg_id, m.short_id, m.sender_name, m.msg_type, p.short_id,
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

        tx.commit()?;

        let msg_type = MessageType::try_from(u8::try_from(msg_type_raw).unwrap_or(1))
            .map_err(|e| StoreError::InvalidState(e.to_string()))?;
        let endpoint_meta: serde_json::Value =
            serde_json::from_str(&endpoint_meta_json).unwrap_or(serde_json::Value::Null);

        Ok(Some(ClaimedDelivery {
            delivery_id,
            msg_id,
            short_id,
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
        }))
    }

    /// Commits `Claimed -> Attempting` strictly BEFORE any native harness I/O (`ADR-0004`),
    /// verifying inside the transaction that the membership is still `active`, holds are still
    /// clear, and the active attachment's `attachment_gen` matches `expected_attachment_gen`.
    ///
    /// Returns `Ok(true)` if `attempting` was durably committed, `Ok(false)` if fenced out
    /// (e.g. `leave`, reattach, `pause`, `dnd`, or concurrent `replied` won the race).
    #[allow(clippy::too_many_arguments)]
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
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;

        let row: Option<(String, i64, String, i64, i64, Option<i64>)> = tx
            .query_row(
                "SELECT recipient_conv_id, recipient_epoch, status, held_paused, held_dnd, inbox_fetched_at
                 FROM deliveries
                 WHERE delivery_id = ?1
                   AND claim_owner = ?2
                   AND daemon_gen = ?3",
                params![delivery_id, claim_owner, daemon_gen],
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

        let Some((conv_id, epoch, status_str, held_paused, held_dnd, inbox_fetched_at)) = row
        else {
            return Ok(false);
        };
        if status_str != "claimed" {
            return Ok(false);
        }
        // If held or fetched via inbox after claim, cleanly revert `claimed -> stored` (`M1`, `M2`).
        if held_paused != 0 || held_dnd != 0 || inbox_fetched_at.is_some() {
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
        let tx = conn.transaction()?;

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
        tx.commit()?;
        Ok(DeliveryStatus::Accepted)
    }

    /// Records a retryable pre-submission error (`Attempting -> FailedRetryable`), never overwriting `Replied`.
    pub fn record_attempt_retryable(
        &self,
        delivery_id: &str,
        attempt_id: &str,
        reason: &str,
        next_retry_at: i64,
        now: i64,
    ) -> Result<DeliveryStatus, StoreError> {
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;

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

        let updated = tx.execute(
            "UPDATE deliveries
             SET status = ?1,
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
                attempt_id
            ],
        )?;
        if updated != 1 {
            return Err(StoreError::InvalidState(format!(
                "delivery `{delivery_id}` was not in `attempting` for attempt `{attempt_id}` (status={cur_status:?})"
            )));
        }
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
        let tx = conn.transaction()?;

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
            // preserve `Accepted` while still recording `uncertain_attempt_id`!
            tx.execute(
                "UPDATE deliveries
                 SET uncertain_attempt_id = COALESCE(uncertain_attempt_id, ?1),
                     uncertain_at = COALESCE(uncertain_at, ?2),
                     claim_owner = NULL,
                     updated_at = ?2
                 WHERE delivery_id = ?3",
                params![attempt_id, now, delivery_id],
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
        tx.commit()?;
        Ok(DeliveryStatus::Unknown)
    }

    /// Records an authenticated, attempt-bound native observation (`Unknown -> Accepted`)
    /// while strictly preserving `uncertain_attempt_id` and `uncertain_at` (`ADR-0004`).
    ///
    /// Rejects any observation that does not match the exact `(delivery_id, attempt_id,
    /// recipient_conv_id, recipient_epoch, rendered_envelope_sha256)`.
    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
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
        let tx = conn.transaction()?;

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
                 observed_attempt_id = ?3,
                 observed_native_corr_id = ?4,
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

    /// Creates an atomically bound pending OOB confirmation (`ADR-0004`, `ADR-0007`).
    pub fn create_pending_confirmation(
        &self,
        action_kind: &str,
        binding_sha256: &str,
        summary: &str,
        payload_json: &str,
        now: i64,
        ttl_secs: i64,
    ) -> Result<PendingConfirmationPrompt, StoreError> {
        let conn = self.lock()?;
        let confirmation_id = format!("cfm-{}", random_short_code(6));
        let expires_at = now.saturating_add(ttl_secs.max(30));

        conn.execute(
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

        Ok(PendingConfirmationPrompt {
            confirmation_id,
            action_kind: action_kind.to_string(),
            binding_sha256: binding_sha256.to_string(),
            summary: summary.to_string(),
            expires_at,
        })
    }

    /// Confirms a pending OOB confirmation from a verified outside operator terminal (`callyard confirm <id>`).
    pub fn confirm_pending(
        &self,
        confirmation_id: &str,
        operator_pid: u32,
        now: i64,
    ) -> Result<(String, String), StoreError> {
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;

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

        tx.commit()?;
        Ok((action_kind, summary))
    }

    /// Atomically consumes a confirmed OOB confirmation bound strictly to `(action_kind, binding_sha256)`.
    pub fn consume_confirmation(
        &self,
        confirmation_id: &str,
        action_kind: &str,
        binding_sha256: &str,
        now: i64,
    ) -> Result<(), StoreError> {
        let conn = self.lock()?;
        let rows = conn.execute(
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
        Ok(())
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
        let tx = conn.transaction()?;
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
    pub fn sweep_retention(
        &self,
        now_epoch_secs: i64,
    ) -> Result<RetentionSweepSummary, StoreError> {
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;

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
                         d.status IN ('claimed', 'attempting', 'failed_retryable')
                         OR (d.status = 'stored' AND d.inbox_fetched_at IS NULL)
                     )
               )
               AND NOT EXISTS (
                   SELECT 1 FROM request_obligations o
                   WHERE o.msg_id = m.msg_id AND o.state = 'open'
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
        let confirmations_deleted = tx.execute(
            "DELETE FROM pending_confirmations
             WHERE expires_at <= ?1 OR status IN ('consumed', 'expired', 'revoked')",
            [now_epoch_secs],
        )?;
        let passes_deleted = tx.execute(
            "DELETE FROM operator_passes
             WHERE expires_at <= ?1 OR revoked_at IS NOT NULL",
            [now_epoch_secs],
        )?;
        let event_log_deleted =
            tx.execute("DELETE FROM event_log WHERE created_at < ?1", [cutoff])?;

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
        })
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

fn join_conversation_tx(
    tx: &Transaction<'_>,
    conversation_id: &str,
    name: &str,
    description: &str,
    reclaim: bool,
    now: i64,
) -> Result<MembershipRecord, StoreError> {
    let description = sanitize_join_description(description);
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

    // If this conversation is already live under the exact same name, return idempotently.
    if let Some(existing) = get_live_membership_conn(tx, conversation_id)? {
        if existing.name == name {
            if !description.is_empty() && existing.description != description {
                tx.execute(
                    "UPDATE memberships SET description = ?1 WHERE conversation_id = ?2 AND epoch = ?3",
                    params![description, conversation_id, existing.epoch],
                )?;
            }
            return Ok(MembershipRecord {
                description: if description.is_empty() {
                    existing.description
                } else {
                    description
                },
                ..existing
            });
        }
        return Err(StoreError::InvalidState(format!(
            "conversation is already joined as `@{}`; leave first before joining as `@{name}`",
            existing.name
        )));
    }

    // Check whether another conversation currently owns `name`.
    let holder: Option<(String, i64, String)> = tx
        .query_row(
            "SELECT conversation_id, epoch, status FROM memberships
             WHERE name = ?1 AND status IN ('active', 'offline')",
            [name],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;

    if let Some((holder_conv, holder_epoch, holder_status)) = holder {
        if !reclaim {
            return Err(StoreError::NameConflict {
                name: name.to_string(),
            });
        }
        // Only allow reclaim if the predecessor has no live active attachment (`ADR-0010` preview).
        let holder_has_active_att: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM attachments WHERE conversation_id = ?1 AND active = 1)",
            [&holder_conv],
            |r| r.get(0),
        )?;
        if holder_status == "active" && holder_has_active_att {
            return Err(StoreError::NameConflict {
                name: name.to_string(),
            });
        }
        tx.execute(
            "UPDATE memberships SET status = 'gone', left_at = ?1
             WHERE conversation_id = ?2 AND epoch = ?3",
            params![now, holder_conv, holder_epoch],
        )?;
    }

    let next_epoch: i64 = tx.query_row(
        "SELECT COALESCE(MAX(epoch), 0) + 1 FROM memberships WHERE conversation_id = ?1",
        [conversation_id],
        |r| r.get(0),
    )?;

    tx.execute(
        "INSERT INTO memberships
            (conversation_id, epoch, name, description, status, joined_at)
         VALUES (?1, ?2, ?3, ?4, 'active', ?5)",
        params![conversation_id, next_epoch, name, description, now],
    )?;

    Ok(MembershipRecord {
        conversation_id: conversation_id.to_string(),
        epoch: next_epoch,
        name: name.to_string(),
        description,
        status: "active".to_string(),
        dnd_until: None,
        compaction_epoch: 0,
        guidance_delivered_epoch: 0,
    })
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
         SET state = 'closed_unreplied', updated_at = ?1
         WHERE recipient_conv_id = ?2 AND recipient_epoch = ?3 AND state = 'open'",
        params![now, conversation_id, rec.epoch],
    )?;

    Ok(MembershipRecord {
        status: "left".to_string(),
        ..rec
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

fn allocate_short_id_tx(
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

fn random_short_code(len: usize) -> String {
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
                        brb_run_id: None,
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
                        brb_run_id: None,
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

        // Advance clock by 31 days.
        let t_31d = t0 + 31 * 86_400;
        let report = store.sweep_retention(t_31d).expect("sweep");
        assert_eq!(report.bodies_purged, 1);
        assert_eq!(report.tombstones_marked, 1);
        assert_eq!(report.idempotency_ops_deleted, 2);
        assert_eq!(report.confirmations_deleted, 1);
        assert_eq!(report.event_log_deleted, 1);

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
                        brb_run_id: None,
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
                        brb_run_id: None,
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
                        brb_run_id: Some("r2m".to_string()),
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
}
