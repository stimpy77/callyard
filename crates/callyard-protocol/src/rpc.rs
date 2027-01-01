//! Versioned length-prefixed JSON-RPC wire protocol, `op_id` idempotency digests,
//! per-mode isolation classification (`ADR-0007`), and HTTP-over-UDS Claude plugin schemas
//! (`ADR-0006`).

use std::io::{self, Read, Write};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::types::{
    BrbDecision, BrbInitiatorKind, BrbRunStatus, DeliveryStatus, GuardrailMode, HoldFlags,
    MessageType, PROTOCOL_VERSION, RestartCause,
};

/// Maximum allowed serialized frame size on the local UDS RPC socket (1 MiB).
pub const MAX_FRAME_BYTES: usize = 1024 * 1024;

/// Framing and serialization errors for length-prefixed UDS RPC.
#[derive(Debug, Error)]
pub enum FrameError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("empty RPC frame (length 0)")]
    EmptyFrame,
    #[error("RPC frame size {actual} exceeds maximum {MAX_FRAME_BYTES} bytes")]
    FrameTooLarge { actual: usize },
    #[error("JSON codec error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Writes a single length-prefixed (`u32` big-endian) JSON frame and flushes.
pub fn write_frame<W: Write, T: Serialize>(writer: &mut W, value: &T) -> Result<(), FrameError> {
    let payload = serde_json::to_vec(value)?;
    if payload.is_empty() {
        return Err(FrameError::EmptyFrame);
    }
    if payload.len() > MAX_FRAME_BYTES {
        return Err(FrameError::FrameTooLarge {
            actual: payload.len(),
        });
    }
    let len = u32::try_from(payload.len()).map_err(|_| FrameError::FrameTooLarge {
        actual: payload.len(),
    })?;
    writer.write_all(&len.to_be_bytes())?;
    writer.write_all(&payload)?;
    writer.flush()?;
    Ok(())
}

/// Reads a single length-prefixed (`u32` big-endian) JSON frame.
pub fn read_frame<R: Read, T: DeserializeOwned>(reader: &mut R) -> Result<T, FrameError> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf)?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 {
        return Err(FrameError::EmptyFrame);
    }
    if len > MAX_FRAME_BYTES {
        return Err(FrameError::FrameTooLarge { actual: len });
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload)?;
    let decoded = serde_json::from_slice(&payload)?;
    Ok(decoded)
}

/// Computes lowercase hex SHA-256 of arbitrary bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Computes a deterministic SHA-256 digest of a canonical `RpcMethod` payload for
/// `op_id` idempotency verification (`ADR-0004`).
pub fn canonical_request_digest(method: &RpcMethod) -> Result<String, serde_json::Error> {
    let value = serde_json::to_value(method)?;
    let canonical = canonicalize_json(&value);
    let encoded = serde_json::to_vec(&canonical)?;
    Ok(sha256_hex(&encoded))
}

/// Computes a deterministic SHA-256 digest binding a `PreToolUse` command invocation
/// to the exact mutating CLI arguments (`ADR-0008`).
pub fn canonical_command_sha256(args: &[String]) -> String {
    let encoded = serde_json::to_vec(args).unwrap_or_default();
    sha256_hex(&encoded)
}

fn canonicalize_json(value: &serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(map) => {
            let mut entries: Vec<(&String, &serde_json::Value)> = map.iter().collect();
            entries.sort_by_key(|(a, _)| *a);
            let mut out = serde_json::Map::with_capacity(entries.len());
            for (k, v) in entries {
                out.insert(k.clone(), canonicalize_json(v));
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.iter().map(canonicalize_json).collect())
        }
        other => other.clone(),
    }
}

/// Empirical per-mode OS isolation classification (`ADR-0007`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IsolationBoundary {
    /// Write-confined sandbox (`claude sandbox-enabled`, `codex default`/`workspace-write`).
    /// Note: `$HOME` and `/tmp` `0600` files remain readable inside these sandboxes.
    OsIsolatedWriteConfined,
    /// Read/write-confined outside workspace & `/tmp` (`agy sandbox` default perms).
    OsIsolatedReadWriteConfined,
    /// Unsandboxed mode (`claude default`, `codex danger-full-access`, `agy default`, etc.).
    NoOsIsolationBestEffort,
    /// Direct interactive human operator terminal.
    OperatorTerminal,
}

impl IsolationBoundary {
    /// Transparent user-facing label required by `ADR-0004` & `ADR-0007`.
    pub const fn display_label(self) -> &'static str {
        match self {
            Self::OsIsolatedWriteConfined => {
                "OS-isolated (write-confined; 0600 files remain readable)"
            }
            Self::OsIsolatedReadWriteConfined => {
                "OS-isolated (read/write-confined outside workspace & /tmp)"
            }
            Self::NoOsIsolationBestEffort => {
                "no OS isolation boundary (best-effort human-intent gating)"
            }
            Self::OperatorTerminal => "operator terminal",
        }
    }

    /// Returns `true` when this mode lacks an OS isolation boundary.
    pub const fn lacks_os_isolation(self) -> bool {
        matches!(self, Self::NoOsIsolationBestEffort)
    }
}

/// Classifies a `(harness, sandbox_mode, permission_mode)` tuple according to `ADR-0007`.
pub fn classify_isolation(
    harness: &str,
    sandbox_mode: &str,
    permission_mode: &str,
) -> IsolationBoundary {
    let h = harness.trim().to_ascii_lowercase();
    let s = sandbox_mode.trim().to_ascii_lowercase();
    let p = permission_mode.trim().to_ascii_lowercase();

    match h.as_str() {
        "operator" => IsolationBoundary::OperatorTerminal,
        "claude" => {
            if s == "sandbox-enabled" {
                IsolationBoundary::OsIsolatedWriteConfined
            } else {
                IsolationBoundary::NoOsIsolationBestEffort
            }
        }
        "codex" => {
            if s == "default" || s == "workspace-write" {
                IsolationBoundary::OsIsolatedWriteConfined
            } else {
                IsolationBoundary::NoOsIsolationBestEffort
            }
        }
        "agy" => {
            if s == "sandbox" && p != "dangerously-skip-permissions" {
                IsolationBoundary::OsIsolatedReadWriteConfined
            } else {
                IsolationBoundary::NoOsIsolationBestEffort
            }
        }
        "devin" => {
            if s == "sandbox" || s == "seatbelt" {
                IsolationBoundary::OsIsolatedWriteConfined
            } else {
                IsolationBoundary::NoOsIsolationBestEffort
            }
        }
        _ => IsolationBoundary::NoOsIsolationBestEffort,
    }
}

/// Stable machine-readable broker error codes (`ADR-0004`, `ADR-0007`, `ADR-0008`, `ADR-0009`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    ProtocolVersionMismatch,
    BadRequest,
    Unauthorized,
    Forbidden,
    NotOperatorTerminal,
    ConfirmationRequired,
    ConfirmationInvalid,
    StaleAttachment,
    InvalidOrReplayedTicket,
    CommandHashMismatch,
    PeerPidMismatch,
    SubagentDenied,
    NotJoined,
    NameConflict,
    NotFound,
    TombstonedId,
    IdempotencyConflict,
    GuardrailsDenied,
    DeliveryUnavailable,
    PredecessorStillActive,
    RateLimited,
    CausalDepthExceeded,
    TooLate,
    BrbInactive,
    Internal,
}

/// Out-of-band confirmation prompt returned when `standard` mode requires `callyard confirm <id>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingConfirmationPrompt {
    pub confirmation_id: String,
    pub action_kind: String,
    pub binding_sha256: String,
    pub summary: String,
    pub expires_at: i64,
}

/// Structured RPC error returned by the daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcError {
    pub code: ErrorCode,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmation: Option<Box<PendingConfirmationPrompt>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op_id: Option<String>,
}

impl RpcError {
    /// Creates a plain typed RPC error.
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            confirmation: None,
            op_id: None,
        }
    }

    /// Creates a `ConfirmationRequired` error carrying the pending OOB prompt details.
    pub fn confirmation_required(prompt: PendingConfirmationPrompt) -> Self {
        let safe_summary: String = crate::sanitize_inline_text(&prompt.summary)
            .chars()
            .map(|c| {
                if c == '\n' || c == '\r' || c == '\t' {
                    ' '
                } else {
                    c
                }
            })
            .take(200)
            .collect();
        let msg = format!(
            "operator confirmation required: review and approve in Callyard Companion or notification banner, or inspect via `callyard confirm {cid} --detail` (headless fallback: `callyard confirm {cid}`) ({safe_summary})",
            cid = prompt.confirmation_id
        );
        Self {
            code: ErrorCode::ConfirmationRequired,
            message: msg,
            confirmation: Some(Box::new(prompt)),
            op_id: None,
        }
    }
}

/// Untrusted caller-supplied claim metadata sent alongside an RPC request.
///
/// The daemon NEVER trusts these fields alone for sender identity or operator authority;
/// it validates them against kernel `LOCAL_PEERCRED`/`LOCAL_PEERPID`, OS terminal probes,
/// single-use call tickets, and registered active attachments (`ADR-0007`, `ADR-0008`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallerClaim {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attachment_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call_ticket: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hook_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_use_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_sha256: Option<String>,
    /// Advisory agent-supplied `--from` flag, always ignored by broker auth (tested for rejection).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spoofed_from: Option<String>,
    /// Transient, RAM-only Antigravity LS address relayed from a verified `agy` root hook or
    /// ticketed/bang-shell root call (loopback-only, NEVER logged, NEVER persisted to SQLite, `O-M5`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agy_ls_address: Option<String>,
    /// Transient, RAM-only Antigravity CSRF token relayed from a verified `agy` root hook or
    /// ticketed/bang-shell root call (NEVER logged, NEVER persisted to SQLite, `O-M5`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agy_csrf_token: Option<String>,
}

/// Deserializes an explicit JSON `null` as `Some(None)`, an omitted field (via `#[serde(default)]`)
/// as `None`, and a present value as `Some(Some(v))` (`H5` double-option wire round-trip fix).
#[allow(clippy::option_option)]
fn deserialize_double_option<'de, T, D>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

/// Top-level versioned RPC request envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcRequest {
    pub protocol_version: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op_id: Option<String>,
    #[serde(default)]
    pub caller: CallerClaim,
    pub method: RpcMethod,
}

impl RpcRequest {
    /// Builds a v1 RPC request envelope.
    pub fn new(op_id: Option<String>, caller: CallerClaim, method: RpcMethod) -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            op_id,
            caller,
            method,
        }
    }
}

/// Top-level versioned RPC response envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcResponse {
    pub protocol_version: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ok: Option<RpcResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<RpcError>,
}

impl RpcResponse {
    /// Creates a successful v1 RPC response.
    pub fn success(op_id: Option<String>, result: RpcResult) -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            op_id,
            ok: Some(result),
            error: None,
        }
    }

    /// Creates a failed v1 RPC response.
    pub fn failure(op_id: Option<String>, mut err: RpcError) -> Self {
        if err.op_id.is_none() {
            err.op_id.clone_from(&op_id);
        }
        Self {
            protocol_version: PROTOCOL_VERSION,
            op_id,
            ok: None,
            error: Some(err),
        }
    }

    /// Converts the wire envelope into a Rust `Result`.
    pub fn into_result(self) -> Result<RpcResult, RpcError> {
        if let Some(err) = self.error {
            return Err(err);
        }
        self.ok.ok_or_else(|| {
            RpcError::new(
                ErrorCode::Internal,
                "malformed RPC response: neither `ok` nor `error` present",
            )
        })
    }
}

/// All `M2a` RPC operations supported by `callyard-daemon`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "method", content = "params", rename_all = "snake_case")]
pub enum RpcMethod {
    Ping,
    DaemonStatus,
    ConfigList,
    ConfigGet {
        key: String,
    },
    ConfigSetGuardrails {
        mode: GuardrailMode,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        confirmation_id: Option<String>,
    },
    ConfigSetRetentionDays {
        days: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        confirmation_id: Option<String>,
    },
    /// Operator-only opt-in toggle allowing direct `!` bang-shell escapes inside coding-agent
    /// harnesses (`agy`, `claude`, etc.) to authenticate as speaking sessions via kernel PID +
    /// session env when no `PreToolUse` hook ran (default `false`; strictly separate from `yolo`,
    /// never grants operator authority, OOB-confirmed to enable).
    ConfigSetBangShellAuth {
        enabled: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        confirmation_id: Option<String>,
    },
    RegisterSession {
        harness: String,
        profile_ns: String,
        native_session_id: String,
        root_pid: u32,
        harness_version: String,
        sandbox_mode: String,
        permission_mode: String,
        cwd: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        git_branch: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        model: Option<String>,
        #[serde(default)]
        endpoint_meta: serde_json::Value,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        agent_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        start_source: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        derived_from_session_id: Option<String>,
    },
    SessionEnd {
        harness: String,
        native_session_id: String,
        reason: String,
        root_pid: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        agent_id: Option<String>,
    },
    AuthorizeCall {
        harness: String,
        native_session_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        attachment_id: Option<String>,
        tool_use_id: String,
        command_sha256: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        agent_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ttl_secs: Option<u64>,
    },
    JoinAs {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_session: Option<String>,
        #[serde(default)]
        reclaim: bool,
        #[serde(default)]
        description: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        confirmation_id: Option<String>,
    },
    Leave {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        for_member: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        confirmation_id: Option<String>,
    },
    Rename {
        new_name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        for_member: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        confirmation_id: Option<String>,
    },
    Describe {
        description: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        for_member: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        confirmation_id: Option<String>,
    },
    List,
    Find {
        term: String,
    },
    Send {
        msg_type: MessageType,
        recipients: Vec<String>,
        body: String,
    },
    Reply {
        target_short_id: String,
        body: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        note: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        extra_recipients: Vec<String>,
    },
    Subscribe {
        event_kind: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        for_member: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        confirmation_id: Option<String>,
    },
    Unsubscribe {
        event_kind: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        for_member: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        confirmation_id: Option<String>,
    },
    Pause {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        confirmation_id: Option<String>,
    },
    Resume {
        #[serde(default)]
        drop_held: bool,
        #[serde(default)]
        include_dnd: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        confirmation_id: Option<String>,
    },
    EventCmdAdd {
        event_kind: String,
        executable: String,
        #[serde(default)]
        args: Vec<String>,
        cwd: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_ms: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_output_bytes: Option<usize>,
        #[serde(default)]
        policy: EventCmdPolicy,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        confirmation_id: Option<String>,
    },
    EventCmdList,
    EventCmdRemove {
        command_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        confirmation_id: Option<String>,
    },
    PollEvents {
        after_seq: i64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit: Option<usize>,
    },
    StreamEvents {
        after_seq: i64,
    },
    SweepGoneMembers,
    Show {
        short_id: String,
    },
    OpLookup {
        op_id: String,
    },
    Inbox {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cursor: Option<String>,
    },
    Confirm {
        confirmation_id: String,
    },
    RecordCompaction {
        harness: String,
        native_session_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        attachment_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        agent_id: Option<String>,
    },
    CheckGuidance {
        harness: String,
        native_session_id: String,
        attachment_id: String,
    },
    AckGuidance {
        harness: String,
        native_session_id: String,
        attachment_id: String,
        epoch: i64,
        membership_epoch: i64,
    },
    ObserveDelivery {
        delivery_id: String,
        attempt_id: String,
        recipient_epoch: i64,
        native_corr_id: String,
        envelope_sha256: String,
        harness: String,
        native_session_id: String,
        attachment_id: String,
    },
    ObservePrompt {
        harness: String,
        native_session_id: String,
        short_id: String,
        envelope_sha256: String,
        native_corr_id: String,
    },
    RecordExternalIntent {
        kind: String,
        target_paths: Vec<String>,
        summary: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        confirmation_id: Option<String>,
    },
    CompleteExternalIntent {
        intent_id: String,
        outcome: String,
        details: String,
    },
    RunRetentionSweep,
    /// Initiates or refreshes a planned restart countdown (`callyard brb` / `prepare-restart`, `M3-03`).
    BrbStart {
        #[serde(default)]
        reason: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        wait_secs: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        then_cmd: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        client_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        confirmation_id: Option<String>,
    },
    /// Inspects the active `brb` run or a specific `run_id` (`callyard brb --status [run_id]`).
    BrbStatus {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        run_id: Option<String>,
    },
    /// Atomically cancels an active `brb` run unless `--then` grant was already claimed.
    BrbCancel {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        run_id: Option<String>,
    },
    /// Explicit operator go-ahead after `wait_pls`, `departed_mid_run`, or timeout.
    BrbProceed {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        run_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        client_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_cmd_hash: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_roster_revision: Option<i64>,
    },
    /// At-most-once atomic claim of the `--then` execution grant bound to
    /// `(invoking_client_id, canonical_cmd_hash, run_id, roster_revision)` (`ADR-0004`).
    BrbClaimThenGrant {
        run_id: String,
        client_id: String,
        expected_cmd_hash: String,
        expected_roster_revision: i64,
    },
    /// Records the final or uncertain outcome of the invoking client's `--then` execution.
    BrbReportThenOutcome {
        run_id: String,
        client_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exit_code: Option<i32>,
        #[serde(default)]
        uncertain: bool,
        #[serde(default)]
        note: String,
    },
    /// Stale-safely focuses a member's recorded terminal host surface (`cmux2`/`rex`/`tmux`/`plain`).
    /// Companion passes expected `(conversation_id, membership_epoch, attachment_gen)` so mid-flight
    /// renames or session swaps are rejected before touching any host (`ADR-0012` §8, `B9`).
    FocusMember {
        member_name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_conversation_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_membership_epoch: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_attachment_gen: Option<i64>,
    },
    /// Runs a host lifecycle probe / restart-cause sweep (testing & watchdog trigger).
    ProbeRestarts,
    /// Sends a human notification (`callyard alert [--urgent] "<message>"`, `M4-02`).
    /// Never creates agent mail; bypasses `pause` and `dnd`.
    SendAlert {
        #[serde(default)]
        urgent: bool,
        message: String,
    },
    /// Stale-surface-safely focuses the session that raised `alert_id`, or returns its safe
    /// resume command if the session is offline/gone or the surface was reused (`M4-02`).
    FocusAlert {
        alert_id: String,
    },
    /// Gets or updates global alert mute state (`callyard mute [on|off|<duration>]`, `M4-02`).
    SetMute {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        muted: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        duration_secs: Option<u64>,
    },
    /// Operator-only high-impact control granting or revoking a member's `--urgent` alert
    /// allowlist bit (requires OOB confirmation in `standard` mode; never agent-callable, `ADR-0004`).
    SetUrgentAllowed {
        member_name: String,
        allowed: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        confirmation_id: Option<String>,
    },
    /// Gets or configures operator human quiet hours (`HH:MM-HH:MM` or `off`, `M4-02`).
    SetQuietHours {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        spec: Option<String>,
        #[serde(default)]
        clear: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tz_offset_mins: Option<i32>,
    },
    /// Operator-only alert & reminder configuration (`alerts.urgent_sound`, paired audio fallback,
    /// `owed_reminder_secs`, `ADR-0011`, `M4-02`/`M4-04`).
    SetAlertConfig {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        urgent_sound: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        paired_audio_fallback: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        owed_reminder_secs: Option<u64>,
    },
    /// Sets, clears, or inspects per-member Do Not Disturb (`HoldFlags::dnd`, `M4-03`).
    SetDnd {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        for_member: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        duration_secs: Option<u64>,
        #[serde(default)]
        indefinite: bool,
        #[serde(default)]
        off: bool,
    },
    /// Lists Type-2 request obligations (`callyard owed`, per-principal ACL scoped, `M4-04`).
    ListOwed {
        #[serde(default)]
        include_closed: bool,
    },
    /// Operator-only live watch initial snapshot (`callyard watch`, denied to peers/subagents, `M4-05`).
    WatchSnapshot,
    /// Deterministic trigger to fire any due sleep-aware Type-2 owed reminders (`M4-04`).
    FireOwedReminders,
    /// Reports an authenticated harness attachment execution state (`working`, `idle`,
    /// `waiting_approval`) from an outside-sandbox lifecycle hook (`H3`, `M4-04`).
    ReportAttachmentState {
        harness: String,
        native_session_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        attachment_id: Option<String>,
        state: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        agent_id: Option<String>,
    },
    /// Correlates completion of an outgoing authorized/relayed Callyard tool call (`A-M7`)
    /// from a post-tool hook (`PostToolUse` / `tool_result` / `execute.after`) while updating
    /// attachment execution state in a single UDS round-trip.
    CorrelateToolResult {
        harness: String,
        native_session_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        attachment_id: Option<String>,
        tool_use_id: String,
        outcome: String,
        state: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        agent_id: Option<String>,
    },
    /// Outside-operator-only enrollment or revocation of the signed `CallyardCompanion.app`
    /// bundle (`ADR-0012` §4, `M4.5a-01`).
    CompanionTrust {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bundle_path: Option<String>,
        #[serde(default)]
        revoke: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        confirmation_id: Option<String>,
    },
    /// Inspects current Companion trust enrollment status (`ADR-0012` §4).
    CompanionTrustStatus,
    /// Creates a hierarchical group in the unified `@target` namespace (`V5`, `M4.5a-02`).
    CreateGroup {
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        parent_group_id: Option<String>,
        #[serde(default)]
        description: String,
    },
    /// Updates a group's name, parent (acyclic, depth <= 8), or description guarded by `expected_revision`.
    UpdateGroup {
        group_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        /// `Some(None)` moves to top-level; `Some(Some(pid))` reparents; `None` leaves unchanged.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "deserialize_double_option"
        )]
        parent_group_id: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        description: Option<String>,
        expected_revision: i64,
    },
    /// Deletes a group, transactionally reparenting child groups and members to its parent (`B6`/`B7`).
    DeleteGroup {
        group_id: String,
        expected_revision: i64,
    },
    /// Replaces a group's direct member conversation list (guarded by `expected_revision` and
    /// optional per-member epoch + source-group concurrency guards, `M3`).
    SetGroupMembers {
        group_id: String,
        conversation_ids: Vec<String>,
        expected_revision: i64,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        expected_members: Vec<ExpectedMemberMove>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        expected_source_group_revisions: Vec<(String, i64)>,
    },
    /// Persists custom display ordering for groups and/or ungrouped sessions (`M4.5a-02`, `M11`).
    ReorderGroups {
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        group_orders: Vec<(String, i64)>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        member_orders: Vec<(String, i64)>,
        /// Expected current `revision` for each group in `group_orders` (`M11`).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        expected_group_revisions: Vec<(String, i64)>,
    },
    /// Lists all hierarchical groups and their ordered member conversation IDs.
    ListGroups,
    /// Authoritatively resolves recipient targets (including nested `@group` expansion), active/offline
    /// counts, post-resolution broadcast status, and canonical `(conv_id, epoch)` digest (`I6`/`I7`).
    PreviewRecipients {
        recipients: Vec<String>,
    },
    /// Authoritatively resolves effective reply recipients (including original recipients when
    /// replying to an operator-originated message) and canonical `(conv_id, epoch)` digest (`H2`).
    PreviewReply {
        target_short_id: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        extra_recipients: Vec<String>,
    },
    /// Operator-origin or staleness-guarded send carrying an optional `expected_recipient_digest` (`I7`).
    SendValidated {
        msg_type: MessageType,
        recipients: Vec<String>,
        body: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_recipient_digest: Option<String>,
    },
    /// Operator-origin or staleness-guarded reply carrying an optional `expected_recipient_digest` (`H2`).
    ReplyValidated {
        target_short_id: String,
        body: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        note: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        extra_recipients: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_recipient_digest: Option<String>,
    },
    /// Converged confirmation approval/denial checking `(confirmation_id, binding_sha256)` atomically
    /// and enforcing surface separation (`ADR-0012` §5, `B3`/`B4`).
    ConfirmDecision {
        confirmation_id: String,
        binding_sha256: String,
        decision: ConfirmationDecisionKind,
    },
    /// Revokes a `pending` or live unconsumed `confirmed` grant (`ADR-0012` §5, `B4`).
    RevokeConfirmation {
        confirmation_id: String,
    },
    /// Fetches full untruncated structured display payload for an OOB confirmation (`B4`, `I8`).
    GetConfirmationDetail {
        confirmation_id: String,
    },
    /// Durably dismisses an alert from the `Attention` queue (`I9`).
    DismissAlert {
        alert_id: String,
    },
    /// Operator-only immediate manual reminder ("nag") for an open Type-2 request obligation.
    NagOwed {
        short_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        recipient: Option<String>,
    },
    /// Operator-only durable dismissal of an open Type-2 request obligation (`closed_unreplied`).
    DismissOwed {
        short_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        recipient: Option<String>,
    },
    /// Marks a durable `operator_mailbox` reply as read and/or dismissed (`B5`, `I9`).
    MarkOperatorReplyRead {
        msg_id: String,
        #[serde(default)]
        dismiss: bool,
    },
    /// Durably claims at most ONE eligible `FailedRetryable` delivery (committed `attempting`
    /// behind the dispatch barrier before native handoff) so `agy` `PreInvocation` can render an
    /// honest next-turn fallback envelope while keeping live-push failure visible (`M5-01`, `O-H2`, `A-H1`).
    CheckPendingFallbackMail {
        harness: String,
        native_session_id: String,
    },
    /// Confirms that a previously claimed `agy` `PreInvocation` next-turn fallback delivery finished
    /// its turn on `Stop`, transitioning `attempting -> accepted` while preserving `last_error` (`O-H2`, `A-H1`).
    ConfirmAgyFallback {
        harness: String,
        native_session_id: String,
        delivery_id: String,
        attempt_id: String,
    },
    /// Operator-only explicit history & departed-member purge (preserving `short_id_registry` tombstones, `M6-03`).
    Purge {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        older_than_days: Option<u32>,
        #[serde(default)]
        include_gone: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        confirmation_id: Option<String>,
    },
    /// Inspect optional `OTel` telemetry configuration (strictly opt-in, off by default, `M6-04`).
    GetTelemetryConfig,
    /// Operator-only `OTel` telemetry configuration update (OOB-confirmed in `standard`, never agent-callable, `M6-04`).
    SetTelemetryConfig {
        enabled: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        otlp_endpoint: Option<String>,
        #[serde(default)]
        allow_message_bodies: bool,
        #[serde(default)]
        allow_descriptions: bool,
        #[serde(default)]
        allow_resume_notes: bool,
        #[serde(default)]
        allow_free_text_errors: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        confirmation_id: Option<String>,
    },
    /// Run or inspect non-disruptive local self-check status (`M6-02`: zero model turns, zero real-member mail).
    SelfCheckStatus,
}

/// Failure/timeout policy for operator-configured `execve` event commands (`M2b-05`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventCmdPolicy {
    /// Drop failed/timed-out event invocation after recording an audit entry.
    #[default]
    Skip,
    /// Retry up to a bounded cap with backoff before dropping and recording an audit entry.
    Retry,
}

impl EventCmdPolicy {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Skip => "skip",
            Self::Retry => "retry",
        }
    }
}

/// Operator-configured non-shell `execve` event command (`M2b-05`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventCommandSpec {
    pub command_id: String,
    pub event_kind: String,
    pub executable: String,
    #[serde(default)]
    pub executable_sha256: String,
    pub args: Vec<String>,
    pub cwd: String,
    pub timeout_ms: u64,
    pub max_output_bytes: usize,
    pub policy: EventCmdPolicy,
    pub enabled: bool,
    pub created_at: i64,
}

/// Verified `/clear` predecessor offered to the operator for one-step `--reclaim` (`ADR-0010`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReclaimCandidate {
    pub old_conversation_id: String,
    pub old_name: String,
    pub old_description: String,
}

/// Single persisted monotonic event entry from `event_log` (`M2b-05`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventLogEntry {
    pub seq: i64,
    pub event_kind: String,
    pub payload: serde_json::Value,
    pub created_at: i64,
}

/// Packet pushed on an authorized live operator event stream (`StreamEvents`, `M2b-05`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "packet", content = "data", rename_all = "snake_case")]
pub enum EventStreamPacket {
    Event(EventLogEntry),
    Gap {
        dropped_count: usize,
        first_missed_seq: i64,
        last_missed_seq: i64,
    },
    Keepalive {
        latest_seq: i64,
    },
}

/// Resolved OS window & process ancestry hint returned alongside non-refused `FocusMember` /
/// `FocusAlert` responses so `CallyardCompanion.app` can raise the enclosing GUI window after
/// stale-safe host selection (`M4.5b-04`, `ADR-0012`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FocusedWindowHint {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tmux_client_pid: Option<u32>,
}

/// Summary of a member in the yard (`callyard list` / `callyard find`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberSummary {
    pub name: String,
    pub description: String,
    pub status: String,
    pub harness: String,
    pub harness_version: String,
    pub sandbox_mode: String,
    pub permission_mode: String,
    pub isolation: IsolationBoundary,
    pub conversation_id: String,
    pub native_session_id: String,
    pub membership_epoch: i64,
    pub attachment_gen: i64,
    pub cwd: String,
    #[serde(default)]
    pub machine_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_branch: Option<String>,
    #[serde(default)]
    pub attachment_state: String,
    #[serde(default)]
    pub joined_at: i64,
    #[serde(default)]
    pub last_seen_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dnd_until: Option<i64>,
    #[serde(default)]
    pub urgent_allowed: bool,
    #[serde(default)]
    pub display_order: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
    /// Operator-only enclosing GUI host metadata (populated strictly in `WatchSnapshot`,
    /// never returned to peer `list`/`find` callers) so Companion can auto-pair/follow the
    /// harness host app of the first joined session without Accessibility prompts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_window_hint: Option<FocusedWindowHint>,
}

/// Per-recipient delivery status shown to the message sender or operator in `callyard show <id>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecipientDeliveryView {
    pub delivery_id: String,
    pub recipient_name: String,
    pub recipient_epoch: i64,
    pub status: DeliveryStatus,
    pub holds: HoldFlags,
    pub display_status: String,
    pub attempt_count: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uncertain_attempt_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replied_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_short_id: Option<String>,
}

/// Single inbox item returned by `callyard inbox`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboxItem {
    pub delivery_id: String,
    pub msg_id: String,
    pub short_id: String,
    pub sender_name: String,
    pub msg_type: MessageType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_to_short_id: Option<String>,
    pub status: DeliveryStatus,
    pub holds: HoldFlags,
    pub display_status: String,
    pub rendered_preview: String,
    pub created_at: i64,
}

/// Retention sweep summary counts (`M2a-02` / `M2a-05` / `M6-03`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionSweepSummary {
    pub retention_days: u32,
    pub cutoff_epoch_secs: i64,
    pub bodies_purged: usize,
    pub tombstones_marked: usize,
    pub idempotency_ops_deleted: usize,
    pub call_tickets_deleted: usize,
    pub confirmations_deleted: usize,
    pub passes_deleted: usize,
    pub event_log_deleted: usize,
    #[serde(default)]
    pub registry_events_scrubbed: usize,
    #[serde(default)]
    pub resume_notes_scrubbed: usize,
    #[serde(default)]
    pub log_files_pruned: usize,
}

/// Summary returned by operator-gated `callyard purge` (`M6-03`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PurgeSummary {
    pub older_than_days: Option<u32>,
    pub include_gone: bool,
    pub bodies_purged: usize,
    pub tombstones_preserved: usize,
    pub event_log_deleted: usize,
    pub registry_events_scrubbed: usize,
    pub resume_notes_scrubbed: usize,
    pub alerts_deleted: usize,
    pub gone_memberships_deleted: usize,
    pub log_files_pruned: usize,
}

/// Operator-facing view of optional outbound-only `OTel` telemetry policy (`M6-04`).
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetryConfigView {
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub otlp_endpoint: Option<String>,
    pub allow_message_bodies: bool,
    pub allow_descriptions: bool,
    pub allow_resume_notes: bool,
    pub allow_free_text_errors: bool,
    pub transport_notice: String,
}

/// Non-disruptive per-harness diagnostic status (`M6-02`: distinguishes `not_yet_tested` from `broken`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfCheckHarnessEntry {
    pub harness: String,
    /// `"ok"`, `"not_yet_tested"`, or `"broken"`.
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub isolation_label: String,
    pub detail: String,
}

/// Non-disruptive local self-check report (`M6-02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfCheckReport {
    pub checked_at: i64,
    pub trigger: String,
    pub overall_status: String,
    pub guardrails_mode: GuardrailMode,
    pub telemetry_enabled: bool,
    pub socket_dir_ok: bool,
    pub sqlite_ok: bool,
    pub harnesses: Vec<SelfCheckHarnessEntry>,
    pub broken_reasons: Vec<String>,
}

/// Successful RPC payload variants.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum RpcResult {
    Pong {
        daemon_gen: i64,
        guardrails_mode: GuardrailMode,
        persisted_guardrails_mode: GuardrailMode,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        capabilities: Vec<String>,
    },
    DaemonStatus {
        machine_id: String,
        daemon_gen: i64,
        guardrails_mode: GuardrailMode,
        persisted_guardrails_mode: GuardrailMode,
        process_yolo_override: bool,
        retention_days: u32,
        active_members: usize,
        registered_sessions: usize,
    },
    Config {
        guardrails_mode: GuardrailMode,
        persisted_guardrails_mode: GuardrailMode,
        process_yolo_override: bool,
        retention_days: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        alerts_urgent_sound: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        alerts_paired_audio_fallback: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        alerts_muted: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        quiet_hours: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        owed_reminder_secs: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        auth_bang_shell_session_auth: Option<bool>,
    },
    RegisteredSession {
        conversation_id: String,
        attachment_id: String,
        attachment_gen: i64,
        hook_token: String,
        already_joined_as: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reclaim_candidate: Option<ReclaimCandidate>,
    },
    SessionEnded {
        conversation_id: String,
        detached_attachments: usize,
        clear_lineage_recorded: bool,
    },
    CallTicket {
        ticket: String,
        attachment_id: String,
        expires_at: i64,
    },
    Joined {
        name: String,
        conversation_id: String,
        membership_epoch: i64,
        description: String,
        guardrails_mode: GuardrailMode,
        isolation: IsolationBoundary,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        join_event_short_id: Option<String>,
        #[serde(default)]
        join_event_notified: usize,
        #[serde(default)]
        reclaimed: bool,
    },
    Left {
        name: String,
        conversation_id: String,
        membership_epoch: i64,
    },
    Renamed {
        old_name: String,
        new_name: String,
        conversation_id: String,
        membership_epoch: i64,
    },
    Described {
        name: String,
        description: String,
        conversation_id: String,
        membership_epoch: i64,
    },
    MemberList {
        guardrails_mode: GuardrailMode,
        members: Vec<MemberSummary>,
    },
    Subscribed {
        member_name: String,
        event_kind: String,
        already_subscribed: bool,
    },
    Unsubscribed {
        member_name: String,
        event_kind: String,
        removed: bool,
    },
    Paused {
        paused: bool,
        reason: Option<String>,
        held_count: usize,
        in_flight_delivery_ids: Vec<String>,
    },
    Resumed {
        paused: bool,
        released_count: usize,
        dropped_count: usize,
        expired_count: usize,
        dnd_preserved_count: usize,
    },
    EventCommandAdded(EventCommandSpec),
    EventCommandList {
        commands: Vec<EventCommandSpec>,
    },
    EventCommandRemoved {
        command_id: String,
        removed: bool,
    },
    EventPollResult {
        events: Vec<EventLogEntry>,
        latest_seq: i64,
        gap_dropped: usize,
    },
    GoneSweepSummary {
        marked_gone: usize,
    },
    MessageSent {
        msg_id: String,
        short_id: String,
        msg_type: MessageType,
        sender_name: String,
        recipients: Vec<String>,
        delivery_ids: Vec<String>,
    },
    Replied {
        msg_id: String,
        short_id: String,
        reply_to_short_id: String,
        sender_name: String,
        recipients: Vec<String>,
        delivery_ids: Vec<String>,
        closed_obligation: bool,
    },
    ShownMessage {
        msg_id: String,
        short_id: String,
        sender_name: String,
        msg_type: MessageType,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reply_to_short_id: Option<String>,
        body: Option<String>,
        body_purged: bool,
        created_at: i64,
        /// Populated for the sender or operator so they can inspect per-recipient delivery state.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        deliveries: Option<Vec<RecipientDeliveryView>>,
    },
    OpResult {
        op_id: String,
        found: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cached_result: Option<Box<RpcResult>>,
    },
    Inbox {
        member_name: String,
        items: Vec<InboxItem>,
        #[serde(default)]
        has_more: bool,
        #[serde(default)]
        remaining_count: usize,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        next_cursor: Option<String>,
    },
    Confirmed {
        confirmation_id: String,
        action_kind: String,
        summary: String,
    },
    CompactionRecorded {
        conversation_id: String,
        compaction_epoch: i64,
        #[serde(default)]
        membership_epoch: i64,
    },
    GuidanceCheck {
        restore_guidance: bool,
        compaction_epoch: i64,
        guidance_delivered_epoch: i64,
        #[serde(default)]
        membership_epoch: i64,
        #[serde(default)]
        is_joined: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        guidance_text: Option<String>,
    },
    GuidanceAcked {
        conversation_id: String,
        guidance_delivered_epoch: i64,
    },
    DeliveryObserved {
        delivery_id: String,
        status: DeliveryStatus,
        preserved_uncertain_attempt_id: Option<String>,
    },
    PromptObserved {
        resolved_delivery_id: Option<String>,
        status: Option<DeliveryStatus>,
        preserved_uncertain_attempt_id: Option<String>,
    },
    ExternalIntentRecorded {
        intent_id: String,
    },
    ExternalIntentCompleted {
        intent_id: String,
        outcome: String,
    },
    RetentionSweep(RetentionSweepSummary),
    BrbRun(BrbRunView),
    BrbCancelled {
        run_id: String,
        short_id: String,
        notified: usize,
    },
    BrbThenGrantClaimed {
        run_id: String,
        short_id: String,
        then_cmd: String,
        then_cmd_hash: String,
        roster_revision: i64,
    },
    BrbThenOutcomeRecorded {
        run_id: String,
        short_id: String,
        status: BrbRunStatus,
    },
    MemberFocused {
        member_name: String,
        host_kind: String,
        outcome: String,
        detail: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        resume_cmd: Option<String>,
        #[serde(default)]
        os_window_hint: Option<FocusedWindowHint>,
    },
    RestartsProbed {
        boot_id: String,
        restart_cause: Option<RestartCause>,
        welcome_back_sent: usize,
        unplanned_notices_sent: usize,
        operator_summaries_sent: usize,
    },
    AlertDispatched {
        alert_id: String,
        urgency: String,
        route_taken: String,
        delivered: bool,
        #[serde(default)]
        queued: bool,
        coalesced: bool,
        coalesced_count: i64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        suppressed_reason: Option<String>,
        #[serde(default)]
        quiet_hours_silenced: bool,
    },
    AlertFocused {
        alert_id: String,
        member_name: String,
        host_kind: String,
        outcome: String,
        detail: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        resume_cmd: Option<String>,
        #[serde(default)]
        os_window_hint: Option<FocusedWindowHint>,
    },
    MuteStatus {
        muted: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        muted_until: Option<i64>,
    },
    UrgentAllowedUpdated {
        member_name: String,
        urgent_allowed: bool,
    },
    QuietHoursStatus {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        spec: Option<String>,
        active_now: bool,
        tz_offset_mins: i32,
    },
    DndStatus {
        member_name: String,
        active: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dnd_until: Option<i64>,
        held_count: usize,
        released_count: usize,
        expired_count: usize,
        paused_preserved_count: usize,
    },
    OwedList {
        items: Vec<OwedObligationView>,
        #[serde(default)]
        total_count: usize,
        #[serde(default)]
        truncated: bool,
    },
    WatchSnapshot(Box<WatchSnapshot>),
    OwedRemindersFired {
        fired_count: usize,
        reminder_msg_ids: Vec<String>,
    },
    OwedNagged {
        parent_short_id: String,
        reminder_short_id: String,
        reminder_msg_id: String,
        recipient_name: String,
        held: bool,
    },
    OwedDismissed {
        short_id: String,
        dismissed_count: usize,
        #[serde(default)]
        in_flight_reminders: usize,
    },
    AttachmentStateUpdated {
        conversation_id: String,
        attachment_id: String,
        state: String,
        armed_owed_reminders: usize,
    },
    CompanionTrust(CompanionTrustView),
    Group(GroupSummary),
    GroupsList {
        groups: Vec<GroupSummary>,
        #[serde(default)]
        total_count: usize,
        #[serde(default)]
        truncated: bool,
    },
    GroupDeleted {
        group_id: String,
        reparented_groups: usize,
        reparented_members: usize,
    },
    GroupsReordered {
        updated_groups: usize,
        updated_members: usize,
    },
    RecipientPreview(RecipientPreviewView),
    ConfirmationDecided {
        confirmation_id: String,
        status: String,
        action_kind: String,
        approver_surface: String,
    },
    ConfirmationDetail(ConfirmationDetailView),
    AlertDismissed {
        alert_id: String,
        dismissed: bool,
    },
    OperatorReplyUpdated {
        msg_id: String,
        read_at: Option<i64>,
        dismissed_at: Option<i64>,
    },
    PendingFallbackMail {
        items: Vec<PendingFallbackMailItem>,
    },
    FallbackConfirmed {
        delivery_id: String,
        status: DeliveryStatus,
    },
    Purged(PurgeSummary),
    TelemetryConfig(TelemetryConfigView),
    SelfCheck(SelfCheckReport),
}

/// Honest next-turn fallback mail entry durably claimed (`attempting`) for `agy` `PreInvocation`
/// after a live-push failure (`M5-01`, `O-H2`, `A-H1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingFallbackMailItem {
    pub delivery_id: String,
    pub attempt_id: String,
    pub short_id: String,
    pub sender_label: String,
    pub rendered_text: String,
    pub envelope_sha256: String,
    pub last_error: String,
    pub attempts: u32,
}

/// Decision submitted via `ConfirmDecision` (`ADR-0012` §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfirmationDecisionKind {
    Approve,
    Deny,
}

/// Companion bundle enrollment status (`ADR-0012` §4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompanionTrustView {
    pub enrolled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cdhash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing_policy: Option<String>,
    #[serde(default)]
    pub hardened_runtime: bool,
    #[serde(default)]
    pub generation: u64,
    #[serde(default)]
    pub disconnected_streams: usize,
}

/// Expected current membership epoch and source-group ownership for concurrency-safe cross-group
/// member moves (`M3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpectedMemberMove {
    pub conversation_id: String,
    pub expected_epoch: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_source_group_id: Option<String>,
}

/// Hierarchical group summary shared by CLI and Companion (`V5`, `ADR-0012` §7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupSummary {
    pub group_id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_group_id: Option<String>,
    pub display_order: i64,
    pub revision: i64,
    pub description: String,
    #[serde(default)]
    pub member_conv_ids: Vec<String>,
}

/// Single resolved recipient returned by `PreviewRecipients` (`I7`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedRecipientSummary {
    pub conversation_id: String,
    pub membership_epoch: i64,
    pub name: String,
    pub status: String,
}

/// Canonical pre-send recipient resolution & broadcast classification (`I6`/`I7`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecipientPreviewView {
    pub recipients: Vec<String>,
    pub active_count: usize,
    pub offline_count: usize,
    pub total_count: usize,
    pub is_broadcast: bool,
    pub recipient_digest: String,
    pub resolved: Vec<ResolvedRecipientSummary>,
}

/// Bounded summary of a live OOB confirmation for `WatchSnapshot` (`I8`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfirmationSummaryView {
    pub confirmation_id: String,
    pub action_kind: String,
    pub binding_sha256: String,
    pub status: String,
    pub initiator_surface: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approver_surface: Option<String>,
    pub summary_preview: String,
    pub has_full_detail: bool,
    pub created_at: i64,
    pub expires_at: i64,
}

/// Full untruncated structured OOB confirmation detail returned by `GetConfirmationDetail` (`B4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfirmationDetailView {
    pub confirmation_id: String,
    pub action_kind: String,
    pub binding_sha256: String,
    pub status: String,
    pub initiator_surface: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approver_surface: Option<String>,
    pub display_summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_json: Option<serde_json::Value>,
    pub created_at: i64,
    pub expires_at: i64,
}

/// Durable reply received in the operator mailbox (`B5`, `ADR-0012` §6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorMailboxEntryView {
    pub msg_id: String,
    pub short_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_msg_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_short_id: Option<String>,
    pub sender_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_conv_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_epoch: Option<i64>,
    pub body_preview: String,
    pub received_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dismissed_at: Option<i64>,
}

/// Lifecycle state of a Type-2 request obligation (`request_obligations`, `M4-04`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OwedObligationState {
    Open,
    Replied,
    ClosedUnreplied,
}

impl OwedObligationState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Replied => "replied",
            Self::ClosedUnreplied => "closed_unreplied",
        }
    }
}

/// View of a tracked Type-2 request obligation (`callyard owed`, `M4-04`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwedObligationView {
    pub msg_id: String,
    pub short_id: String,
    pub sender_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_conv_id: Option<String>,
    pub recipient_name: String,
    pub recipient_conv_id: String,
    pub recipient_epoch: i64,
    pub state: OwedObligationState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closed_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_short_id: Option<String>,
    pub body_preview: String,
    pub delivery_status: DeliveryStatus,
    pub holds: HoldFlags,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivered_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reminder_due_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reminder_sent_at: Option<i64>,
    pub created_at: i64,
}

/// View of a recorded human alert notification (`M4-02` / `M4-05`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertRecordView {
    pub alert_id: String,
    pub sender_name: String,
    pub urgency: String,
    pub message: String,
    pub route_taken: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suppressed_reason: Option<String>,
    pub coalesced_count: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_host_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_resume_cmd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dismissed_at: Option<i64>,
    pub created_at: i64,
}

/// Full operator-only snapshot backing `callyard watch` (`M4-05`).
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchSnapshot {
    pub machine_id: String,
    pub daemon_gen: i64,
    pub guardrails_mode: GuardrailMode,
    pub persisted_guardrails_mode: GuardrailMode,
    pub process_yolo_override: bool,
    pub paused: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paused_reason: Option<String>,
    pub alerts_muted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alerts_muted_until: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quiet_hours: Option<String>,
    pub quiet_hours_active: bool,
    pub urgent_sound: String,
    pub members: Vec<MemberSummary>,
    #[serde(default)]
    pub total_members: usize,
    #[serde(default)]
    pub members_truncated: bool,
    pub open_owed: Vec<OwedObligationView>,
    #[serde(default)]
    pub total_open_owed: usize,
    #[serde(default)]
    pub open_owed_truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_brb: Option<BrbRunView>,
    pub recent_alerts: Vec<AlertRecordView>,
    #[serde(default)]
    pub alerts_truncated: bool,
    pub recent_events: Vec<EventLogEntry>,
    pub latest_seq: i64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<GroupSummary>,
    #[serde(default)]
    pub total_groups: usize,
    #[serde(default)]
    pub groups_truncated: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_confirmations: Vec<ConfirmationSummaryView>,
    #[serde(default)]
    pub total_pending_confirmations: usize,
    #[serde(default)]
    pub pending_confirmations_truncated: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub operator_mailbox: Vec<OperatorMailboxEntryView>,
    #[serde(default)]
    pub operator_mailbox_truncated: bool,
    #[serde(default)]
    pub unread_operator_replies: usize,
    #[serde(default)]
    pub attention_total_count: usize,
    #[serde(default)]
    pub companion_trusted: bool,
}

/// Per-member status inside a `brb` run (`M3-03`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrbMemberView {
    pub conversation_id: String,
    pub membership_epoch: i64,
    pub member_name: String,
    pub decision: BrbDecision,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resume_note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub welcome_back_sent_at: Option<i64>,
}

/// Structured status snapshot of a `brb` (`prepare-restart`) run (`M3-03`, `ADR-0004`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrbRunView {
    pub run_id: String,
    pub short_id: String,
    pub reason: String,
    pub status: BrbRunStatus,
    pub initiator_kind: BrbInitiatorKind,
    pub initiator_name: String,
    pub roster_revision: i64,
    pub wait_timeout_secs: u64,
    pub deadline_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub then_cmd_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_client_id: Option<String>,
    pub all_clear: bool,
    /// `true` strictly when this exact `run_id` is currently active for the caller's live
    /// `(conversation_id, membership_epoch)` — checked by recipients before doing shutdown work!
    pub active_for_caller: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller_decision: Option<BrbDecision>,
    pub refreshed: bool,
    pub members: Vec<BrbMemberView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_boot_started_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator_summary_sent_at: Option<i64>,
}

impl BrbRunView {
    /// Returns `true` when this `brb` run has a `--then` command bound to it.
    pub const fn has_then_cmd(&self) -> bool {
        self.then_cmd_hash.is_some()
    }
}

// ---------------------------------------------------------------------------
// Claude Code HTTP-over-UDS plugin payloads (`ADR-0006`, `ADR-0009`)
// ---------------------------------------------------------------------------

/// `POST /hello` body sent by harness plugins/extensions (`claude`, `pi`, `omp`, `opencode`, `agy`)
/// on session start/switch (`ADR-0006`, `ADR-0009`, `ADR-0010`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginHelloRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness: Option<String>,
    pub sid: String,
    pub att: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transcript_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_session_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub derived_from_session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_meta: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permission_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transcript_gen: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transcript_size: Option<u64>,
}

/// `POST /hello` response returning the broker-minted attachment binding token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginHelloResponse {
    pub ok: bool,
    pub conversation_id: String,
    pub attachment_id: String,
    pub attachment_gen: i64,
    pub hook_token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub already_joined_as: Option<String>,
    #[serde(default)]
    pub membership_epoch: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reclaim_candidate: Option<ReclaimCandidate>,
}

/// NDJSON event streamed from `GET /events` to harness plugins/extensions/sidecars.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginOutboundEvent {
    pub delivery_id: String,
    pub attempt_id: String,
    pub short_id: String,
    pub text: String,
    pub envelope_sha256: String,
    pub restore_guidance: bool,
    pub compaction_epoch: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compaction_marker: Option<String>,
    #[serde(default)]
    pub membership_epoch: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guidance_text: Option<String>,
    /// Target native conversation/session ID (used by global multi-conversation bridges such as
    /// Antigravity App's plugin sidecar so `/clear` and new conversations route cleanly, `O-M7`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_native_session_id: Option<String>,
}

/// `POST /ack` body sent by Claude Code's `in-session-plugin` after `$.prompt.submit`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginAckRequest {
    pub delivery_id: String,
    pub attempt_id: String,
    pub sid: String,
    pub att: String,
    pub ok: bool,
    /// Explicitly true ONLY when `$.prompt.submit` synchronously rejected before enqueueing (`H2`).
    #[serde(default)]
    pub submit_rejected_before_enqueue: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_corr_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default)]
    pub guidance_included: bool,
    #[serde(default)]
    pub compaction_epoch: i64,
}

/// `POST /cmd` body sent by Claude Code's `in-session-plugin` on `on("command.run", { command: "callyard" })`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginCmdRequest {
    pub sid: String,
    pub att: String,
    pub origin_kind: String,
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op_id: Option<String>,
}

/// `POST /cmd` response returned to Claude Code's `/callyard` command handler.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginCmdResponse {
    pub ok: bool,
    pub output: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<ErrorCode>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_round_trip_and_numeric_message_type() {
        let req = RpcRequest::new(
            Some("op-123".to_string()),
            CallerClaim::default(),
            RpcMethod::Send {
                msg_type: MessageType::Request,
                recipients: vec!["@codex".to_string()],
                body: "please review auth.rs".to_string(),
            },
        );

        let mut buf = Vec::new();
        write_frame(&mut buf, &req).expect("write frame");

        // Verify big-endian length prefix and numeric msg_type (`2`, never `"Request"`).
        let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        assert_eq!(len, buf.len() - 4);
        let raw_json = std::str::from_utf8(&buf[4..]).expect("utf8");
        assert!(raw_json.contains("\"msg_type\":2"));
        assert!(!raw_json.contains("\"Request\""));

        let decoded: RpcRequest = read_frame(&mut buf.as_slice()).expect("read frame");
        assert_eq!(decoded, req);
    }

    #[test]
    fn rejects_zero_and_oversized_frames() {
        let zero = 0u32.to_be_bytes();
        assert!(matches!(
            read_frame::<_, RpcRequest>(&mut zero.as_slice()),
            Err(FrameError::EmptyFrame)
        ));

        let too_big = u32::try_from(MAX_FRAME_BYTES + 1)
            .expect("fits u32")
            .to_be_bytes();
        assert!(matches!(
            read_frame::<_, RpcRequest>(&mut too_big.as_slice()),
            Err(FrameError::FrameTooLarge { .. })
        ));
    }

    #[test]
    fn canonical_digest_is_deterministic_and_sensitive_to_changes() {
        let m1 = RpcMethod::Send {
            msg_type: MessageType::Fyi,
            recipients: vec!["@peer".to_string()],
            body: "hello".to_string(),
        };
        let m2 = RpcMethod::Send {
            msg_type: MessageType::Fyi,
            recipients: vec!["@peer".to_string()],
            body: "hello".to_string(),
        };
        let m3 = RpcMethod::Send {
            msg_type: MessageType::Request,
            recipients: vec!["@peer".to_string()],
            body: "hello".to_string(),
        };

        let d1 = canonical_request_digest(&m1).expect("digest 1");
        let d2 = canonical_request_digest(&m2).expect("digest 2");
        let d3 = canonical_request_digest(&m3).expect("digest 3");
        assert_eq!(d1, d2);
        assert_eq!(d1.len(), 64);
        assert_ne!(d1, d3);
    }

    #[test]
    fn classifies_isolation_per_adr_0007() {
        assert_eq!(
            classify_isolation("claude", "sandbox-enabled", "default"),
            IsolationBoundary::OsIsolatedWriteConfined
        );
        assert_eq!(
            classify_isolation("claude", "default", "default"),
            IsolationBoundary::NoOsIsolationBestEffort
        );
        assert_eq!(
            classify_isolation("codex", "workspace-write", "never"),
            IsolationBoundary::OsIsolatedWriteConfined
        );
        assert_eq!(
            classify_isolation("codex", "danger-full-access", "never"),
            IsolationBoundary::NoOsIsolationBestEffort
        );
        assert_eq!(
            classify_isolation("agy", "sandbox", "default"),
            IsolationBoundary::OsIsolatedReadWriteConfined
        );
        assert_eq!(
            classify_isolation("agy", "sandbox", "dangerously-skip-permissions"),
            IsolationBoundary::NoOsIsolationBestEffort
        );
        assert!(
            IsolationBoundary::NoOsIsolationBestEffort
                .display_label()
                .contains("no OS isolation boundary")
        );
    }

    #[test]
    fn update_group_parent_double_option_wire_round_trip() {
        let unchanged = RpcMethod::UpdateGroup {
            group_id: "grp-1".to_string(),
            name: None,
            parent_group_id: None,
            description: None,
            expected_revision: 1,
        };
        let to_root = RpcMethod::UpdateGroup {
            group_id: "grp-1".to_string(),
            name: None,
            parent_group_id: Some(None),
            description: None,
            expected_revision: 1,
        };
        let reparent = RpcMethod::UpdateGroup {
            group_id: "grp-1".to_string(),
            name: None,
            parent_group_id: Some(Some("grp-parent".to_string())),
            description: None,
            expected_revision: 1,
        };

        for orig in [unchanged, to_root, reparent] {
            let wire = serde_json::to_string(&orig).expect("serialize UpdateGroup");
            let back: RpcMethod = serde_json::from_str(&wire).expect("deserialize UpdateGroup");
            assert_eq!(
                back, orig,
                "wire JSON `{wire}` must preserve parent_group_id state"
            );
        }
    }
}
