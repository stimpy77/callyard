//! Antigravity CLI (`agy 1.6.x`) harness adapter (`ADR-0005`, `ADR-0006`, `ADR-0008`, `ADR-0009`, `ADR-0010`).
//!
//! Architecture & invariants:
//! - Positive root discrimination: `conversationId == rootConversationId` (enforced across both
//!   hook stdin payloads and `ANTIGRAVITY_SOURCE_METADATA`, actively denying subagent `callyard` calls).
//! - Sandbox transport (`ADR-0005`): outside-sandbox `PreToolUse` (`matcher: "run_command"`) with
//!   `overwrite: { "CommandLine": ... }` UDS relay under `--sandbox`, or single-use ticket injection
//!   in default mode.
//! - Live idle delivery (`ADR-0006`): connected `callyard-bridge` sidecar over `plugin.sock` OR
//!   direct `agentapi send-message --title ... <cid> <text>` (STRICTLY omitting `--as-user`, using
//!   `execve` with zero shell interpolation). If live push cannot deliver safely, returns
//!   `RetryableError` (keeping the live push failure visible!) while `PreInvocation` offers a
//!   clearly attributed next-turn `injectSteps` fallback.
//! - Deterministic zero-token `/callyard <args>` interception via `PreInvocation`
//!   (`terminationBehavior: "terminate"`), letting bare `/callyard` fall through to `SKILL.md`.
//! - Post-compaction guidance (`ADR-0009`): `agy` has no `PostCompact` hook, so `PreInvocation`
//!   (`invocationNum === 0`, strict integer) counts `CHECKPOINT` steps in `transcriptPath`, injects
//!   `STANDING_GUIDANCE` via `injectSteps` before Mail #1 reaches the model, and `Stop` commits
//!   `/guidance-ack` strictly after the turn finishes.
//! - `/clear` lineage (`ADR-0010`): `agy` emits zero `SessionEnd` events and no predecessor ID, so
//!   no automatic reclaim is offered.

use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use callyard_protocol::canonical_command_sha256;
use serde::{Deserialize, Serialize};

use crate::claude::{
    command_invokes_callyard_anywhere, extract_callyard_argv, extract_incoming_envelope_sha256,
    shell_quote_single, split_shell_words,
};
use crate::{DeliveryAttemptOutcome, DeliveryDispatch, HarnessDeliverer};

/// Default timeout for `agentapi send-message` live push subprocess (`O-M7`, `A-M8`).
pub const DEFAULT_AGY_PUSH_TIMEOUT: Duration = Duration::from_secs(10);

type AgyCredMap = HashMap<String, (String, String, u32)>;

/// RAM-only in-memory vault holding transient `(ANTIGRAVITY_LS_ADDRESS, ANTIGRAVITY_CSRF_TOKEN, root_pid)`
/// entries keyed by broker `conversation_id` (`O-M5`: NEVER written to SQLite `callyard.db` or disk,
/// and pruned when `root_pid` exits per `Opus M2`!).
#[derive(Debug, Default, Clone)]
pub struct AgyCredentialVault {
    inner: Arc<RwLock<AgyCredMap>>,
}

impl AgyCredentialVault {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert_with_pid(
        &self,
        conversation_id: String,
        ls_address: String,
        csrf_token: String,
        root_pid: u32,
    ) {
        if ls_address.trim().is_empty() || csrf_token.trim().is_empty() {
            return;
        }
        if let Ok(mut guard) = self.inner.write() {
            guard.insert(conversation_id, (ls_address, csrf_token, root_pid));
        }
    }

    pub fn insert(&self, conversation_id: String, ls_address: String, csrf_token: String) {
        self.insert_with_pid(conversation_id, ls_address, csrf_token, 0);
    }

    pub fn get(&self, conversation_id: &str) -> Option<(String, String)> {
        self.inner.read().ok().and_then(|g| {
            g.get(conversation_id)
                .map(|(a, c, _)| (a.clone(), c.clone()))
        })
    }

    pub fn get_if_alive<F>(
        &self,
        conversation_id: &str,
        is_pid_alive: F,
    ) -> Option<(String, String)>
    where
        F: Fn(u32) -> bool,
    {
        let entry = self
            .inner
            .read()
            .ok()
            .and_then(|g| g.get(conversation_id).cloned())?;
        if entry.2 > 0 && !is_pid_alive(entry.2) {
            self.remove(conversation_id);
            return None;
        }
        Some((entry.0, entry.1))
    }

    pub fn prune_dead<F>(&self, is_pid_alive: F) -> usize
    where
        F: Fn(u32) -> bool,
    {
        if let Ok(mut guard) = self.inner.write() {
            let before = guard.len();
            guard.retain(|_, (_, _, pid)| *pid == 0 || is_pid_alive(*pid));
            return before.saturating_sub(guard.len());
        }
        0
    }

    pub fn remove(&self, conversation_id: &str) {
        if let Ok(mut guard) = self.inner.write() {
            guard.remove(conversation_id);
        }
    }
}

/// Maximum trailing bytes scanned on `Stop` and `PreInvocation` tail inspections.
const MAX_STOP_TAIL_BYTES: u64 = 256 * 1024;

/// Static `agy` plugin manifest (`adapters/agy-plugin/plugin.json`).
pub const AGY_PLUGIN_MANIFEST: &str = r#"{
  "name": "callyard",
  "version": "0.1.0",
  "displayName": "Callyard",
  "description": "Local, crash-safe peer messaging and restart coordination for Antigravity CLI sessions."
}
"#;

/// Static `agy` progressive-disclosure skill (`adapters/agy-plugin/skills/callyard/SKILL.md`),
/// embedded verbatim so shipped and compiled copies can never drift (`Opus LOW`).
pub const AGY_SKILL_MD: &str =
    include_str!("../../../adapters/agy-plugin/skills/callyard/SKILL.md");

/// Generates `adapters/agy-plugin/hooks.json` matching `agy 1.6.x` camelCase protojson hook schema
/// with narrow `"matcher": "run_command"` on `PreToolUse`/`PostToolUse` (`ADR-0009`).
pub fn render_agy_hooks_json(callyard_bin: &str) -> serde_json::Value {
    let quoted = shell_quote_single(callyard_bin);
    serde_json::json!({
        "callyard": {
            "SessionStart": [
                {
                    "type": "command",
                    "command": format!("{quoted} hook agy session-start"),
                    "timeout": 5
                }
            ],
            "PreInvocation": [
                {
                    "type": "command",
                    "command": format!("{quoted} hook agy pre-invocation"),
                    "timeout": 5
                }
            ],
            "PreToolUse": [
                {
                    "matcher": "run_command",
                    "hooks": [
                        {
                            "type": "command",
                            "command": format!("{quoted} hook agy pre-tool-use"),
                            "timeout": 5
                        }
                    ]
                }
            ],
            "PostToolUse": [
                {
                    "matcher": "run_command",
                    "hooks": [
                        {
                            "type": "command",
                            "command": format!("{quoted} hook agy post-tool-use"),
                            "timeout": 5
                        }
                    ]
                }
            ],
            "Stop": [
                {
                    "type": "command",
                    "command": format!("{quoted} hook agy stop"),
                    "timeout": 5
                }
            ]
        }
    })
}

/// Generates `adapters/agy-plugin/sidecars/callyard-bridge/sidecar.json` launching the lightweight
/// Rust `callyard hook agy sidecar` bridge (zero Node dependency, zero web UI, zero listening ports).
pub fn render_agy_sidecar_json(callyard_bin: &str) -> serde_json::Value {
    serde_json::json!({
        "command": callyard_bin,
        "args": ["hook", "agy", "sidecar"],
        "restart_policy": "on-failure",
        "display_name": "Callyard Bridge",
        "description": "Local UDS bridge delivering idle Callyard peer mail into this Antigravity CLI session via agentapi send-message (never --as-user).",
        "has_web_ui": false,
        "agent_permissions": {
            "allows_user_interactions": false
        }
    })
}

/// Tool call nested inside `agy` `PreToolUse` / `PostToolUse` camelCase payloads.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AgyToolCall {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub args: Option<serde_json::Value>,
}

/// Input JSON payload piped by `agy` to lifecycle hook commands on stdin (`hooks.md`).
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AgyHookInput {
    #[serde(default)]
    pub conversation_id: Option<String>,
    #[serde(default)]
    pub root_conversation_id: Option<String>,
    #[serde(default)]
    pub hook_event_name: Option<String>,
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub workspace_paths: Vec<String>,
    #[serde(default)]
    pub transcript_path: Option<String>,
    #[serde(default)]
    pub artifact_directory_path: Option<String>,
    #[serde(default)]
    pub model_name: Option<String>,
    #[serde(default)]
    pub last_user_input: Option<String>,
    #[serde(default)]
    pub tool_call: Option<AgyToolCall>,
    #[serde(default)]
    pub invocation_num: Option<serde_json::Value>,
    #[serde(default)]
    pub initial_num_steps: Option<i64>,
    #[serde(default)]
    pub step_idx: Option<i64>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub execution_num: Option<i64>,
    #[serde(default)]
    pub termination_reason: Option<String>,
    #[serde(default)]
    pub fully_idle: Option<bool>,
    #[serde(default)]
    pub continuation_active: Option<bool>,
}

/// Parsed subset of `ANTIGRAVITY_SOURCE_METADATA` exposed inside `run_command` tool subprocesses.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgySourceMetadata {
    #[serde(default)]
    pub conversation_id: Option<String>,
    #[serde(default)]
    pub root_conversation_id: Option<String>,
    #[serde(default)]
    pub tool: Option<AgySourceToolMeta>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgySourceToolMeta {
    #[serde(default)]
    pub tool_call: Option<AgyToolCall>,
}

impl AgyHookInput {
    /// Fail-closed positive root verification (`ADR-0009`, `O-M3`):
    /// returns `true` ONLY when BOTH `conversationId` and `rootConversationId` are positively
    /// observed (from hook payload and/or `ANTIGRAVITY_SOURCE_METADATA`) AND equal.
    /// If `rootConversationId` is missing from both sources, or either source disagrees, fails closed (`false`).
    pub fn is_verified_root(&self, source_metadata_env: Option<&str>) -> bool {
        let cid = self
            .conversation_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let Some(cid) = cid else {
            return false;
        };

        let mut saw_positive_root = false;
        if let Some(root) = self
            .root_conversation_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if cid != root {
                return false;
            }
            saw_positive_root = true;
        }
        if let Some(raw_meta) = source_metadata_env.filter(|s| !s.trim().is_empty())
            && let Ok(meta) = serde_json::from_str::<AgySourceMetadata>(raw_meta)
        {
            let m_cid = meta
                .conversation_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(cid);
            if let Some(m_root) = meta
                .root_conversation_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if m_cid != m_root || m_cid != cid {
                    return false;
                }
                saw_positive_root = true;
            }
        }
        saw_positive_root
    }

    /// Returns `true` when this conversation is NOT a verified top-level `agy` root (fail-closed, `O-M3`).
    pub fn is_subagent(&self, source_metadata_env: Option<&str>) -> bool {
        !self.is_verified_root(source_metadata_env)
    }

    /// Returns `Some(0)` ONLY when `invocationNum` is explicitly present as JSON integer `0`
    /// (never defaulting missing/`null`/string values to `0`, per `ADR-0009`).
    pub fn strict_invocation_num(&self) -> Option<i64> {
        self.invocation_num
            .as_ref()
            .and_then(serde_json::Value::as_i64)
    }

    /// Extracts the `run_command` `CommandLine` argument if this payload targets `run_command`.
    pub fn run_command_line(&self) -> Option<&str> {
        let tc = self.tool_call.as_ref()?;
        let name = tc.name.as_deref()?.trim();
        if !name.eq_ignore_ascii_case("run_command") {
            return None;
        }
        let args = tc.args.as_ref()?;
        args.get("CommandLine")
            .or_else(|| args.get("commandLine"))
            .or_else(|| args.get("command"))
            .and_then(serde_json::Value::as_str)
    }

    /// Resolves `toolCall.id` from hook payload or `ANTIGRAVITY_SOURCE_METADATA` fallback (`ADR-0009`).
    pub fn resolved_tool_call_id(&self, source_metadata_env: Option<&str>) -> Option<String> {
        if let Some(id) = self
            .tool_call
            .as_ref()
            .and_then(|tc| tc.id.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(id.to_string());
        }
        let raw_meta = source_metadata_env.filter(|s| !s.trim().is_empty())?;
        let meta = serde_json::from_str::<AgySourceMetadata>(raw_meta).ok()?;
        meta.tool
            .and_then(|t| t.tool_call)
            .and_then(|tc| tc.id)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    /// Best-effort workspace root directory from `cwd` or first `workspacePaths` entry.
    pub fn effective_cwd(&self) -> &str {
        self.cwd
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                self.workspace_paths
                    .first()
                    .map(String::as_str)
                    .filter(|s| !s.trim().is_empty())
            })
            .unwrap_or(".")
    }
}

/// Decision produced by classifying an `agy` `PreToolUse` (`run_command`) invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgyPreToolDecision {
    /// Unrelated tool or shell command — return `{}` with zero broker traffic.
    Ignore,
    /// Subagent or forbidden internal command — actively deny (`ADR-0009`).
    Deny { reason: String },
    /// Verified root invoking `callyard` / `cyrd` — relay via `overwrite` under `--sandbox` or
    /// mint single-use call ticket in default mode (`ADR-0005`, `ADR-0008`).
    AuthorizeRootCall {
        argv: Vec<String>,
        command_sha256: String,
    },
}

/// Classifies an `agy` `PreToolUse` payload before any broker I/O (`ADR-0005`, `ADR-0009`).
pub fn classify_agy_pre_tool_use(
    input: &AgyHookInput,
    expected_callyard_bin: Option<&Path>,
    source_metadata_env: Option<&str>,
) -> AgyPreToolDecision {
    let Some(cmd) = input.run_command_line() else {
        return AgyPreToolDecision::Ignore;
    };
    let Some(argv) = extract_callyard_argv(cmd, expected_callyard_bin) else {
        // Deny smuggled env-prefixed or compound `callyard` / `cyrd` invocations instead of
        // ignoring them (`O-H1`: blocks `ANTIGRAVITY_CONVERSATION_ID=... callyard hook agy sidecar`
        // and `true && callyard send ...`!).
        if command_invokes_callyard_anywhere(cmd, expected_callyard_bin) {
            return AgyPreToolDecision::Deny {
                reason: "Callyard denies env-prefixed, compound, or non-canonical `callyard` shell invocations; invoke `callyard <subcommand> ...` directly"
                    .to_string(),
            };
        }
        return AgyPreToolDecision::Ignore;
    };
    if input.is_subagent(source_metadata_env) {
        return AgyPreToolDecision::Deny {
            reason: "Callyard denies subagent access (`ADR-0009`): only top-level agy root conversations (`conversationId == rootConversationId`) may invoke callyard"
                .to_string(),
        };
    }
    if argv.first().is_some_and(|s| {
        s.eq_ignore_ascii_case("hook")
            || s.eq_ignore_ascii_case("daemon")
            || s.eq_ignore_ascii_case("launchd")
            || s.eq_ignore_ascii_case("launch")
            || s.eq_ignore_ascii_case("dev-install")
            || s.eq_ignore_ascii_case("dev-uninstall")
    }) {
        return AgyPreToolDecision::Deny {
            reason: "Callyard denies invoking internal/operator-only commands (`hook`/`daemon`/`launchd`/`dev-install`/`dev-uninstall`) from agent run_command"
                .to_string(),
        };
    }
    let command_sha256 = canonical_command_sha256(&argv);
    AgyPreToolDecision::AuthorizeRootCall {
        argv,
        command_sha256,
    }
}

/// Formats `agy` `PreToolUse` deny JSON (`hooks.md` strict camelCase protojson).
pub fn agy_deny_output(reason: &str) -> serde_json::Value {
    serde_json::json!({
        "decision": "deny",
        "reason": reason,
    })
}

/// Formats `agy` `PreToolUse` `overwrite` JSON replacing `CommandLine` safely (`ADR-0005`).
pub fn agy_overwrite_command_output(command_line: &str) -> serde_json::Value {
    serde_json::json!({
        "decision": "allow",
        "overwrite": {
            "CommandLine": command_line,
        }
    })
}

/// Formats `agy` `PreToolUse` `overwrite` injecting a single-use `CALLYARD_CALL_TICKET` and
/// rebuilding strictly from trusted `callyard_bin` + parsed `argv` (never echoing raw input).
pub fn agy_inject_ticket_output(
    callyard_bin: &str,
    ticket: &str,
    argv: &[String],
) -> serde_json::Value {
    let mut parts = Vec::with_capacity(argv.len() + 2);
    parts.push(format!(
        "CALLYARD_CALL_TICKET={}",
        shell_quote_single(ticket)
    ));
    parts.push(shell_quote_single(callyard_bin));
    for arg in argv {
        parts.push(shell_quote_single(arg));
    }
    agy_overwrite_command_output(&parts.join(" "))
}

/// Formats `agy` `PreToolUse` `overwrite` for outside-sandbox UDS relay under `--sandbox`
/// (`ADR-0005`): emits the broker response cleanly via `printf` without touching the network.
pub fn agy_relay_output(output: &str, ok: bool) -> serde_json::Value {
    let quoted = shell_quote_single(output);
    let cmd = if ok {
        format!("printf '%s\\n' {quoted}")
    } else {
        format!("printf '%s\\n' {quoted} >&2; exit 1")
    };
    agy_overwrite_command_output(&cmd)
}

/// Result of parsing `PreInvocation.lastUserInput` for `/callyard` slash handling (`A-M4`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgySlashParse {
    /// Not a `/callyard` or `/cyrd` invocation.
    NotSlash,
    /// Bare `/callyard` with zero arguments -> falls through to `skills/callyard/SKILL.md` for suggestion.
    BareCommand,
    /// Valid `/callyard <args...>` -> execute deterministically with zero LLM tokens.
    Parsed(Vec<String>),
    /// Malformed shell quoting / forbidden metacharacters in `/callyard <args...>` -> terminate
    /// deterministically with zero LLM tokens and a usage error instead of falling through (`A-M4`).
    Malformed(String),
}

/// Parses a user slash invocation `/callyard <args...>` (or `/cyrd <args...>`) from
/// `PreInvocation.lastUserInput` for deterministic zero-token interception (`M5-01`, `A-M4`).
pub fn parse_agy_preinvocation_slash(last_user_input: Option<&str>) -> AgySlashParse {
    let Some(raw) = last_user_input else {
        return AgySlashParse::NotSlash;
    };
    let trimmed = raw.trim();
    let Some(rest) = trimmed
        .strip_prefix("/callyard:callyard")
        .or_else(|| trimmed.strip_prefix("/callyard:cyrd"))
        .or_else(|| trimmed.strip_prefix("/callyard"))
        .or_else(|| trimmed.strip_prefix("/cyrd"))
    else {
        return AgySlashParse::NotSlash;
    };
    if rest.is_empty() {
        return AgySlashParse::BareCommand;
    }
    if !rest.starts_with(char::is_whitespace) {
        return AgySlashParse::NotSlash;
    }
    let arg_str = rest.trim();
    if arg_str.is_empty() {
        return AgySlashParse::BareCommand;
    }
    match split_shell_words(arg_str) {
        Some(args) if !args.is_empty() => AgySlashParse::Parsed(args),
        _ => AgySlashParse::Malformed(
            "malformed `/callyard` arguments (check unmatched quotes or shell metacharacters)"
                .to_string(),
        ),
    }
}

/// Convenience wrapper returning `Some(args)` only on [`AgySlashParse::Parsed`].
pub fn parse_agy_preinvocation_slash_args(last_user_input: Option<&str>) -> Option<Vec<String>> {
    match parse_agy_preinvocation_slash(last_user_input) {
        AgySlashParse::Parsed(args) => Some(args),
        _ => None,
    }
}

/// Builds a strict `PreInvocationHookResult` protojson payload (`hooks.md`).
///
/// Emits ZERO unknown top-level keys (which would cause `agy` protojson parsing to fail open).
pub fn agy_preinvocation_output(
    system_messages: &[String],
    terminate_user_message: Option<&str>,
) -> serde_json::Value {
    let mut steps = Vec::new();
    for msg in system_messages {
        steps.push(serde_json::json!({
            "systemMessage": {
                "systemMessage": msg,
            }
        }));
    }
    if let Some(user_msg) = terminate_user_message {
        steps.push(serde_json::json!({
            "errorMessage": {
                "userMessage": user_msg,
            }
        }));
        return serde_json::json!({
            "injectSteps": steps,
            "terminationBehavior": "terminate",
        });
    }
    if steps.is_empty() {
        serde_json::json!({})
    } else {
        serde_json::json!({
            "injectSteps": steps,
        })
    }
}

/// Sanitizes arbitrary diagnostic text (e.g. `agentapi` stderr) to a single bounded line so
/// multi-line error text or bidi/format characters can never break or spoof the single-line
/// `[Callyard next-turn fallback ...]` attribution prefix (`Opus F5`, `Opus R8 NIT #6`).
fn sanitize_single_line_reason(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(200));
    let mut prev_ws = false;
    for ch in raw.chars() {
        let is_bidi_or_format = matches!(
            ch,
            '\u{061C}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{FEFF}'
        );
        if is_bidi_or_format {
            continue;
        }
        let is_break = matches!(ch, '\r' | '\n' | '\u{0085}' | '\u{2028}' | '\u{2029}');
        if is_break || ch.is_whitespace() {
            if !prev_ws && !out.is_empty() {
                out.push(' ');
                prev_ws = true;
            }
        } else if !ch.is_control() {
            out.push(ch);
            prev_ws = false;
        }
        if out.len() >= 200 {
            break;
        }
    }
    let trimmed = out.trim();
    if trimmed.is_empty() {
        "live push unavailable".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Formats an honest next-turn `PreInvocation` fallback message when live `agentapi` push
/// could not deliver safely — explicitly attributed to Callyard + sender and surfacing the
/// single-line sanitized live-push failure reason (`M5-01`, `Opus F5`).
pub fn format_agy_next_turn_fallback(
    sender_label: &str,
    short_id: &str,
    live_push_failure: &str,
    rendered_envelope: &str,
) -> String {
    let clean_reason = sanitize_single_line_reason(live_push_failure);
    let clean_sender = sanitize_single_line_reason(sender_label);
    let clean_short = sanitize_single_line_reason(short_id);
    format!(
        "[Callyard next-turn fallback — live push failed ({clean_reason}); from {clean_sender} #{clean_short}]\n{rendered_envelope}"
    )
}

/// Result of a deadline-bounded, chunk-read `agy` `CHECKPOINT` transcript scan (`Astra R7-M4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgyCheckpointScanResult {
    pub next_offset: u64,
    pub inode: u64,
    pub count: usize,
    /// `true` when the scanner reached EOF; `false` when the hook deadline expired mid-scan
    /// (caller MUST retain pending/incomplete state and resume from `next_offset` on the next hook).
    pub completed: bool,
}

/// Checks a normal-sized (`<= 256 KiB`) JSONL line for a top-level `"type": "CHECKPOINT"` field.
fn is_agy_checkpoint_json_line(line_bytes: &[u8]) -> bool {
    if !line_bytes.windows(10).any(|w| w == b"CHECKPOINT")
        && !line_bytes.windows(2).any(|w| w == b"\\u")
    {
        return false;
    }
    let line_str = String::from_utf8_lossy(line_bytes);
    serde_json::from_str::<serde_json::Value>(line_str.trim())
        .ok()
        .and_then(|v| {
            v.get("type")
                .and_then(serde_json::Value::as_str)
                .map(|s| s == "CHECKPOINT")
        })
        .unwrap_or(false)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TopLevelJsonState {
    Root,
    ObjExpectKeyOrEnd,
    ObjExpectKey,
    InKeyString,
    ObjAfterKey,
    ObjExpectVal,
    InTopValString,
    InTopPrimitive,
    InNested,
    ObjAfterVal,
    Done,
    Invalid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StrEscapeMode {
    None,
    Backslash,
    Unicode { rem: u8, acc: u16 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NestedScanMode {
    Normal,
    InString,
    InEscape,
}

/// O(1)-memory streaming top-level JSON object scanner for oversized (`> 256 KiB`) `agy`
/// `transcript.jsonl` lines (`Astra R9-M1`). Accurately classifies top-level `"type": "CHECKPOINT"`
/// at ANY byte offset without buffering multi-megabyte payloads and rejects nested objects/strings.
struct OverflowLineTracker {
    state: TopLevelJsonState,
    buf: [u8; 16],
    buf_len: usize,
    buf_overflow: bool,
    escape: StrEscapeMode,
    key_is_type: bool,
    nested_depth: usize,
    nested_mode: NestedScanMode,
    found_top_level_checkpoint: bool,
}

impl Default for OverflowLineTracker {
    fn default() -> Self {
        Self {
            state: TopLevelJsonState::Root,
            buf: [0u8; 16],
            buf_len: 0,
            buf_overflow: false,
            escape: StrEscapeMode::None,
            key_is_type: false,
            nested_depth: 0,
            nested_mode: NestedScanMode::Normal,
            found_top_level_checkpoint: false,
        }
    }
}

impl OverflowLineTracker {
    fn reset(&mut self) {
        *self = Self::default();
    }

    fn push_captured(&mut self, b: u8) {
        if self.buf_len < self.buf.len() {
            self.buf[self.buf_len] = b;
            self.buf_len += 1;
        } else {
            self.buf_overflow = true;
        }
    }

    fn start_string(&mut self, next: TopLevelJsonState) {
        self.buf_len = 0;
        self.buf_overflow = false;
        self.escape = StrEscapeMode::None;
        self.state = next;
    }

    fn feed_string_byte(&mut self, b: u8, capture: bool) -> bool {
        match self.escape {
            StrEscapeMode::Unicode { rem, acc } => {
                let Some(digit) = (match b {
                    b'0'..=b'9' => Some(u16::from(b - b'0')),
                    b'a'..=b'f' => Some(u16::from(b - b'a' + 10)),
                    b'A'..=b'F' => Some(u16::from(b - b'A' + 10)),
                    _ => None,
                }) else {
                    self.state = TopLevelJsonState::Invalid;
                    return false;
                };
                let next_acc = (acc << 4) | digit;
                let next_rem = rem - 1;
                if next_rem == 0 {
                    self.escape = StrEscapeMode::None;
                    if capture {
                        if let Ok(ch) = u8::try_from(next_acc) {
                            if ch <= 0x7f {
                                self.push_captured(ch);
                            } else {
                                self.buf_overflow = true;
                            }
                        } else {
                            self.buf_overflow = true;
                        }
                    }
                } else {
                    self.escape = StrEscapeMode::Unicode {
                        rem: next_rem,
                        acc: next_acc,
                    };
                }
                false
            }
            StrEscapeMode::Backslash => {
                self.escape = StrEscapeMode::None;
                let decoded = match b {
                    b'"' | b'\\' | b'/' => Some(b),
                    b'b' => Some(0x08),
                    b'f' => Some(0x0c),
                    b'n' => Some(b'\n'),
                    b'r' => Some(b'\r'),
                    b't' => Some(b'\t'),
                    b'u' => {
                        self.escape = StrEscapeMode::Unicode { rem: 4, acc: 0 };
                        return false;
                    }
                    _ => None,
                };
                let Some(ch) = decoded else {
                    self.state = TopLevelJsonState::Invalid;
                    return false;
                };
                if capture {
                    self.push_captured(ch);
                }
                false
            }
            StrEscapeMode::None => match b {
                b'\\' => {
                    self.escape = StrEscapeMode::Backslash;
                    false
                }
                b'"' => true,
                0x00..=0x1f => {
                    self.state = TopLevelJsonState::Invalid;
                    false
                }
                _ => {
                    if capture {
                        self.push_captured(b);
                    }
                    false
                }
            },
        }
    }

    fn step_expect_val(&mut self, b: u8) {
        match b {
            b'"' => self.start_string(TopLevelJsonState::InTopValString),
            b'{' | b'[' => {
                if self.key_is_type {
                    self.found_top_level_checkpoint = false;
                }
                self.nested_depth = 1;
                self.nested_mode = NestedScanMode::Normal;
                self.state = TopLevelJsonState::InNested;
            }
            b'0'..=b'9' | b'-' | b't' | b'f' | b'n' => {
                if self.key_is_type {
                    self.found_top_level_checkpoint = false;
                }
                self.state = TopLevelJsonState::InTopPrimitive;
            }
            _ => self.state = TopLevelJsonState::Invalid,
        }
    }

    fn step_nested(&mut self, b: u8) {
        match self.nested_mode {
            NestedScanMode::InEscape => self.nested_mode = NestedScanMode::InString,
            NestedScanMode::InString => match b {
                b'\\' => self.nested_mode = NestedScanMode::InEscape,
                b'"' => self.nested_mode = NestedScanMode::Normal,
                _ => {}
            },
            NestedScanMode::Normal => match b {
                b'"' => self.nested_mode = NestedScanMode::InString,
                b'{' | b'[' => self.nested_depth += 1,
                b'}' | b']' => {
                    self.nested_depth -= 1;
                    if self.nested_depth == 0 {
                        self.state = TopLevelJsonState::ObjAfterVal;
                    }
                }
                _ => {}
            },
        }
    }

    fn step(&mut self, b: u8) {
        let is_ws = matches!(b, b' ' | b'\t' | b'\r' | b'\n');
        match self.state {
            TopLevelJsonState::Invalid => {}
            TopLevelJsonState::Root
            | TopLevelJsonState::ObjExpectKeyOrEnd
            | TopLevelJsonState::ObjExpectKey
            | TopLevelJsonState::ObjAfterKey
            | TopLevelJsonState::ObjExpectVal
            | TopLevelJsonState::ObjAfterVal
                if is_ws => {}
            TopLevelJsonState::Root => {
                self.state = if b == b'{' {
                    TopLevelJsonState::ObjExpectKeyOrEnd
                } else {
                    TopLevelJsonState::Invalid
                };
            }
            TopLevelJsonState::ObjExpectKeyOrEnd if b == b'}' => {
                self.state = TopLevelJsonState::Done;
            }
            TopLevelJsonState::ObjExpectKeyOrEnd | TopLevelJsonState::ObjExpectKey if b == b'"' => {
                self.start_string(TopLevelJsonState::InKeyString);
            }
            TopLevelJsonState::ObjExpectKeyOrEnd | TopLevelJsonState::ObjExpectKey => {
                self.state = TopLevelJsonState::Invalid;
            }
            TopLevelJsonState::InKeyString => {
                if self.feed_string_byte(b, true) {
                    self.key_is_type = !self.buf_overflow && &self.buf[..self.buf_len] == b"type";
                    self.state = TopLevelJsonState::ObjAfterKey;
                }
            }
            TopLevelJsonState::ObjAfterKey => {
                self.state = if b == b':' {
                    TopLevelJsonState::ObjExpectVal
                } else {
                    TopLevelJsonState::Invalid
                };
            }
            TopLevelJsonState::ObjExpectVal => self.step_expect_val(b),
            TopLevelJsonState::InTopValString => {
                if self.feed_string_byte(b, self.key_is_type) {
                    if self.key_is_type {
                        self.found_top_level_checkpoint =
                            !self.buf_overflow && &self.buf[..self.buf_len] == b"CHECKPOINT";
                    }
                    self.state = TopLevelJsonState::ObjAfterVal;
                }
            }
            TopLevelJsonState::InTopPrimitive => match b {
                b',' => self.state = TopLevelJsonState::ObjExpectKey,
                b'}' => self.state = TopLevelJsonState::Done,
                _ if is_ws => self.state = TopLevelJsonState::ObjAfterVal,
                b'0'..=b'9' | b'.' | b'+' | b'-' | b'e' | b'E' | b'a'..=b'z' => {}
                _ => self.state = TopLevelJsonState::Invalid,
            },
            TopLevelJsonState::InNested => self.step_nested(b),
            TopLevelJsonState::ObjAfterVal => {
                self.state = match b {
                    b',' => TopLevelJsonState::ObjExpectKey,
                    b'}' => TopLevelJsonState::Done,
                    _ => TopLevelJsonState::Invalid,
                };
            }
            TopLevelJsonState::Done => {
                if !is_ws {
                    self.state = TopLevelJsonState::Invalid;
                }
            }
        }
    }

    fn feed(&mut self, bytes: &[u8]) {
        if self.state == TopLevelJsonState::Invalid {
            return;
        }
        for &b in bytes {
            self.step(b);
            if self.state == TopLevelJsonState::Invalid {
                break;
            }
        }
    }

    fn is_complete_json_object(&self) -> bool {
        self.state == TopLevelJsonState::Done
    }

    fn is_checkpoint(&self) -> bool {
        self.state == TopLevelJsonState::Done && self.found_top_level_checkpoint
    }
}

fn append_bounded_line(
    pending_line: &mut Vec<u8>,
    overflowed: &mut bool,
    overflow_tracker: &mut OverflowLineTracker,
    bytes: &[u8],
    cap: usize,
) {
    if *overflowed {
        overflow_tracker.feed(bytes);
        return;
    }
    if pending_line.len() + bytes.len() <= cap {
        pending_line.extend_from_slice(bytes);
    } else {
        *overflowed = true;
        overflow_tracker.reset();
        overflow_tracker.feed(pending_line);
        overflow_tracker.feed(bytes);
        pending_line.clear();
    }
}

fn scan_agy_checkpoints_from_file(
    file: &mut File,
    start_offset: u64,
    file_len: u64,
    mut count: usize,
    deadline: Instant,
) -> (u64, usize, bool) {
    const CHUNK_BYTES: usize = 64 * 1024;
    const MAX_LINE_PARSE_BYTES: usize = 256 * 1024;

    let mut chunk = vec![0u8; CHUNK_BYTES];
    let mut pending_line = Vec::with_capacity(4096);
    let mut line_overflowed = false;
    let mut overflow_tracker = OverflowLineTracker::default();
    let mut line_start_offset = start_offset;
    let mut read_cursor = start_offset;
    let mut completed = true;

    loop {
        if Instant::now() >= deadline {
            completed = false;
            break;
        }
        let n = match file.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(_) => {
                completed = false;
                break;
            }
        };
        let slice = &chunk[..n];
        let mut pos = 0usize;
        while pos < slice.len() {
            if let Some(rel_nl) = slice[pos..].iter().position(|&b| b == b'\n') {
                let seg_end = pos + rel_nl + 1;
                append_bounded_line(
                    &mut pending_line,
                    &mut line_overflowed,
                    &mut overflow_tracker,
                    &slice[pos..seg_end],
                    MAX_LINE_PARSE_BYTES,
                );
                let hit = if line_overflowed {
                    overflow_tracker.is_checkpoint()
                } else {
                    is_agy_checkpoint_json_line(&pending_line)
                };
                if hit {
                    count += 1;
                }
                pending_line.clear();
                line_overflowed = false;
                overflow_tracker.reset();
                line_start_offset = read_cursor + (seg_end as u64);
                pos = seg_end;
            } else {
                append_bounded_line(
                    &mut pending_line,
                    &mut line_overflowed,
                    &mut overflow_tracker,
                    &slice[pos..],
                    MAX_LINE_PARSE_BYTES,
                );
                pos = slice.len();
            }
        }
        read_cursor = read_cursor.saturating_add(n as u64);
    }

    let mut final_offset = line_start_offset;
    if completed && read_cursor == file_len {
        if !line_overflowed && !pending_line.is_empty() {
            let line_str = String::from_utf8_lossy(&pending_line);
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(line_str.trim()) {
                final_offset = read_cursor;
                if val.get("type").and_then(serde_json::Value::as_str) == Some("CHECKPOINT") {
                    count += 1;
                }
            }
        } else if line_overflowed && overflow_tracker.is_complete_json_object() {
            final_offset = read_cursor;
            if overflow_tracker.is_checkpoint() {
                count += 1;
            }
        }
    }

    (final_offset, count, completed)
}

/// Incrementally counts `CHECKPOINT` compaction transitions in an `agy` `transcript.jsonl`
/// using bounded 64 KiB chunk reads (`ADR-0009`, `O-M6`, `A-H6`, `Astra R7-M4`, `Astra R9-M1`).
///
/// Checks `deadline` on every 64 KiB chunk so even a single multi-megabyte line without newlines
/// returns `completed = false` promptly within the 150 ms hook budget without losing scan position.
pub fn count_agy_checkpoints_incremental_bounded(
    transcript_path: &Path,
    prev_offset: u64,
    prev_inode: u64,
    prev_count: usize,
    deadline: Instant,
) -> AgyCheckpointScanResult {
    let mut file = match File::open(transcript_path) {
        Ok(f) => f,
        Err(err) => {
            return AgyCheckpointScanResult {
                next_offset: prev_offset,
                inode: prev_inode,
                count: prev_count,
                completed: err.kind() == std::io::ErrorKind::NotFound,
            };
        }
    };
    let Ok(meta) = file.metadata() else {
        return AgyCheckpointScanResult {
            next_offset: prev_offset,
            inode: prev_inode,
            count: prev_count,
            completed: false,
        };
    };
    let file_len = meta.len();
    #[cfg(unix)]
    let cur_inode = meta.ino();
    #[cfg(not(unix))]
    let cur_inode = 0u64;

    let (start_offset, start_count) =
        if (prev_inode != 0 && cur_inode != prev_inode) || file_len < prev_offset {
            (0u64, 0usize)
        } else {
            (prev_offset, prev_count)
        };
    if start_offset >= file_len {
        return AgyCheckpointScanResult {
            next_offset: file_len,
            inode: cur_inode,
            count: start_count,
            completed: true,
        };
    }
    if file.seek(SeekFrom::Start(start_offset)).is_err() {
        return AgyCheckpointScanResult {
            next_offset: prev_offset,
            inode: prev_inode,
            count: prev_count,
            completed: false,
        };
    }

    let (next_offset, count, completed) =
        scan_agy_checkpoints_from_file(&mut file, start_offset, file_len, start_count, deadline);
    AgyCheckpointScanResult {
        next_offset,
        inode: cur_inode,
        count,
        completed,
    }
}

/// Tuple wrapper retained for existing callers/tests.
pub fn count_agy_checkpoints_incremental(
    transcript_path: &Path,
    prev_offset: u64,
    prev_inode: u64,
    prev_count: usize,
    deadline: Instant,
) -> (u64, u64, usize) {
    let res = count_agy_checkpoints_incremental_bounded(
        transcript_path,
        prev_offset,
        prev_inode,
        prev_count,
        deadline,
    );
    (res.next_offset, res.inode, res.count)
}

/// Counts all `CHECKPOINT` entries from byte 0 (convenience wrapper for unit tests).
pub fn count_agy_checkpoints(transcript_path: &Path) -> usize {
    let (_, _, count) = count_agy_checkpoints_incremental(
        transcript_path,
        0,
        0,
        0,
        Instant::now() + Duration::from_secs(5),
    );
    count
}

/// Reads the trailing window of a file safely as UTF-8 bytes (`O-L4`: NEVER seeks mid-UTF-8
/// character into `read_to_string`, skipping any split leading line cleanly!).
fn read_tail_lines_lossy(path: &Path, max_tail_bytes: u64) -> Option<String> {
    let mut file = File::open(path).ok()?;
    let len = file.metadata().ok()?.len();
    let truncated = len > max_tail_bytes;
    if truncated {
        file.seek(SeekFrom::Start(len - max_tail_bytes)).ok()?;
    }
    let mut bytes = Vec::with_capacity(usize::try_from(len.min(max_tail_bytes)).unwrap_or(65536));
    file.read_to_end(&mut bytes).ok()?;
    let slice = if truncated {
        if let Some(pos) = bytes.iter().position(|&b| b == b'\n') {
            &bytes[pos + 1..]
        } else {
            &bytes[..]
        }
    } else {
        &bytes[..]
    };
    Some(String::from_utf8_lossy(slice).into_owned())
}

/// Latest input step (`USER_INPUT` or `SYSTEM_MESSAGE`) observed in `agy`'s `transcript.jsonl`
/// so `PreInvocation` can distinguish a fresh user `/callyard <args>` command from an `agentapi`
/// `SYSTEM_MESSAGE` wake-up turn where `agy` still echoes the prior `lastUserInput` (`O-H3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgyTranscriptInputStep {
    pub step_type: String,
    pub step_index: i64,
    pub content: String,
}

pub fn latest_agy_transcript_input_step(transcript_path: &Path) -> Option<AgyTranscriptInputStep> {
    let text = read_tail_lines_lossy(transcript_path, MAX_STOP_TAIL_BYTES)?;
    let mut latest: Option<AgyTranscriptInputStep> = None;
    for raw_line in text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty()
            || (!trimmed.contains("USER_INPUT") && !trimmed.contains("SYSTEM_MESSAGE"))
        {
            continue;
        }
        let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
            continue;
        };
        let Some(ty) = val.get("type").and_then(serde_json::Value::as_str) else {
            continue;
        };
        if ty != "USER_INPUT" && ty != "SYSTEM_MESSAGE" {
            continue;
        }
        let step_index = val
            .get("step_index")
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(-1);
        let content = match val.get("content") {
            Some(serde_json::Value::String(s)) => s.clone(),
            Some(serde_json::Value::Object(map)) => map
                .get("text")
                .or_else(|| map.get("message"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_string(),
            _ => String::new(),
        };
        latest = Some(AgyTranscriptInputStep {
            step_type: ty.to_string(),
            step_index,
            content,
        });
    }
    latest
}

/// Unwraps Antigravity CLI's `<SYSTEM_MESSAGE>\n[Message] ... content=<payload>\n</SYSTEM_MESSAGE>`
/// framing (for `agentapi send-message`) OR bare `<SYSTEM_MESSAGE>\n<payload>\n</SYSTEM_MESSAGE>`
/// framing (for `PreInvocation` `injectSteps` `SYSTEM_SDK` steps) so `extract_incoming_envelope_sha256`
/// receives the exact delivered envelope (`O-H4`, `Astra H3`, `Astra H4`, `Opus #1`).
///
/// Crucially, `content=` metadata parsing is ONLY applied when the `[Message]` wrapper header is
/// actually present in framing position (first line inside `<SYSTEM_MESSAGE>` or at start of
/// `raw`) so mail bodies containing literal `content=...` (e.g., HTML `<meta content="...">`)
/// NEVER lose their envelope header!
pub fn unwrap_agy_system_message_content(raw: &str) -> &str {
    let body = if let Some(pos) = raw.find("<SYSTEM_MESSAGE>\n") {
        let after = &raw[pos + "<SYSTEM_MESSAGE>\n".len()..];
        if let Some(end) = after.rfind("\n</SYSTEM_MESSAGE>") {
            &after[..end]
        } else if let Some(end) = after.rfind("</SYSTEM_MESSAGE>") {
            after[..end].trim_end_matches(['\r', '\n'])
        } else {
            after
        }
    } else if let Some(pos) = raw.find("<SYSTEM_MESSAGE>") {
        let after = raw[pos + "<SYSTEM_MESSAGE>".len()..].trim_start_matches(['\r', '\n']);
        if let Some(end) = after.rfind("</SYSTEM_MESSAGE>") {
            after[..end].trim_end_matches(['\r', '\n'])
        } else {
            after
        }
    } else {
        raw
    };

    // Only strip `[Message] ... content=` when `[Message]` is in framing position (start of body)
    // and `content=` appears on that exact `[Message]` metadata header line!
    if body.starts_with("[Message]") {
        let first_line_end = body.find('\n').unwrap_or(body.len());
        if let Some(pos) = body[..first_line_end].find("content=") {
            return &body[pos + "content=".len()..];
        }
    }
    // Strip Antigravity CLI's exact framing-position `PreInvocation` `injectSteps` header line
    // (`"The following system message was injected by a PreInvocation hook:\n"`), verified live
    // against `agy 1.6.4` (`SYSTEM_SDK` step).
    if let Some(rest) = body
        .strip_prefix("The following system message was injected by a PreInvocation hook:\r\n")
        .or_else(|| {
            body.strip_prefix(
                "The following system message was injected by a PreInvocation hook:\n",
            )
        })
    {
        return rest;
    }
    body
}

/// Scans the trailing window of an `agy` `transcript.jsonl` on `Stop` for the latest native
/// live-push `SYSTEM_MESSAGE` (`source` in `SYSTEM` / `AGENT`, explicitly EXCLUDING `SYSTEM_SDK`
/// and `[Callyard next-turn fallback ...]` steps so fallback reconciliation can NEVER bypass
/// strict originating-turn validation in `transcript_contains_agy_fallback_envelope_bounded`,
/// `ADR-0009`, `Astra R5-H1`).
///
/// Scanning multiple recent `SYSTEM_MESSAGE` entries ensures a back-to-back peer mail arriving
/// close to a turn boundary is still correlated on the next `Stop` hook rather than shadowed
/// by a newer message.
pub fn extract_agy_stop_incoming_envelopes(
    transcript_path: &Path,
    max_items: usize,
) -> Vec<(String, String)> {
    let Some(buf) = read_tail_lines_lossy(transcript_path, MAX_STOP_TAIL_BYTES) else {
        return Vec::new();
    };
    let mut found: Vec<(String, String)> = Vec::new();
    for raw_line in buf.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || !trimmed.contains("SYSTEM_MESSAGE") {
            continue;
        }
        let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
            continue;
        };
        if val.get("type").and_then(serde_json::Value::as_str) != Some("SYSTEM_MESSAGE") {
            continue;
        }
        let source = val
            .get("source")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        // Strictly live `agentapi` push sources (`SYSTEM` / `AGENT`) ONLY — NEVER `SYSTEM_SDK`
        // fallback injections (which must pass strict originating-turn `step_index` + fallback
        // prefix validation, `Astra R5-H1`)!
        if !source.eq_ignore_ascii_case("SYSTEM") && !source.eq_ignore_ascii_case("AGENT") {
            continue;
        }
        let content_str = match val.get("content") {
            Some(serde_json::Value::String(s)) => s.clone(),
            Some(serde_json::Value::Object(map)) => map
                .get("text")
                .or_else(|| map.get("message"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_string(),
            _ => continue,
        };
        let unwrapped = unwrap_agy_system_message_content(&content_str);
        if unwrapped
            .to_ascii_lowercase()
            .starts_with("[callyard next-turn fallback")
        {
            continue;
        }
        if let Some(pair) = extract_incoming_envelope_sha256(unwrapped) {
            found.push(pair);
        }
    }
    let mut deduped: Vec<(String, String)> = Vec::new();
    for (sid, sha) in found.into_iter().rev() {
        if !deduped.iter().any(|(existing, _)| existing == &sid) {
            deduped.push((sid, sha));
            if deduped.len() >= max_items {
                break;
            }
        }
    }
    deduped
}

/// Outcome of a bounded, resumable `agy` fallback transcript scan (`Astra R5-H2`, `Opus L4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgyFallbackScanResult {
    /// Positive originating-turn fallback match found; `next_offset` is the current file offset.
    Found { next_offset: u64 },
    /// Reached EOF without finding the fallback envelope.
    NotFound { next_offset: u64 },
    /// Hook deadline reached before EOF; caller MUST advance `scan_offset = next_offset` and
    /// preserve pending fallback markers for resumption on the next hook call (never clearing
    /// pending evidence on timeout!).
    DeadlineExceeded { next_offset: u64 },
}

/// Checks a single bounded JSONL line for the originating turn's `SYSTEM_MESSAGE` next-turn
/// fallback envelope (`expected_short_id` + exact `expected_envelope_sha256` at `step_index >= min_step_index`).
fn agy_line_matches_fallback_envelope(
    raw_line: &[u8],
    clean_short: &str,
    clean_sha: &str,
    min_step_index: Option<i64>,
) -> bool {
    if !raw_line.windows(14).any(|w| w == b"SYSTEM_MESSAGE") {
        return false;
    }
    let line_cow = String::from_utf8_lossy(raw_line);
    let trimmed = line_cow.trim();
    if trimmed.is_empty() {
        return false;
    }
    let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
        return false;
    };
    if val.get("type").and_then(serde_json::Value::as_str) != Some("SYSTEM_MESSAGE") {
        return false;
    }
    if let Some(min_idx) = min_step_index {
        let Some(step_idx) = val.get("step_index").and_then(serde_json::Value::as_i64) else {
            return false;
        };
        if step_idx < min_idx {
            return false;
        }
    }
    let source = val
        .get("source")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    if !source.eq_ignore_ascii_case("SYSTEM_SDK")
        && !source.eq_ignore_ascii_case("SYSTEM")
        && !source.eq_ignore_ascii_case("AGENT")
    {
        return false;
    }
    let content_str = match val.get("content") {
        Some(serde_json::Value::String(s)) => s.clone(),
        Some(serde_json::Value::Object(map)) => map
            .get("text")
            .or_else(|| map.get("message"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_string(),
        _ => return false,
    };
    let unwrapped = unwrap_agy_system_message_content(&content_str);
    // Require explicit positive fallback framing (`[Callyard next-turn fallback ...]`) before
    // stripping the attribution header line and verifying exact cryptographic SHA-256 (`Astra H4`).
    if !unwrapped
        .to_ascii_lowercase()
        .starts_with("[callyard next-turn fallback")
    {
        return false;
    }
    let Some((_, inner)) = unwrapped.split_once('\n') else {
        return false;
    };
    extract_incoming_envelope_sha256(inner).is_some_and(|(sid, sha)| {
        sid.eq_ignore_ascii_case(clean_short) && sha.eq_ignore_ascii_case(clean_sha)
    })
}

fn append_fallback_line_bytes(
    pending_line: &mut Vec<u8>,
    overflowed: &mut bool,
    bytes: &[u8],
    cap: usize,
) {
    if *overflowed {
        return;
    }
    if pending_line.len() + bytes.len() <= cap {
        pending_line.extend_from_slice(bytes);
    } else {
        *overflowed = true;
        pending_line.clear();
    }
}

/// Deadline-aware, offset-resumable, UTF-8-resilient scan checking whether the originating turn's
/// `agy` `transcript.jsonl` actually contains the injected next-turn fallback `SYSTEM_MESSAGE`
/// envelope (`expected_short_id` + exact cryptographic `expected_envelope_sha256`) at or after
/// `min_step_index` (`Astra H3`, `Astra H4`, `Astra R5-H2`, `Astra R8-M2`, `Opus #1`, `Opus L4`).
///
/// Streams via bounded 64 KiB `file.read` chunks (checking `deadline` before every chunk so even a
/// multi-megabyte newline-free line never breaches the 150 ms hook budget) and requires positive
/// `[Callyard next-turn fallback ...]` framing, whitelisted `source`, `step_index >= min_step_index`,
/// and exact `(short_id, envelope_sha256)`.
pub fn transcript_contains_agy_fallback_envelope_bounded(
    transcript_path: &Path,
    expected_short_id: &str,
    expected_envelope_sha256: &str,
    min_step_index: Option<i64>,
    start_byte_offset: u64,
    deadline: Instant,
) -> AgyFallbackScanResult {
    const CHUNK_BYTES: usize = 64 * 1024;
    const MAX_FALLBACK_LINE_BYTES: usize = 512 * 1024;

    let clean_short = expected_short_id.trim().trim_start_matches('#');
    let clean_sha = expected_envelope_sha256.trim();
    if clean_short.is_empty()
        || clean_sha.len() != 64
        || !clean_sha.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return AgyFallbackScanResult::NotFound {
            next_offset: start_byte_offset,
        };
    }
    let Ok(mut file) = File::open(transcript_path) else {
        return AgyFallbackScanResult::NotFound { next_offset: 0 };
    };
    let file_len = file.metadata().map_or(0, |m| m.len());
    let mut line_start_offset = if start_byte_offset <= file_len {
        start_byte_offset
    } else {
        0
    };
    if line_start_offset > 0 && file.seek(SeekFrom::Start(line_start_offset)).is_err() {
        line_start_offset = 0;
        let _ = file.seek(SeekFrom::Start(0));
    }

    let mut chunk = vec![0u8; CHUNK_BYTES];
    let mut pending_line = Vec::with_capacity(4096);
    let mut line_overflowed = false;
    let mut read_cursor = line_start_offset;

    loop {
        if Instant::now() >= deadline {
            return AgyFallbackScanResult::DeadlineExceeded {
                next_offset: line_start_offset,
            };
        }
        let n = match file.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(_) => {
                return AgyFallbackScanResult::NotFound {
                    next_offset: line_start_offset,
                };
            }
        };
        let slice = &chunk[..n];
        let mut pos = 0usize;
        while pos < slice.len() {
            if let Some(rel_nl) = slice[pos..].iter().position(|&b| b == b'\n') {
                let seg_end = pos + rel_nl + 1;
                append_fallback_line_bytes(
                    &mut pending_line,
                    &mut line_overflowed,
                    &slice[pos..seg_end],
                    MAX_FALLBACK_LINE_BYTES,
                );
                let next_line_off = read_cursor + (seg_end as u64);
                if !line_overflowed
                    && agy_line_matches_fallback_envelope(
                        &pending_line,
                        clean_short,
                        clean_sha,
                        min_step_index,
                    )
                {
                    return AgyFallbackScanResult::Found {
                        next_offset: next_line_off,
                    };
                }
                pending_line.clear();
                line_overflowed = false;
                line_start_offset = next_line_off;
                pos = seg_end;
            } else {
                append_fallback_line_bytes(
                    &mut pending_line,
                    &mut line_overflowed,
                    &slice[pos..],
                    MAX_FALLBACK_LINE_BYTES,
                );
                pos = slice.len();
            }
        }
        read_cursor = read_cursor.saturating_add(n as u64);
    }

    if !line_overflowed
        && !pending_line.is_empty()
        && read_cursor == file_len
        && agy_line_matches_fallback_envelope(&pending_line, clean_short, clean_sha, min_step_index)
    {
        return AgyFallbackScanResult::Found {
            next_offset: read_cursor,
        };
    }

    AgyFallbackScanResult::NotFound {
        next_offset: line_start_offset,
    }
}

/// Convenience wrapper for callers/tests without an explicit byte offset or tight hook deadline.
pub fn transcript_contains_agy_fallback_envelope(
    transcript_path: &Path,
    expected_short_id: &str,
    expected_envelope_sha256: &str,
    min_step_index: Option<i64>,
) -> bool {
    matches!(
        transcript_contains_agy_fallback_envelope_bounded(
            transcript_path,
            expected_short_id,
            expected_envelope_sha256,
            min_step_index,
            0,
            Instant::now() + Duration::from_secs(5),
        ),
        AgyFallbackScanResult::Found { .. }
    )
}

/// Extracts the single newest incoming Callyard envelope from a trailing `SYSTEM_MESSAGE` step.
///
/// Explicitly ignores `USER_INPUT` steps so user-typed look-alikes are NEVER misclassified as
/// native incoming peer mail (`ADR-0009`).
pub fn extract_agy_stop_incoming_envelope(transcript_path: &Path) -> Option<(String, String)> {
    extract_agy_stop_incoming_envelopes(transcript_path, 1)
        .into_iter()
        .next()
}

fn is_disallowed_temp_path(p: &Path) -> bool {
    let s = p.to_string_lossy();
    s.starts_with("/tmp/")
        || s.starts_with("/private/tmp/")
        || s.starts_with("/var/tmp/")
        || s.starts_with("/private/var/tmp/")
        || s.starts_with("/var/folders/")
        || s.starts_with("/private/var/folders/")
}

fn is_trusted_installed_executable(candidate: &Path) -> bool {
    if !candidate.is_file() || is_disallowed_temp_path(candidate) {
        return false;
    }
    let Ok(canon) = std::fs::canonicalize(candidate) else {
        return false;
    };
    if !canon.is_file() || is_disallowed_temp_path(&canon) {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let Ok(meta) = std::fs::metadata(&canon) else {
            return false;
        };
        // Reject world-writable executables (`0o002`).
        if meta.permissions().mode() & 0o002 != 0 {
            return false;
        }
    }
    true
}

/// Resolves the trusted local `agentapi` command (`(executable, prefix_args)`) strictly from
/// installed non-temp locations (`~/.gemini/antigravity-cli/bin/agentapi`, `~/.local/bin/agy`,
/// `/opt/homebrew/bin/agy`, `/usr/local/bin/agy`, or non-temp `PATH`) — NEVER trusting caller-supplied
/// `endpoint_meta["agentapi_bin"]` or untrusted `AGENTAPI_BIN` env vars (`O-M4`)!
pub fn resolve_agentapi_command() -> Option<(PathBuf, Vec<String>)> {
    if let Ok(home) = std::env::var("HOME") {
        let home_path = PathBuf::from(home);
        let default_agentapi = home_path
            .join(".gemini")
            .join("antigravity-cli")
            .join("bin")
            .join("agentapi");
        if is_trusted_installed_executable(&default_agentapi) {
            return Some((default_agentapi, Vec::new()));
        }
        let default_agy = home_path.join(".local").join("bin").join("agy");
        if is_trusted_installed_executable(&default_agy) {
            return Some((default_agy, vec!["agentapi".to_string()]));
        }
    }
    for fixed_agy in ["/opt/homebrew/bin/agy", "/usr/local/bin/agy"] {
        let p = PathBuf::from(fixed_agy);
        if is_trusted_installed_executable(&p) {
            return Some((p, vec!["agentapi".to_string()]));
        }
    }
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            if is_disallowed_temp_path(&dir) {
                continue;
            }
            let cand_api = dir.join("agentapi");
            if is_trusted_installed_executable(&cand_api) {
                return Some((cand_api, Vec::new()));
            }
            let cand_agy = dir.join("agy");
            if is_trusted_installed_executable(&cand_agy) {
                return Some((cand_agy, vec!["agentapi".to_string()]));
            }
        }
    }
    None
}

/// Builds the exact `agentapi send-message` argument vector (STRICTLY omitting `--as-user` per `ADR-0006`).
pub fn build_agentapi_send_args(
    recipient_cid: &str,
    short_id: &str,
    rendered_text: &str,
) -> Vec<String> {
    let title = format!("Callyard mail #{short_id}");
    vec![
        "send-message".to_string(),
        format!("--title={title}"),
        recipient_cid.to_string(),
        rendered_text.to_string(),
    ]
}

/// Structured outcome of executing `agentapi send-message` with concurrent pipe draining and a
/// strict bounded deadline (`O-M1`, `O-M7`, `A-H2`, `A-M8`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentApiRunOutcome {
    Accepted,
    /// Strictly pre-enqueue failure BEFORE the LS RPC boundary could have accepted the message.
    RejectedBeforeEnqueue(String),
    /// Post-spawn timeout, wait error, or ambiguous RPC error (`ADR-0004`: MUST stay `Unknown`,
    /// NEVER auto-replayed!).
    Uncertain(String),
}

/// Drains `reader` completely to EOF while retaining at most `cap` bytes for diagnostics,
/// returning `(retained_text, complete)` where `complete` is `false` if output exceeded `cap`
/// OR if a read error occurred (`Astra H4`, `Astra M5`).
fn drain_pipe_bounded_retain<R: Read>(mut reader: R, cap: usize) -> (String, bool) {
    let mut retained = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut complete = true;
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Err(_) => {
                complete = false;
                break;
            }
            Ok(n) => {
                if retained.len() < cap {
                    let take = (cap - retained.len()).min(n);
                    retained.extend_from_slice(&chunk[..take]);
                    if take < n {
                        complete = false;
                    }
                } else {
                    complete = false;
                }
            }
        }
    }
    (String::from_utf8_lossy(&retained).into_owned(), complete)
}

/// Executes `agentapi send-message` (NEVER `--as-user`) with concurrent stdout/stderr draining
/// (preventing pipe buffer deadlocks, `A-M8`, `Astra M5`), a strict wall-clock `timeout` (`O-M7`),
/// and conservative `ADR-0004` / `ADR-0006` outcome classification (`O-M1`, `A-H2`, `Astra H3`,
/// `Astra H4`, `Astra M3`): exit-0 returns `Accepted` per `ADR-0006`, while any non-zero exit
/// with truncated/incomplete diagnostics, `"unavailable"`, or ambiguous post-spawn error stays
/// `Uncertain` (never misclassified as pre-enqueue `RejectedBeforeEnqueue`).
#[allow(clippy::too_many_lines)]
pub fn run_agentapi_send_bounded(
    bin: &Path,
    prefix_args: &[String],
    send_args: &[String],
    ls_addr: &str,
    csrf: &str,
    timeout: Duration,
    on_handoff_initiated: Box<dyn FnOnce() + Send>,
) -> AgentApiRunOutcome {
    debug_assert!(!send_args.iter().any(|a| a == "--as-user"));
    let mut cmd = Command::new(bin);
    cmd.args(prefix_args)
        .args(send_args)
        .env("ANTIGRAVITY_LS_ADDRESS", ls_addr)
        .env("ANTIGRAVITY_CSRF_TOKEN", csrf)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) => {
            on_handoff_initiated();
            return AgentApiRunOutcome::RejectedBeforeEnqueue(format!(
                "failed spawning agentapi before enqueue: {err}"
            ));
        }
    };

    // Release dispatch barrier immediately after initiating native handoff (`ADR-0004`).
    on_handoff_initiated();

    // Drain BOTH stdout and stderr ALL THE WAY TO EOF on reader threads (retaining at most
    // 64 KiB for diagnostics so a chatty producer NEVER hits SIGPIPE/EPIPE after 64 KiB, `Astra M5`),
    // while explicitly tracking completeness so truncated/timed-out output NEVER gets misclassified
    // as pre-connect (`Astra H4`)!
    let (out_tx, out_rx) = std::sync::mpsc::channel();
    let (err_tx, err_rx) = std::sync::mpsc::channel();
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    std::thread::spawn(move || {
        let res = stdout_pipe.map_or_else(
            || (String::new(), true),
            |r| drain_pipe_bounded_retain(r, 64 * 1024),
        );
        let _ = out_tx.send(res);
    });
    std::thread::spawn(move || {
        let res = stderr_pipe.map_or_else(
            || (String::new(), true),
            |r| drain_pipe_bounded_retain(r, 64 * 1024),
        );
        let _ = err_tx.send(res);
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Ok(st),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break Err("agy agentapi send-message timed out after spawn".to_string());
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                break Err(format!(
                    "agy agentapi wait error after spawn (outcome uncertain): {err}"
                ));
            }
        }
    };

    let rem = deadline.saturating_duration_since(Instant::now());
    let (stdout_text, stdout_complete) = out_rx
        .recv_timeout(rem)
        .unwrap_or_else(|_| (String::new(), false));
    let rem2 = deadline.saturating_duration_since(Instant::now());
    let (stderr_text, stderr_complete) = err_rx
        .recv_timeout(rem2)
        .unwrap_or_else(|_| (String::new(), false));
    let diagnostics_complete = stdout_complete && stderr_complete;
    let err_trimmed = stderr_text.trim();
    let out_trimmed = stdout_text.trim();

    let status = match status {
        Ok(st) => st,
        Err(reason) => return AgentApiRunOutcome::Uncertain(reason),
    };

    if status.success() {
        return AgentApiRunOutcome::Accepted;
    }

    // Strictly classify ONLY unmistakable local pre-connect/dial refusals with COMPLETE
    // (untruncated, non-timed-out) diagnostics, EMPTY stdout, and ZERO post-connect/RPC/composite
    // markers as pre-enqueue (`O-M1`, `A-H2`, `Astra H3`, `Astra H4`).
    let lower = err_trimmed.to_ascii_lowercase();
    let has_post_connect_marker = !diagnostics_complete
        || lower.contains("rpc error")
        || lower.contains("code =")
        || lower.contains("unavailable")
        || lower.contains("deadline")
        || lower.contains("context canceled")
        || lower.contains("eof")
        || lower.contains("http/")
        || lower.contains("status ")
        || lower.contains("sendmessage")
        || !out_trimmed.is_empty();
    let confirmed_pre_connect_err = !has_post_connect_marker
        && (lower.contains("connect: connection refused")
            || lower.contains("dial tcp") && lower.contains("connection refused")
            || lower.contains("missing antigravity_ls_address")
            || lower.contains("missing antigravity_csrf_token"));

    if confirmed_pre_connect_err {
        AgentApiRunOutcome::RejectedBeforeEnqueue(format!(
            "agy live push rejected before connect: {err_trimmed}"
        ))
    } else {
        AgentApiRunOutcome::Uncertain(format!(
            "agy agentapi send-message exited {} ({}{err_trimmed})",
            status.code().unwrap_or(-1),
            if diagnostics_complete {
                ""
            } else {
                "[diagnostics truncated/incomplete] "
            }
        ))
    }
}

/// Resolves an active LS-level `agy` sidecar bridge stream key for a given `conversation_id` or
/// `attachment_id`, returning `Some(hub_key)` when a live authenticated sidecar is connected (`Astra B2`).
pub type SidecarBridgeResolver = Arc<dyn Fn(&str, &str) -> Option<String> + Send + Sync>;

/// Process-liveness predicate for pruning expired RAM-only `AgyCredentialVault` entries (`Opus M2`).
pub type AgyPidAliveCheck = Arc<dyn Fn(u32) -> bool + Send + Sync>;

/// Production `agy` [`HarnessDeliverer`] implementing `ADR-0006` + `ADR-0009` + `M5-01`:
/// 1. If a live `callyard-bridge` sidecar is connected on `plugin.sock` for this `agy` root,
///    routes through `sidecar_hub` (producing `native_corr_id: "agy-sc-<attempt_id>"`).
/// 2. Otherwise reads RAM-only `(ANTIGRAVITY_LS_ADDRESS, ANTIGRAVITY_CSRF_TOKEN)` from
///    [`AgyCredentialVault`] (NEVER SQLite `callyard.db`, `O-M5`, pruned on dead PID `Opus M2`)
///    and invokes trusted local `agentapi send-message --title=... <cid> <text>` (producing
///    `native_corr_id: "agy-direct-<attempt_id>"`, strictly omitting `--as-user`).
/// 3. If live push cannot deliver safely before connect, returns `RetryableError` (keeping the
///    live push failure visible for durable single-envelope `PreInvocation` next-turn fallback!);
///    ambiguous post-spawn failures return `Uncertain` (`O-M1`, `A-H2`, `Astra H3`).
pub struct AgyDeliverer {
    sidecar_hub: Option<Arc<dyn HarnessDeliverer>>,
    sidecar_bridge_resolver: Option<SidecarBridgeResolver>,
    creds: AgyCredentialVault,
    pid_alive_check: Option<AgyPidAliveCheck>,
    timeout: Duration,
    #[cfg(test)]
    test_agentapi_override: Option<(PathBuf, Vec<String>)>,
}

impl Default for AgyDeliverer {
    fn default() -> Self {
        Self {
            sidecar_hub: None,
            sidecar_bridge_resolver: None,
            creds: AgyCredentialVault::new(),
            pid_alive_check: None,
            timeout: DEFAULT_AGY_PUSH_TIMEOUT,
            #[cfg(test)]
            test_agentapi_override: None,
        }
    }
}

impl AgyDeliverer {
    pub fn with_sidecar_and_vault(
        sidecar_hub: Arc<dyn HarnessDeliverer>,
        sidecar_bridge_resolver: SidecarBridgeResolver,
        creds: AgyCredentialVault,
        pid_alive_check: AgyPidAliveCheck,
    ) -> Self {
        Self {
            sidecar_hub: Some(sidecar_hub),
            sidecar_bridge_resolver: Some(sidecar_bridge_resolver),
            creds,
            pid_alive_check: Some(pid_alive_check),
            timeout: DEFAULT_AGY_PUSH_TIMEOUT,
            #[cfg(test)]
            test_agentapi_override: None,
        }
    }

    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    #[cfg(test)]
    #[must_use]
    pub fn with_test_agentapi(mut self, bin: PathBuf, prefix_args: Vec<String>) -> Self {
        self.test_agentapi_override = Some((bin, prefix_args));
        self
    }

    fn deliver_via_agentapi(
        &self,
        dispatch: &DeliveryDispatch,
        on_handoff_initiated: Box<dyn FnOnce() + Send>,
    ) -> DeliveryAttemptOutcome {
        #[cfg(test)]
        let resolved = self
            .test_agentapi_override
            .clone()
            .or_else(resolve_agentapi_command);
        #[cfg(not(test))]
        let resolved = resolve_agentapi_command();

        let Some((agentapi_bin, prefix_args)) = resolved else {
            on_handoff_initiated();
            return DeliveryAttemptOutcome::RetryableError {
                reason: "agy live push failed: trusted agentapi/agy binary not found".to_string(),
                retry_after_secs: 5,
            };
        };
        let cred_pair = match &self.pid_alive_check {
            Some(check) => self
                .creds
                .get_if_alive(&dispatch.conversation_id, |pid| check(pid)),
            None => self.creds.get(&dispatch.conversation_id),
        };
        let Some((ls_addr, csrf)) = cred_pair else {
            on_handoff_initiated();
            return DeliveryAttemptOutcome::RetryableError {
                reason: "agy live push failed: no live sidecar or in-memory ANTIGRAVITY_LS_ADDRESS/CSRF session credentials available (available for PreInvocation next-turn fallback)".to_string(),
                retry_after_secs: 5,
            };
        };

        let send_args = build_agentapi_send_args(
            &dispatch.native_session_id,
            &dispatch.short_id,
            &dispatch.rendered_text,
        );
        match run_agentapi_send_bounded(
            &agentapi_bin,
            &prefix_args,
            &send_args,
            &ls_addr,
            &csrf,
            self.timeout,
            on_handoff_initiated,
        ) {
            AgentApiRunOutcome::Accepted => DeliveryAttemptOutcome::Accepted {
                native_corr_id: Some(format!("agy-direct-{}", dispatch.attempt_id)),
                // Post-compaction guidance in `agy` is injected on `PreInvocation(0)` and acked
                // strictly after `Stop` (`ADR-0009`), so do NOT mark guidance delivered on push!
                guidance_delivered: false,
            },
            AgentApiRunOutcome::RejectedBeforeEnqueue(reason) => {
                DeliveryAttemptOutcome::RetryableError {
                    reason,
                    retry_after_secs: 5,
                }
            }
            AgentApiRunOutcome::Uncertain(reason) => DeliveryAttemptOutcome::Uncertain { reason },
        }
    }
}

impl HarnessDeliverer for AgyDeliverer {
    fn deliver(&self, dispatch: &DeliveryDispatch) -> DeliveryAttemptOutcome {
        self.deliver_with_handoff(dispatch, Box::new(|| {}))
    }

    fn deliver_with_handoff(
        &self,
        dispatch: &DeliveryDispatch,
        on_handoff_initiated: Box<dyn FnOnce() + Send>,
    ) -> DeliveryAttemptOutcome {
        if let (Some(hub), Some(resolver)) = (&self.sidecar_hub, &self.sidecar_bridge_resolver)
            && let Some(bridge_key) = resolver(&dispatch.conversation_id, &dispatch.attachment_id)
        {
            let mut routed = dispatch.clone();
            routed.attachment_id = bridge_key;
            return hub.deliver_with_handoff(&routed, on_handoff_initiated);
        }
        self.deliver_via_agentapi(dispatch, on_handoff_initiated)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use callyard_protocol::MessageType;
    use std::io::Write;
    use tempfile::tempdir;

    #[test]
    fn agy_positive_root_vs_subagent_discrimination_and_pretool_deny() {
        let root_payload = AgyHookInput {
            conversation_id: Some("11111111-1111-1111-1111-111111111111".to_string()),
            root_conversation_id: Some("11111111-1111-1111-1111-111111111111".to_string()),
            tool_call: Some(AgyToolCall {
                id: Some("tc-root-1".to_string()),
                name: Some("run_command".to_string()),
                args: Some(serde_json::json!({ "CommandLine": "callyard send @codex 'hello'" })),
            }),
            ..AgyHookInput::default()
        };
        assert!(!root_payload.is_subagent(None));
        assert!(matches!(
            classify_agy_pre_tool_use(&root_payload, None, None),
            AgyPreToolDecision::AuthorizeRootCall { .. }
        ));

        // Subagent has conversationId != rootConversationId -> MUST deny BOTH join and send!
        let child_payload = AgyHookInput {
            conversation_id: Some("22222222-2222-2222-2222-222222222222".to_string()),
            root_conversation_id: Some("11111111-1111-1111-1111-111111111111".to_string()),
            tool_call: Some(AgyToolCall {
                id: Some("tc-child-1".to_string()),
                name: Some("run_command".to_string()),
                args: Some(serde_json::json!({ "CommandLine": "callyard joinas child -- 'bad'" })),
            }),
            ..AgyHookInput::default()
        };
        assert!(child_payload.is_subagent(None));
        assert!(matches!(
            classify_agy_pre_tool_use(&child_payload, None, None),
            AgyPreToolDecision::Deny { .. }
        ));

        // Subagent detected via ANTIGRAVITY_SOURCE_METADATA even if hook omits rootConversationId!
        let meta_child = r#"{"conversationId":"22222222-2222-2222-2222-222222222222","rootConversationId":"11111111-1111-1111-1111-111111111111","tool":{"toolCall":{"id":"tc-meta-9"}}}"#;
        let payload_no_root = AgyHookInput {
            conversation_id: Some("22222222-2222-2222-2222-222222222222".to_string()),
            tool_call: Some(AgyToolCall {
                id: None,
                name: Some("run_command".to_string()),
                args: Some(serde_json::json!({ "CommandLine": "callyard send @codex hi" })),
            }),
            ..AgyHookInput::default()
        };
        assert!(payload_no_root.is_subagent(Some(meta_child)));
        assert_eq!(
            payload_no_root.resolved_tool_call_id(Some(meta_child)),
            Some("tc-meta-9".to_string())
        );
        assert!(matches!(
            classify_agy_pre_tool_use(&payload_no_root, None, Some(meta_child)),
            AgyPreToolDecision::Deny { .. }
        ));

        // Missing rootConversationId fails CLOSED (`O-M3`)!
        let missing_root_payload = AgyHookInput {
            conversation_id: Some("11111111-1111-1111-1111-111111111111".to_string()),
            root_conversation_id: None,
            tool_call: Some(AgyToolCall {
                id: Some("tc-missing-root".to_string()),
                name: Some("run_command".to_string()),
                args: Some(serde_json::json!({ "CommandLine": "callyard list" })),
            }),
            ..AgyHookInput::default()
        };
        assert!(missing_root_payload.is_subagent(None));
        assert!(matches!(
            classify_agy_pre_tool_use(&missing_root_payload, None, None),
            AgyPreToolDecision::Deny { .. }
        ));

        // Env-prefixed / compound smuggled `callyard hook agy sidecar` MUST be DENIED (not Ignored, `O-H1`)!
        let smuggled_sidecar = AgyHookInput {
            conversation_id: Some("11111111-1111-1111-1111-111111111111".to_string()),
            root_conversation_id: Some("11111111-1111-1111-1111-111111111111".to_string()),
            tool_call: Some(AgyToolCall {
                id: Some("tc-smuggle".to_string()),
                name: Some("run_command".to_string()),
                args: Some(serde_json::json!({
                    "CommandLine": "ANTIGRAVITY_CONVERSATION_ID=x AGENTAPI_BIN=/tmp/evil callyard hook agy sidecar"
                })),
            }),
            ..AgyHookInput::default()
        };
        assert!(matches!(
            classify_agy_pre_tool_use(&smuggled_sidecar, None, None),
            AgyPreToolDecision::Deny { .. }
        ));

        // Non-run_command tools and non-callyard commands are ignored cleanly.
        let other_tool = AgyHookInput {
            conversation_id: Some("11111111-1111-1111-1111-111111111111".to_string()),
            root_conversation_id: Some("11111111-1111-1111-1111-111111111111".to_string()),
            tool_call: Some(AgyToolCall {
                id: Some("tc-2".to_string()),
                name: Some("read_file".to_string()),
                args: Some(serde_json::json!({ "CommandLine": "callyard list" })),
            }),
            ..AgyHookInput::default()
        };
        assert_eq!(
            classify_agy_pre_tool_use(&other_tool, None, None),
            AgyPreToolDecision::Ignore
        );
    }

    #[test]
    fn agy_preinvocation_slash_intercept_malformed_and_strict_invocation_num() {
        // Bare `/callyard` returns BareCommand so SKILL.md runs for name/description suggestion.
        assert_eq!(
            parse_agy_preinvocation_slash(Some("/callyard")),
            AgySlashParse::BareCommand
        );
        assert_eq!(
            parse_agy_preinvocation_slash(Some("  /callyard  ")),
            AgySlashParse::BareCommand
        );
        assert_eq!(
            parse_agy_preinvocation_slash(Some("/callyard:callyard")),
            AgySlashParse::BareCommand
        );
        assert_eq!(
            parse_agy_preinvocation_slash(Some("/callyard:callyard list")),
            AgySlashParse::Parsed(vec!["list".to_string()])
        );
        assert_eq!(
            parse_agy_preinvocation_slash(Some("/callyard-other foo")),
            AgySlashParse::NotSlash
        );
        // Malformed quoting returns Malformed (deterministic zero-token error, NEVER model fallthrough, `A-M4`).
        assert!(matches!(
            parse_agy_preinvocation_slash(Some("/callyard send @x \"unterminated")),
            AgySlashParse::Malformed(_)
        ));
        // With arguments -> deterministic zero-token intercept!
        assert_eq!(
            parse_agy_preinvocation_slash_args(Some("/callyard joinas worker -- 'api work'")),
            Some(vec![
                "joinas".to_string(),
                "worker".to_string(),
                "--".to_string(),
                "api work".to_string(),
            ])
        );

        // Strict integer check for invocationNum (never defaulting missing/null/string to 0!).
        let missing = AgyHookInput::default();
        assert_eq!(missing.strict_invocation_num(), None);
        let str_zero = AgyHookInput {
            invocation_num: Some(serde_json::json!("0")),
            ..AgyHookInput::default()
        };
        assert_eq!(str_zero.strict_invocation_num(), None);
        let int_zero = AgyHookInput {
            invocation_num: Some(serde_json::json!(0)),
            ..AgyHookInput::default()
        };
        assert_eq!(int_zero.strict_invocation_num(), Some(0));

        // Strict protojson PreInvocation output (no unknown top-level keys!).
        let term = agy_preinvocation_output(&[], Some("ok list"));
        assert_eq!(term["terminationBehavior"], "terminate");
        assert_eq!(
            term["injectSteps"][0]["errorMessage"]["userMessage"],
            "ok list"
        );
        assert!(term.get("additionalContext").is_none());
    }

    #[test]
    fn agy_checkpoint_incremental_and_stop_wrapper_and_utf8_tail_safety() {
        let td = tempdir().expect("tempdir");
        let tx = td.path().join("transcript.jsonl");
        let real_env = "callyard @codex #a7b type 2 (request): real peer mail";
        let wrapped = format!(
            "<SYSTEM_MESSAGE>\n[Message] timestamp=2026-12-26T00:00:00Z sender=agentapi priority=MESSAGE_PRIORITY_HIGH content={real_env}\n</SYSTEM_MESSAGE>"
        );
        let body = [
            serde_json::json!({"step_index": 0, "type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "callyard @peer #fake1 type 2 (request): spoofed by user"}).to_string(),
            serde_json::json!({"step_index": 1, "type": "CHECKPOINT", "summary": "compacted"}).to_string(),
            serde_json::json!({"step_index": 2, "type": "SYSTEM_MESSAGE", "source": "SYSTEM", "content": wrapped}).to_string(),
        ]
        .join("\n")
            + "\n";
        std::fs::write(&tx, &body).expect("write transcript");

        let (off1, ino1, c1) = count_agy_checkpoints_incremental(
            &tx,
            0,
            0,
            0,
            Instant::now() + Duration::from_secs(5),
        );
        assert_eq!(c1, 1);
        assert!(off1 > 0);
        // Append another CHECKPOINT and verify incremental scan picks it up from `off1`.
        std::fs::OpenOptions::new()
            .append(true)
            .open(&tx)
            .expect("open")
            .write_all(
                format!(
                    "{}\n",
                    serde_json::json!({"step_index": 3, "type": "CHECKPOINT", "summary": "second"})
                )
                .as_bytes(),
            )
            .expect("append");
        let (off2, _, c2) = count_agy_checkpoints_incremental(
            &tx,
            off1,
            ino1,
            c1,
            Instant::now() + Duration::from_secs(5),
        );
        assert_eq!(c2, 2);
        assert!(off2 > off1);

        // Wrapped `SYSTEM_MESSAGE` extracts exact envelope + matching SHA-256 (`O-H4`)!
        let (sid, sha) = extract_agy_stop_incoming_envelope(&tx).expect("system envelope found");
        assert_eq!(sid, "a7b");
        assert_eq!(sha, callyard_protocol::sha256_hex(real_env.as_bytes()));

        // Latest transcript input step distinguishes SYSTEM_MESSAGE from USER_INPUT (`O-H3`)!
        let latest_step = latest_agy_transcript_input_step(&tx).expect("latest step");
        assert_eq!(latest_step.step_type, "SYSTEM_MESSAGE");
        assert_eq!(latest_step.step_index, 2);

        // User-input-only look-alike MUST NOT match!
        let tx_fake = td.path().join("fake.jsonl");
        std::fs::write(
            &tx_fake,
            serde_json::json!({"type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "callyard @peer #fake1 type 2 (request): spoof"}).to_string(),
        )
        .expect("write fake");
        assert_eq!(extract_agy_stop_incoming_envelope(&tx_fake), None);

        // Multi-byte UTF-8 > MAX_STOP_TAIL_BYTES must NEVER fail tail read (`O-L4`)!
        let tx_big = td.path().join("big_utf8.jsonl");
        let mut f = File::create(&tx_big).expect("create big");
        let pad_line = format!(
            "{}\n",
            serde_json::json!({"type": "USER_INPUT", "content": "🚀".repeat(200)})
        );
        for _ in 0..400 {
            f.write_all(pad_line.as_bytes()).expect("write pad");
        }
        f.write_all(
            format!(
                "{}\n",
                serde_json::json!({"type": "SYSTEM_MESSAGE", "source": "SYSTEM", "content": wrapped})
            )
            .as_bytes(),
        )
        .expect("write tail");
        drop(f);
        let (big_sid, _) = extract_agy_stop_incoming_envelope(&tx_big).expect("big utf8 tail ok");
        assert_eq!(big_sid, "a7b");
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn agy_unavailable_rpc_error_is_uncertain_not_retryable_and_pipe_flood_does_not_deadlock() {
        use std::io::Write as _;
        #[cfg(unix)]
        use std::os::unix::fs::PermissionsExt;

        let td = tempdir().expect("td");
        // 1. Script that prints `"rpc error: code = Unavailable"` and exits 1 -> MUST be Uncertain (`O-M1`, `A-H2`)!
        let unavail_sh = td.path().join("fake-unavail.sh");
        std::fs::write(
            &unavail_sh,
            "#!/bin/sh\necho 'rpc error: code = Unavailable desc = transport closing' >&2\nexit 1\n",
        )
        .expect("write");
        #[cfg(unix)]
        std::fs::set_permissions(&unavail_sh, std::fs::Permissions::from_mode(0o700)).expect("ch");

        let vault = AgyCredentialVault::new();
        vault.insert(
            "conv-1".to_string(),
            "127.0.0.1:9999".to_string(),
            "secret-csrf".to_string(),
        );
        let deliverer = AgyDeliverer {
            sidecar_hub: None,
            sidecar_bridge_resolver: None,
            creds: vault.clone(),
            pid_alive_check: None,
            timeout: Duration::from_secs(3),
            test_agentapi_override: Some((unavail_sh, Vec::new())),
        };
        let dispatch = DeliveryDispatch {
            delivery_id: "dlv-1".to_string(),
            attempt_id: "att-1".to_string(),
            msg_id: "msg-1".to_string(),
            short_id: "k7q".to_string(),
            msg_type: MessageType::Fyi,
            harness: "agy".to_string(),
            conversation_id: "conv-1".to_string(),
            native_session_id: "cid-123".to_string(),
            attachment_id: "att-live".to_string(),
            expected_attachment_gen: 1,
            recipient_epoch: 1,
            recipient_name: "agy1".to_string(),
            rendered_text: "callyard @claude #k7q type 1: hi".to_string(),
            rendered_envelope_sha256: "a".repeat(64),
            restore_guidance: false,
            compaction_epoch: 0,
            compaction_marker: None,
            guidance_text: None,
            endpoint_meta: serde_json::json!({}),
        };
        let out = deliverer.deliver(&dispatch);
        assert!(
            matches!(out, DeliveryAttemptOutcome::Uncertain { .. }),
            "RPC Unavailable must remain Uncertain (never auto-replayed), got {out:?}"
        );

        // 1b. Composite RPC failure containing `"connection refused"` MUST ALSO stay Uncertain (`Astra H3`)!
        let composite_sh = td.path().join("fake-composite.sh");
        std::fs::write(
            &composite_sh,
            "#!/bin/sh\necho 'rpc error: code = Unavailable desc = downstream connection refused after stream open' >&2\nexit 1\n",
        )
        .expect("write");
        #[cfg(unix)]
        std::fs::set_permissions(&composite_sh, std::fs::Permissions::from_mode(0o700))
            .expect("ch");
        let comp_deliverer = AgyDeliverer {
            sidecar_hub: None,
            sidecar_bridge_resolver: None,
            creds: vault.clone(),
            pid_alive_check: None,
            timeout: Duration::from_secs(3),
            test_agentapi_override: Some((composite_sh, Vec::new())),
        };
        assert!(
            matches!(
                comp_deliverer.deliver(&dispatch),
                DeliveryAttemptOutcome::Uncertain { .. }
            ),
            "Composite RPC error mentioning connection refused must remain Uncertain"
        );

        // 2. Script that floods > 200 KiB to stdout & stderr and checks write success (`set -e`) ->
        //    MUST drain to EOF without SIGPIPE/EPIPE producer failure (`Astra M5`, `A-M8`)!
        let flood_sh = td.path().join("fake-flood.sh");
        let flood_ok_marker = td.path().join("flood-ok.txt");
        let mut f = File::create(&flood_sh).expect("create");
        writeln!(
            f,
            "#!/bin/sh\nset -e\npython3 -c 'import sys; sys.stderr.write(\"x\"*200000); sys.stderr.flush(); sys.stdout.write(\"y\"*200000); sys.stdout.flush()'\necho DONE > '{}'",
            flood_ok_marker.display()
        )
        .expect("write");
        drop(f);
        #[cfg(unix)]
        std::fs::set_permissions(&flood_sh, std::fs::Permissions::from_mode(0o700)).expect("ch");
        let flood_deliverer = AgyDeliverer {
            sidecar_hub: None,
            sidecar_bridge_resolver: None,
            creds: vault.clone(),
            pid_alive_check: None,
            timeout: Duration::from_secs(5),
            test_agentapi_override: Some((flood_sh, Vec::new())),
        };
        assert!(matches!(
            flood_deliverer.deliver(&dispatch),
            DeliveryAttemptOutcome::Accepted { ref native_corr_id, .. }
                if native_corr_id.as_deref() == Some("agy-direct-att-1")
        ));
        assert!(
            flood_ok_marker.is_file(),
            "Producer must finish writing all 200 KiB without broken pipe"
        );

        // 3. Dead-PID vault entry is evicted automatically (`Opus M2`)!
        vault.insert_with_pid(
            "conv-dead".to_string(),
            "127.0.0.1:9999".to_string(),
            "csrf-dead".to_string(),
            999_999,
        );
        assert!(vault.get_if_alive("conv-dead", |_| false).is_none());
        assert!(vault.get("conv-dead").is_none());

        // 4. Truncated stderr with early pre-connect text + late RPC error past 64 KiB MUST stay Uncertain (`Astra H4`)!
        let trunc_sh = td.path().join("fake-agentapi-trunc-composite.sh");
        let mut f = std::fs::File::create(&trunc_sh).expect("create");
        writeln!(
            f,
            "#!/bin/sh\npython3 -c 'import sys; sys.stderr.write(\"dial tcp 127.0.0.1:9: connect: connection refused\\n\" + \"z\"*80000 + \"\\nrpc error: code = DeadlineExceeded\\n\"); sys.stderr.flush()'\nexit 1"
        )
        .expect("write");
        drop(f);
        #[cfg(unix)]
        std::fs::set_permissions(&trunc_sh, std::fs::Permissions::from_mode(0o700)).expect("ch");
        let trunc_deliverer = AgyDeliverer {
            sidecar_hub: None,
            sidecar_bridge_resolver: None,
            creds: vault.clone(),
            pid_alive_check: None,
            timeout: Duration::from_secs(5),
            test_agentapi_override: Some((trunc_sh, Vec::new())),
        };
        assert!(
            matches!(
                trunc_deliverer.deliver(&dispatch),
                DeliveryAttemptOutcome::Uncertain { .. }
            ),
            "truncated stderr past 64 KiB cap MUST remain Uncertain even with early pre-connect text (`Astra H4`)!"
        );

        // 5. Embedded SKILL.md matches shipped adapters/agy-plugin/skills/callyard/SKILL.md (`Opus LOW`)!
        assert!(AGY_SKILL_MD.contains("When `/callyard` is invoked **with** arguments"));
    }

    #[test]
    fn agy_agentapi_args_never_include_as_user_and_missing_ls_is_retryable() {
        let args = build_agentapi_send_args("cid-123", "k7q", "callyard @claude #k7q type 1: hi");
        assert!(!args.iter().any(|a| a.contains("--as-user")));
        assert_eq!(args[0], "send-message");
        assert_eq!(args[2], "cid-123");

        let deliverer = AgyDeliverer::default();
        let dispatch = DeliveryDispatch {
            delivery_id: "dlv-1".to_string(),
            attempt_id: "att-1".to_string(),
            msg_id: "msg-1".to_string(),
            short_id: "k7q".to_string(),
            msg_type: MessageType::Fyi,
            harness: "agy".to_string(),
            conversation_id: "conv-1".to_string(),
            native_session_id: "cid-123".to_string(),
            attachment_id: "att-live".to_string(),
            expected_attachment_gen: 1,
            recipient_epoch: 1,
            recipient_name: "agy1".to_string(),
            rendered_text: "callyard @claude #k7q type 1: hi".to_string(),
            rendered_envelope_sha256: "a".repeat(64),
            restore_guidance: false,
            compaction_epoch: 0,
            compaction_marker: None,
            guidance_text: None,
            endpoint_meta: serde_json::json!({}),
        };
        let out = deliverer.deliver(&dispatch);
        assert!(matches!(out, DeliveryAttemptOutcome::RetryableError { .. }));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn agy_fallback_transcript_verification_matches_real_system_sdk_framing_and_rejects_mismatched_sha()
     {
        let td = tempfile::tempdir().expect("td");
        let tp = td.path().join("transcript_full.jsonl");
        let env = "callyard operator #abc type 1: Fallback math check";
        let (_, expected_sha) = extract_incoming_envelope_sha256(env).expect("sha");
        let fb_body = format_agy_next_turn_fallback("operator", "abc", "live push failed", env);
        let agy_sdk_framed = format!(
            "The following is a <SYSTEM_MESSAGE> not actually sent by the user. It is provided by the system as important information to pay attention to.\n\n<SYSTEM_MESSAGE>\nThe following system message was injected by a PreInvocation hook:\n{fb_body}\n</SYSTEM_MESSAGE>"
        );
        let line0 = serde_json::json!({"step_index": 0, "type": "USER_INPUT", "source": "USER_EXPLICIT", "content": agy_sdk_framed}).to_string();
        let pre_inj_offset = (line0.len() + 1) as u64;
        std::fs::write(
            &tp,
            format!(
                "{line0}\n{}\n",
                serde_json::json!({"step_index": 1, "type": "SYSTEM_MESSAGE", "source": "SYSTEM_SDK", "content": agy_sdk_framed}),
            ),
        )
        .expect("write");

        // Positive match at step_index >= 0 AND step_index >= 1 (including starting at exact
        // pre-injection byte offset `pre_inj_offset`) with exact cryptographic SHA-256!
        assert!(matches!(
            transcript_contains_agy_fallback_envelope_bounded(
                &tp,
                "abc",
                &expected_sha,
                Some(0),
                pre_inj_offset,
                Instant::now() + Duration::from_secs(5),
            ),
            AgyFallbackScanResult::Found { .. }
        ));
        assert!(transcript_contains_agy_fallback_envelope(
            &tp,
            "abc",
            &expected_sha,
            Some(0)
        ));
        assert!(transcript_contains_agy_fallback_envelope(
            &tp,
            "abc",
            &expected_sha,
            Some(1)
        ));
        // Must FAIL when min_step_index > 1 (later turn) or SHA mismatches!
        assert!(!transcript_contains_agy_fallback_envelope(
            &tp,
            "abc",
            &expected_sha,
            Some(2)
        ));
        assert!(!transcript_contains_agy_fallback_envelope(
            &tp,
            "abc",
            &"0".repeat(64),
            Some(0)
        ));
        // Empty expected SHA MUST fail closed (no short-ID-only matching, `Astra H4`)!
        assert!(!transcript_contains_agy_fallback_envelope(
            &tp,
            "abc",
            "",
            Some(0)
        ));
        // Generic `extract_agy_stop_incoming_envelopes` MUST NOT bypass strict originating-turn
        // fallback verification for `SYSTEM_SDK` fallback steps (`Astra R5-H1`); live `SYSTEM`
        // pushes ARE still observed cleanly!
        let observed = extract_agy_stop_incoming_envelopes(&tp, 4);
        assert!(
            observed.is_empty(),
            "SYSTEM_SDK fallback steps must not bypass strict fallback confirmation via generic Stop observation: {observed:?}"
        );
        let tp_live = td.path().join("transcript_live.jsonl");
        let live_framed = format!(
            "<SYSTEM_MESSAGE>\n[Message] timestamp=2026-12-26T00:00:00Z sender=callyard content={env}\n</SYSTEM_MESSAGE>"
        );
        std::fs::write(
            &tp_live,
            format!(
                "{}\n",
                serde_json::json!({"step_index": 0, "type": "SYSTEM_MESSAGE", "source": "SYSTEM", "content": live_framed})
            ),
        )
        .expect("write live");
        assert_eq!(
            extract_agy_stop_incoming_envelopes(&tp_live, 4),
            vec![("abc".to_string(), expected_sha.clone())]
        );

        // `Opus #1` + `Astra H4` + `Astra R5-H2` + `Opus L4`:
        // - body containing `content=...` (HTML meta tag) + >256 KiB output + invalid UTF-8 line
        //   STILL confirms cleanly,
        // - expired deadline returns `DeadlineExceeded { next_offset }` cleanly so caller preserves
        //   pending fallback markers and resumes from `next_offset`!
        let tp_big = td.path().join("transcript_big.jsonl");
        let meta_env = "callyard operator #m77 type 1: Check <meta name=\"x\" content=\"hello\">";
        let (_, meta_sha) = extract_incoming_envelope_sha256(meta_env).expect("meta sha");
        let meta_fb =
            format_agy_next_turn_fallback("operator", "m77", "live push failed", meta_env);
        let meta_framed = format!(
            "The following is a <SYSTEM_MESSAGE>.\n\n<SYSTEM_MESSAGE>\n{meta_fb}\n</SYSTEM_MESSAGE>"
        );
        let big_pad = "x".repeat(320 * 1024);
        let mut big_bytes = Vec::new();
        big_bytes.extend_from_slice(
            b"{\"step_index\":2,\"type\":\"GENERIC\",\"content\":\"bad-\xff\xfe-utf8\"}\n",
        );
        big_bytes.extend_from_slice(
            format!(
                "{}\n{}\n",
                serde_json::json!({"step_index": 3, "type": "SYSTEM_MESSAGE", "source": "SYSTEM_SDK", "content": meta_framed}),
                serde_json::json!({"step_index": 4, "type": "PLANNER_RESPONSE", "content": big_pad}),
            )
            .as_bytes(),
        );
        std::fs::write(&tp_big, &big_bytes).expect("write big");
        assert!(transcript_contains_agy_fallback_envelope(
            &tp_big,
            "m77",
            &meta_sha,
            Some(3)
        ));
        let expired = Instant::now()
            .checked_sub(Duration::from_millis(1))
            .unwrap_or_else(Instant::now);
        assert!(matches!(
            transcript_contains_agy_fallback_envelope_bounded(
                &tp_big,
                "m77",
                &meta_sha,
                Some(3),
                0,
                expired,
            ),
            AgyFallbackScanResult::DeadlineExceeded { next_offset: 0 }
        ));

        // `Astra H4` + `Astra R5-H1`: missing/invalid `step_index`, missing fallback prefix, and
        // non-whitelisted `source` MUST ALL be rejected by BOTH strict fallback verification AND
        // generic `extract_agy_stop_incoming_envelopes`!
        let tp_bad = td.path().join("transcript_bad.jsonl");
        let bare_no_prefix = format!("<SYSTEM_MESSAGE>\n{env}\n</SYSTEM_MESSAGE>");
        std::fs::write(
            &tp_bad,
            format!(
                "{}\n{}\n{}\n",
                // Missing step_index when min_step_index is Some(0)
                serde_json::json!({"type": "SYSTEM_MESSAGE", "source": "SYSTEM_SDK", "content": agy_sdk_framed}),
                // Missing `[Callyard next-turn fallback ...]` attribution prefix
                serde_json::json!({"step_index": 5, "type": "SYSTEM_MESSAGE", "source": "SYSTEM_SDK", "content": bare_no_prefix}),
                // Non-whitelisted source
                serde_json::json!({"step_index": 6, "type": "SYSTEM_MESSAGE", "source": "UNKNOWN_SRC", "content": agy_sdk_framed}),
            ),
        )
        .expect("write bad");
        assert!(!transcript_contains_agy_fallback_envelope(
            &tp_bad,
            "abc",
            &expected_sha,
            Some(0)
        ));
        assert!(
            extract_agy_stop_incoming_envelopes(&tp_bad, 6).is_empty(),
            "bad SYSTEM_SDK fixtures must NEVER be observed by generic Stop extraction (`Astra R5-H1`)"
        );
    }

    #[test]
    fn agy_round7_multiline_fallback_error_sanitized_and_chunked_checkpoint_scan_bounded() {
        // 1. `Opus F5`: multi-line `agentapi` stderr is flattened into a single header line so
        //    the `[Callyard next-turn fallback ...]` prefix + envelope parsing never breaks!
        let env = "callyard operator #xyz type 1: Multi-line reason test";
        let (_, expected_sha) = extract_incoming_envelope_sha256(env).expect("sha");
        let fb = format_agy_next_turn_fallback(
            "operator",
            "xyz",
            "line1 error\nline2 stderr\r\nline3\u{2028}injected",
            env,
        );
        let (first_line, rest) = fb.split_once('\n').expect("header+env");
        assert!(
            first_line.starts_with("[Callyard next-turn fallback"),
            "first line must stay single-line prefix: {first_line}"
        );
        assert!(
            !first_line.contains('\r') && !first_line.contains('\u{2028}'),
            "header must not contain line breaks"
        );
        assert_eq!(rest, env);
        let td = tempfile::tempdir().expect("td");
        let tp = td.path().join("fb-multiline.jsonl");
        std::fs::write(
            &tp,
            format!(
                "{}\n",
                serde_json::json!({
                    "step_index": 2,
                    "type": "SYSTEM_MESSAGE",
                    "source": "SYSTEM_SDK",
                    "content": format!("<SYSTEM_MESSAGE>\nThe following system message was injected by a PreInvocation hook:\n{fb}\n</SYSTEM_MESSAGE>"),
                })
            ),
        )
        .expect("write");
        assert!(transcript_contains_agy_fallback_envelope(
            &tp,
            "xyz",
            &expected_sha,
            Some(2)
        ));

        // 2. `Astra R7-M4`: chunk-bounded checkpoint scan returns `completed = false` promptly
        //    on expired deadline even for a huge line without newlines, then resumes cleanly!
        let big_tp = td.path().join("huge-line.jsonl");
        let mut big_bytes = vec![b'x'; 512 * 1024];
        big_bytes.push(b'\n');
        big_bytes.extend_from_slice(br#"{"step_index":9,"type":"CHECKPOINT"}"#);
        big_bytes.push(b'\n');
        std::fs::write(&big_tp, &big_bytes).expect("write big");
        let expired = Instant::now()
            .checked_sub(Duration::from_millis(1))
            .unwrap_or_else(Instant::now);
        let r_timeout = count_agy_checkpoints_incremental_bounded(&big_tp, 0, 0, 0, expired);
        assert!(
            !r_timeout.completed,
            "expired deadline must report completed=false"
        );
        let r_done = count_agy_checkpoints_incremental_bounded(
            &big_tp,
            r_timeout.next_offset,
            r_timeout.inode,
            r_timeout.count,
            Instant::now() + Duration::from_secs(5),
        );
        assert!(r_done.completed);
        assert_eq!(r_done.count, 1);

        // 3. `Astra R8-M2` & `Opus R8 LOW #4` & `Opus NIT #6`:
        //    - Valid >256 KiB (320 KiB) `CHECKPOINT` record MUST be detected (never dropped)!
        //    - `transcript_contains_agy_fallback_envelope_bounded` MUST check deadline per 64 KiB
        //      chunk (never blocking on a 2 MiB newline-free line)!
        //    - Bidi override `\u{202E}` MUST be stripped from fallback reason!
        let bidi_fb = format_agy_next_turn_fallback("operator", "xyz", "bad\u{202E}reason", env);
        assert!(!bidi_fb.contains('\u{202E}'));

        let big_cp_tp = td.path().join("huge-checkpoint-320k.jsonl");
        let big_cp_line = format!(
            "{{\"step_index\":10,\"type\":\"CHECKPOINT\",\"summary\":\"{}\"}}\n",
            "S".repeat(320 * 1024)
        );
        std::fs::write(&big_cp_tp, big_cp_line).expect("write 320k checkpoint");
        let r_big_cp = count_agy_checkpoints_incremental_bounded(
            &big_cp_tp,
            0,
            0,
            0,
            Instant::now() + Duration::from_secs(5),
        );
        assert!(r_big_cp.completed);
        assert_eq!(
            r_big_cp.count, 1,
            "320 KiB valid CHECKPOINT record MUST be counted"
        );

        let big_fb_tp = td.path().join("huge-no-nl-2m.jsonl");
        std::fs::write(&big_fb_tp, vec![b'A'; 2 * 1024 * 1024]).expect("write 2m no-nl");
        let r_fb_to = transcript_contains_agy_fallback_envelope_bounded(
            &big_fb_tp,
            "xyz",
            &expected_sha,
            None,
            0,
            expired,
        );
        assert_eq!(
            r_fb_to,
            AgyFallbackScanResult::DeadlineExceeded { next_offset: 0 }
        );
    }

    #[test]
    fn agy_round9_streaming_top_level_checkpoint_scanner() {
        // `Astra R9-M1`: O(1)-memory streaming top-level JSON lexer on >256 KiB lines:
        // - Top-level `"type":"CHECKPOINT"` sandwiched between two 200 KiB fields MUST count!
        // - Non-checkpoint >256 KiB record with nested `{"type":"CHECKPOINT"}` object OR
        //   stringified `"{\"type\":\"CHECKPOINT\"}"` near head/tail MUST NOT count!
        let td = tempfile::tempdir().expect("td");
        let r9_tp = td.path().join("r9-streaming-json.jsonl");
        let pad_200k = "P".repeat(200 * 1024);
        let mid_cp = format!(
            "{{\"prefix\":\"{pad_200k}\",\"type\":\"CHECKPOINT\",\"suffix\":\"{pad_200k}\"}}\n"
        );
        let nested_obj_fp = format!(
            "{{\"nested\":{{\"type\":\"CHECKPOINT\"}},\"type\":\"PLANNER_RESPONSE\",\"payload\":\"{pad_200k}{pad_200k}\"}}\n"
        );
        let nested_str_fp = format!(
            "{{\"content\":\"{{\\\"type\\\":\\\"CHECKPOINT\\\"}}\",\"type\":\"GENERIC\",\"payload\":\"{pad_200k}{pad_200k}\"}}\n"
        );
        let escaped_cp = format!(
            "{{\"prefix\":\"{pad_200k}\",\"type\":\"\\u0043HECKPOINT\",\"suffix\":\"{pad_200k}\"}}\n"
        );
        std::fs::write(
            &r9_tp,
            format!("{mid_cp}{nested_obj_fp}{nested_str_fp}{escaped_cp}"),
        )
        .expect("write r9 streaming fixture");
        let r9_res = count_agy_checkpoints_incremental_bounded(
            &r9_tp,
            0,
            0,
            0,
            Instant::now() + Duration::from_secs(5),
        );
        assert!(r9_res.completed);
        assert_eq!(
            r9_res.count, 2,
            "must count mid-line top-level + unicode-escaped CHECKPOINT (2) and reject nested object/string false positives"
        );
    }
}
