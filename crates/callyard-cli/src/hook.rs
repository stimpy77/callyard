//! Fast-path harness hook handler (`callyard hook <claude|codex> <event>`) enforcing the
//! hard `150 ms` total wall-clock round-trip ceiling (`ADR-0004`, `ADR-0005`, `ADR-0008`, `ADR-0009`).
//!
//! Security & reliability properties:
//! - Connects strictly over `hook.sock` (NEVER allowlisted inside Claude or Codex sandboxes).
//! - Stores ZERO `hook_token` files on disk (`H1`, `M14`) — authenticates via `LOCAL_PEERCRED` +
//!   `LOCAL_PEERPID` + `is_self_callyard_binary` + kernel `proc_pidpath` harness root ancestry.
//! - Uses the EXACT shared CLI parser (`crate::parse_agent_cli_to_rpc`, `H-A`) so documented
//!   flag orders like `callyard send @codex --type 2 "msg"` and `callyard reply k7q ready --note "x"`
//!   produce identical `RpcMethod` digests in both hooks and CLI!
//! - Derives `sandbox_mode` directly from real harness config / running root process arguments
//!   (`Medium 2`), NEVER trusting synthetic env overrides like `CALLYARD_SANDBOX_MODE`.
//! - Rebuilds Claude commands strictly from the trusted installed `callyard` binary + parsed
//!   `argv` (`C1`), never echoing raw shell strings.
//! - Preserves exact `op_id` and `callyard op <op_id>` guidance on uncertain Codex relay (`H5`).
//! - Wires `UserPromptSubmit` (`H12`) and Codex `PostCompact` (`M9`).

use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, BufReader, ErrorKind, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::{Duration, Instant};

use callyard_daemon::{
    PLUGIN_SOCK_NAME, current_ppid, default_runtime_dir, default_state_dir, ensure_socket_dir,
    find_harness_ancestor_pid, process_cmdline, process_start_time_secs, verify_client_endpoint,
};
use callyard_harnesses::HOOK_BUDGET_MS;
use callyard_harnesses::STANDING_GUIDANCE;
use callyard_harnesses::agy::{
    AgentApiRunOutcome, AgyHookInput, AgyPreToolDecision, AgySlashParse, AgySourceMetadata,
    DEFAULT_AGY_PUSH_TIMEOUT, agy_deny_output, agy_inject_ticket_output, agy_preinvocation_output,
    agy_relay_output, build_agentapi_send_args, classify_agy_pre_tool_use,
    extract_agy_stop_incoming_envelopes, format_agy_next_turn_fallback,
    latest_agy_transcript_input_step, parse_agy_preinvocation_slash, resolve_agentapi_command,
    run_agentapi_send_bounded,
};
use callyard_harnesses::claude::{
    ClaudeHookInput, ClaudePreToolDecision, classify_claude_pre_tool_use, claude_deny_output,
    claude_fail_closed_command_output, claude_inject_ticket_output,
    extract_derived_from_clear_session_id, extract_incoming_envelope_sha256,
};
use callyard_harnesses::codex::{
    CodexHookInput, CodexPreToolDecision, classify_codex_pre_tool_use, codex_deny_output,
    codex_relay_output,
};
use callyard_harnesses::devin::{
    DevinHookInput, DevinPreToolDecision, classify_devin_pre_tool_use,
    devin_additional_context_output, devin_deny_output, devin_relay_updated_input_output,
    verify_devin_daemon_socket,
};
use callyard_protocol::{
    CallerClaim, ErrorCode, PluginAckRequest, PluginOutboundEvent, RpcMethod, RpcRequest,
    RpcResult, canonical_request_digest, sha256_hex,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::client::{BrokerClient, ClientError};

/// Maximum stdin payload read by a hook invocation (256 KiB cap prevents unbounded reads, `M10`).
const MAX_HOOK_STDIN_BYTES: usize = 256 * 1024;

/// Internal hook execution ceiling leaving ~30 ms headroom for process startup, JSON serialization,
/// and exit so end-to-end wall-clock hook time stays strictly `<= HOOK_BUDGET_MS` (`150 ms`, `R2-M2`)!
const HOOK_INTERNAL_DEADLINE_MS: u64 = 120;

/// Reads hook stdin strictly bounded by BOTH `MAX_HOOK_STDIN_BYTES` and `deadline` using
/// `libc::poll` + `O_NONBLOCK` so a stalled stdin writer can NEVER breach the 150 ms hook budget (`R2-M2`).
#[allow(unsafe_code)]
fn read_bounded_stdin_with_deadline(deadline: Instant) -> String {
    let stdin = io::stdin();
    let fd = stdin.as_raw_fd();
    // SAFETY: valid stdin descriptor owned by this short-lived hook process.
    let orig_flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if orig_flags >= 0 {
        unsafe {
            let _ = libc::fcntl(fd, libc::F_SETFL, orig_flags | libc::O_NONBLOCK);
        }
    }

    let mut collected = Vec::with_capacity(1024);
    let mut chunk = [0u8; 4096];
    let mut handle = stdin.lock();
    loop {
        if collected.len() >= MAX_HOOK_STDIN_BYTES {
            break;
        }
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        let timeout_ms = i32::try_from(rem.as_millis()).unwrap_or(0).clamp(0, 120);
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: polling valid stdin fd for `POLLIN`.
        let ready = unsafe { libc::poll(&raw mut pfd, 1, timeout_ms) };
        if ready <= 0 {
            break;
        }
        let max_read = (MAX_HOOK_STDIN_BYTES - collected.len()).min(chunk.len());
        match handle.read(&mut chunk[..max_read]) {
            Ok(0) => break,
            Ok(n) => collected.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    break;
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }

    if orig_flags >= 0 {
        // SAFETY: restore original flags before exit.
        unsafe {
            let _ = libc::fcntl(fd, libc::F_SETFL, orig_flags);
        }
    }
    String::from_utf8_lossy(&collected).into_owned()
}

/// Entrypoint for `callyard hook <harness> <event>`.
///
/// Strictly bounded inside [`HOOK_BUDGET_MS`] (150 ms) total wall-clock duration (enforcing a
/// 120 ms internal deadline over both stdin read and broker UDS I/O so total process wall time
/// stays <= 150 ms even against a stalled daemon or stalled stdin, `R2-M2`).
pub fn run_hook(harness: &str, event: &str, stdout: &mut impl Write) -> ExitCode {
    // Long-running `agy` plugin sidecar (`callyard hook agy sidecar`) runs outside the 150 ms
    // single-turn hook budget (`ADR-0006`, `M5-01`).
    if harness.eq_ignore_ascii_case("agy") && event.eq_ignore_ascii_case("sidecar") {
        return run_agy_sidecar();
    }

    let started = Instant::now();
    let deadline = started + Duration::from_millis(HOOK_INTERNAL_DEADLINE_MS.min(HOOK_BUDGET_MS));

    let raw_stdin = read_bounded_stdin_with_deadline(deadline);

    let mut post_flush_devin_ack: Option<(String, i64, i64)> = None;
    let (outcome_tag, out_json) = match harness.to_ascii_lowercase().as_str() {
        "claude" => handle_claude_hook(event, &raw_stdin, deadline),
        "codex" => handle_codex_hook(event, &raw_stdin, deadline),
        "agy" => handle_agy_hook(event, &raw_stdin, deadline),
        "devin" => {
            let (tag, json, pending_ack) = handle_devin_hook(event, &raw_stdin, deadline);
            post_flush_devin_ack = pending_ack;
            (tag, json)
        }
        _ => ("unknown_harness", serde_json::json!({})),
    };

    let text = serde_json::to_string(&out_json).unwrap_or_else(|_| "{}".to_string());
    let flush_ok = writeln!(stdout, "{text}").is_ok() && stdout.flush().is_ok();

    // `L1`: Acknowledge Devin `UserPromptSubmit` additionalContext guidance ONLY AFTER the JSON
    // payload has been written & flushed to stdout so a crash before flush never loses guidance.
    if flush_ok && let Some((sid, compaction_epoch, membership_epoch)) = post_flush_devin_ack {
        let client = BrokerClient::for_hook_from_env();
        let ack_req = RpcRequest::new(
            None,
            CallerClaim {
                harness: Some("devin".to_string()),
                native_session_id: Some(sid),
                ..CallerClaim::default()
            },
            RpcMethod::AckGuidance {
                harness: "devin".to_string(),
                native_session_id: String::new(),
                attachment_id: String::new(),
                epoch: compaction_epoch,
                membership_epoch,
            },
        );
        let mut ack_req = ack_req;
        if let RpcMethod::AckGuidance {
            ref mut native_session_id,
            ..
        } = ack_req.method
            && let Some(s) = ack_req.caller.native_session_id.clone()
        {
            *native_session_id = s;
        }
        let _ = client.call_within_deadline(&ack_req, deadline);
    }

    let hook_cid = extract_timing_cid(&raw_stdin);
    maybe_log_hook_timing(
        harness,
        event,
        outcome_tag,
        started.elapsed(),
        hook_cid.as_deref(),
    );
    if harness.eq_ignore_ascii_case("devin")
        && matches!(outcome_tag, "denied" | "subagent_denied" | "parse_rejected")
    {
        return ExitCode::from(2);
    }
    ExitCode::SUCCESS
}

/// Extracts optional session/conversation ID from raw hook stdin JSON for diagnostic timing logs
/// (used by live qualification probes to bind subagent denials to exact `cid != root_cid`, `Opus M3`).
fn extract_timing_cid(raw_stdin: &str) -> Option<String> {
    let val = serde_json::from_str::<serde_json::Value>(raw_stdin).ok()?;
    for key in ["conversationId", "session_id", "sessionId"] {
        if let Some(s) = val
            .get(key)
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(s.to_string());
        }
    }
    None
}

/// Extracts actual tool execution outcome (`"ok"` vs `"error"`) from raw `PostToolUse` hook JSON
/// across `claude`, `codex`, and `agy` rather than hardcoding `"ok"` (`Astra M2`).
fn extract_post_tool_outcome(raw_stdin: &str) -> String {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw_stdin) else {
        return "ok".to_string();
    };
    let is_err_obj = |obj: &serde_json::Value| -> bool {
        if obj
            .get("is_error")
            .or_else(|| obj.get("isError"))
            .and_then(serde_json::Value::as_bool)
            == Some(true)
        {
            return true;
        }
        if obj
            .get("exit_code")
            .or_else(|| obj.get("exitCode"))
            .or_else(|| obj.get("code"))
            .and_then(serde_json::Value::as_i64)
            .is_some_and(|c| c != 0)
        {
            return true;
        }
        if obj
            .get("status")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|s| {
                matches!(
                    s.to_ascii_lowercase().as_str(),
                    "error" | "failed" | "failure" | "denied"
                )
            })
        {
            return true;
        }
        if obj
            .get("error")
            .is_some_and(|e| !e.is_null() && e.as_str().is_none_or(|s| !s.trim().is_empty()))
        {
            return true;
        }
        false
    };
    if is_err_obj(&val) {
        return "error".to_string();
    }
    for container in [
        "tool_response",
        "toolResponse",
        "tool_result",
        "toolResult",
        "result",
    ] {
        if let Some(sub) = val.get(container)
            && is_err_obj(sub)
        {
            return "error".to_string();
        }
    }
    "ok".to_string()
}

/// Optional opt-in timing trace (`CALLYARD_HOOK_TIMING_LOG=<path>`) used by live verification
/// probes to measure genuine joined `PreToolUse` ticket-mint and relay hook wall-clock latency (`Medium 3`).
fn maybe_log_hook_timing(
    harness: &str,
    event: &str,
    outcome: &str,
    elapsed: Duration,
    cid: Option<&str>,
) {
    let Ok(log_path) = env::var("CALLYARD_HOOK_TIMING_LOG") else {
        return;
    };
    if log_path.trim().is_empty() {
        return;
    }
    let elapsed_ms = (elapsed.as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
    let mut line = serde_json::json!({
        "harness": harness,
        "event": event,
        "outcome": outcome,
        "elapsed_ms": elapsed_ms,
    });
    if let Some(c) = cid
        && let Some(obj) = line.as_object_mut()
    {
        obj.insert("cid".to_string(), serde_json::Value::String(c.to_string()));
    }
    if let Ok(mut fh) = OpenOptions::new().create(true).append(true).open(log_path) {
        let _ = writeln!(fh, "{line}");
    }
}

#[allow(clippy::too_many_lines)]
fn handle_claude_hook(
    event: &str,
    raw_stdin: &str,
    deadline: Instant,
) -> (&'static str, serde_json::Value) {
    handle_claude_hook_with_client(
        event,
        raw_stdin,
        deadline,
        &BrokerClient::for_hook_from_env(),
    )
}

#[allow(clippy::too_many_lines)]
fn handle_claude_hook_with_client(
    event: &str,
    raw_stdin: &str,
    deadline: Instant,
    hook_client: &BrokerClient,
) -> (&'static str, serde_json::Value) {
    let input: ClaudeHookInput = serde_json::from_str(raw_stdin).unwrap_or_default();
    let Some(sid) = input.session_id.as_deref().filter(|s| !s.trim().is_empty()) else {
        return ("no_sid", serde_json::json!({}));
    };

    match event.to_ascii_lowercase().as_str() {
        "session-start" => {
            if input.is_subagent() {
                return ("subagent_ignored", serde_json::json!({}));
            }
            // Only scan the transcript header when `source == "clear"` (`M11`) to stay well
            // inside the 150 ms hook budget on normal starts and large resumes.
            let derived_from = if input.source.as_deref() == Some("clear") {
                input
                    .transcript_path
                    .as_deref()
                    .and_then(|p| extract_derived_from_clear_session_id(Path::new(p)))
            } else {
                None
            };
            let reg = register_on_hook_client(
                hook_client,
                "claude",
                sid,
                input.cwd.as_deref().unwrap_or("."),
                input.permission_mode.as_deref().unwrap_or("default"),
                None,
                serde_json::json!({
                    "transcript_path": input.transcript_path,
                }),
                input.source.as_deref(),
                derived_from.as_deref(),
                deadline,
            );
            if let Ok(Some(cand)) = reg {
                // Surface `/clear` reclaim offer via Claude `SessionStart` `additionalContext` (`R4-M4`, `ADR-0010`).
                let desc_suffix = if cand.old_description.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", cand.old_description)
                };
                return (
                    "session_start_reclaim_offer",
                    serde_json::json!({
                        "hookSpecificOutput": {
                            "hookEventName": "SessionStart",
                            "additionalContext": format!(
                                "Callyard: prior membership `@{}`{} ended via /clear. To reclaim it with zero carried-over mail, operator may run `/callyard joinas --reclaim` or `callyard joinas --reclaim --session {}`.",
                                cand.old_name, desc_suffix, sid
                            )
                        }
                    }),
                );
            }
            ("session_start", serde_json::json!({}))
        }
        "session-end" => {
            if input.is_subagent() {
                return ("subagent_ignored", serde_json::json!({}));
            }
            let root_pid =
                find_harness_ancestor_pid(current_ppid(), "claude").unwrap_or_else(current_ppid);
            let req = RpcRequest::new(
                None,
                CallerClaim::default(),
                RpcMethod::SessionEnd {
                    harness: "claude".to_string(),
                    native_session_id: sid.to_string(),
                    reason: input.reason.unwrap_or_else(|| "other".to_string()),
                    root_pid,
                    agent_id: input.agent_id.clone(),
                },
            );
            let _ = hook_client.call_within_deadline(&req, deadline);
            ("session_end", serde_json::json!({}))
        }
        "pre-tool-use" => {
            let self_bin = env::current_exe().ok();
            match classify_claude_pre_tool_use(&input, self_bin.as_deref()) {
                ClaudePreToolDecision::Ignore => ("ignored", serde_json::json!({})),
                ClaudePreToolDecision::Deny { reason } => ("denied", claude_deny_output(&reason)),
                ClaudePreToolDecision::AuthorizeRootCall {
                    argv,
                    command_sha256: _,
                } => {
                    let (_mutating, parsed_method) = match parse_relayed_callyard_argv(&argv) {
                        Ok(m) => m,
                        Err(msg) => {
                            return (
                                "parse_rejected",
                                claude_fail_closed_command_output(&format!(
                                    "callyard hook rejected command: {msg}"
                                )),
                            );
                        }
                    };
                    let command_sha256 = match canonical_request_digest(&parsed_method) {
                        Ok(d) => d,
                        Err(err) => {
                            return (
                                "digest_error",
                                claude_fail_closed_command_output(&format!(
                                    "callyard hook digest error: {err}"
                                )),
                            );
                        }
                    };

                    let tool_use_id = input
                        .tool_use_id
                        .clone()
                        .unwrap_or_else(|| format!("tu-{}", Uuid::now_v7().simple()));

                    let client = BrokerClient::for_hook_from_env();
                    let make_auth_req = || {
                        RpcRequest::new(
                            None,
                            CallerClaim {
                                harness: Some("claude".to_string()),
                                native_session_id: Some(sid.to_string()),
                                ..CallerClaim::default()
                            },
                            RpcMethod::AuthorizeCall {
                                harness: "claude".to_string(),
                                native_session_id: sid.to_string(),
                                attachment_id: None,
                                tool_use_id: tool_use_id.clone(),
                                command_sha256: command_sha256.clone(),
                                agent_id: input.agent_id.clone(),
                                ttl_secs: Some(60),
                            },
                        )
                    };

                    let mut res = client.call_within_deadline(&make_auth_req(), deadline);
                    if matches!(
                        &res,
                        Err(ClientError::Broker(err)) if err.code == ErrorCode::StaleAttachment
                    ) {
                        if let Err(reg_err) = register_on_hook_sock(
                            "claude",
                            sid,
                            input.cwd.as_deref().unwrap_or("."),
                            input.permission_mode.as_deref().unwrap_or("default"),
                            None,
                            serde_json::json!({}),
                            None,
                            None,
                            deadline,
                        ) {
                            return (
                                "reg_failed",
                                claude_fail_closed_command_output(&format!(
                                    "callyard hook failed closed (session registration): {reg_err}"
                                )),
                            );
                        }
                        res = client.call_within_deadline(&make_auth_req(), deadline);
                    }

                    let callyard_bin = self_bin
                        .unwrap_or_else(|| PathBuf::from("callyard"))
                        .to_string_lossy()
                        .into_owned();

                    match res {
                        Ok(RpcResult::CallTicket { ticket, .. }) => (
                            "ticket_minted",
                            claude_inject_ticket_output(&callyard_bin, &ticket, &argv),
                        ),
                        Ok(_) => (
                            "unexpected_resp",
                            claude_fail_closed_command_output(
                                "callyard hook: unexpected response while minting call ticket",
                            ),
                        ),
                        Err(err) => (
                            "auth_denied",
                            claude_fail_closed_command_output(&format!(
                                "callyard hook denied call authorization: {err}"
                            )),
                        ),
                    }
                }
            }
        }
        "user-prompt-submit" => {
            if input.is_subagent() {
                return ("subagent_ignored", serde_json::json!({}));
            }
            if let Some(prompt) = input.prompt.as_deref()
                && let Some((short_id, envelope_sha256)) = extract_incoming_envelope_sha256(prompt)
            {
                let req = RpcRequest::new(
                    None,
                    CallerClaim {
                        harness: Some("claude".to_string()),
                        native_session_id: Some(sid.to_string()),
                        ..CallerClaim::default()
                    },
                    RpcMethod::ObservePrompt {
                        harness: "claude".to_string(),
                        native_session_id: sid.to_string(),
                        short_id,
                        envelope_sha256,
                        native_corr_id: format!("ups-{}", Uuid::now_v7().simple()),
                    },
                );
                let _ = hook_client.call_within_deadline(&req, deadline);
                return ("prompt_observed", serde_json::json!({}));
            }
            // Normal user prompt submission indicates the session is actively working (not waiting
            // for permission approval), arming any previously deferred Type-2 reminder clocks (`H3`).
            let state_req = RpcRequest::new(
                None,
                CallerClaim {
                    harness: Some("claude".to_string()),
                    native_session_id: Some(sid.to_string()),
                    ..CallerClaim::default()
                },
                RpcMethod::ReportAttachmentState {
                    harness: "claude".to_string(),
                    native_session_id: sid.to_string(),
                    attachment_id: None,
                    state: "working".to_string(),
                    agent_id: input.agent_id.clone(),
                },
            );
            let _ = hook_client.call_within_deadline(&state_req, deadline);
            ("prompt_working", serde_json::json!({}))
        }
        "permission-request" => {
            if input.is_subagent() {
                return ("subagent_ignored", serde_json::json!({}));
            }
            let req = RpcRequest::new(
                None,
                CallerClaim {
                    harness: Some("claude".to_string()),
                    native_session_id: Some(sid.to_string()),
                    ..CallerClaim::default()
                },
                RpcMethod::ReportAttachmentState {
                    harness: "claude".to_string(),
                    native_session_id: sid.to_string(),
                    attachment_id: None,
                    state: "waiting_approval".to_string(),
                    agent_id: input.agent_id.clone(),
                },
            );
            let _ = hook_client.call_within_deadline(&req, deadline);
            ("waiting_approval", serde_json::json!({}))
        }
        "post-tool-use" => {
            if input.is_subagent() {
                return ("subagent_ignored", serde_json::json!({}));
            }
            let actual_outcome = extract_post_tool_outcome(raw_stdin);
            let method = if let Some(tid) = input
                .tool_use_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                RpcMethod::CorrelateToolResult {
                    harness: "claude".to_string(),
                    native_session_id: sid.to_string(),
                    attachment_id: None,
                    tool_use_id: tid.to_string(),
                    outcome: actual_outcome,
                    state: "working".to_string(),
                    agent_id: input.agent_id.clone(),
                }
            } else {
                RpcMethod::ReportAttachmentState {
                    harness: "claude".to_string(),
                    native_session_id: sid.to_string(),
                    attachment_id: None,
                    state: "working".to_string(),
                    agent_id: input.agent_id.clone(),
                }
            };
            let req = RpcRequest::new(
                None,
                CallerClaim {
                    harness: Some("claude".to_string()),
                    native_session_id: Some(sid.to_string()),
                    ..CallerClaim::default()
                },
                method,
            );
            let _ = hook_client.call_within_deadline(&req, deadline);
            ("post_tool_working", serde_json::json!({}))
        }
        "stop" => {
            if input.is_subagent() {
                return ("subagent_ignored", serde_json::json!({}));
            }
            let req = RpcRequest::new(
                None,
                CallerClaim {
                    harness: Some("claude".to_string()),
                    native_session_id: Some(sid.to_string()),
                    ..CallerClaim::default()
                },
                RpcMethod::ReportAttachmentState {
                    harness: "claude".to_string(),
                    native_session_id: sid.to_string(),
                    attachment_id: None,
                    state: "idle".to_string(),
                    agent_id: input.agent_id.clone(),
                },
            );
            let _ = hook_client.call_within_deadline(&req, deadline);
            ("stop_idle", serde_json::json!({}))
        }
        "post-compact" => {
            if input.is_subagent() {
                return ("subagent_ignored", serde_json::json!({}));
            }
            let client = BrokerClient::for_hook_from_env();
            let req = RpcRequest::new(
                None,
                CallerClaim {
                    harness: Some("claude".to_string()),
                    native_session_id: Some(sid.to_string()),
                    ..CallerClaim::default()
                },
                RpcMethod::RecordCompaction {
                    harness: "claude".to_string(),
                    native_session_id: sid.to_string(),
                    attachment_id: None,
                    agent_id: input.agent_id.clone(),
                },
            );
            let _ = client.call_within_deadline(&req, deadline);
            ("post_compact", serde_json::json!({}))
        }
        _ => ("unknown_event", serde_json::json!({})),
    }
}

#[allow(clippy::too_many_lines)]
fn handle_codex_hook(
    event: &str,
    raw_stdin: &str,
    deadline: Instant,
) -> (&'static str, serde_json::Value) {
    let input: CodexHookInput = serde_json::from_str(raw_stdin).unwrap_or_default();
    let Some(sid) = input.session_id.as_deref().filter(|s| !s.trim().is_empty()) else {
        return ("no_sid", serde_json::json!({}));
    };

    let endpoint_meta = codex_endpoint_meta();
    match event.to_ascii_lowercase().as_str() {
        "session-start" => {
            if input.is_subagent() {
                return ("subagent_ignored", serde_json::json!({}));
            }
            let _ = register_on_hook_sock(
                "codex",
                sid,
                input.cwd.as_deref().unwrap_or("."),
                input.permission_mode.as_deref().unwrap_or("never"),
                input.model.as_deref(),
                endpoint_meta,
                None,
                None,
                deadline,
            );
            ("session_start", serde_json::json!({}))
        }
        "post-compact" => {
            if input.is_subagent() {
                return ("subagent_ignored", serde_json::json!({}));
            }
            let client = BrokerClient::for_hook_from_env();
            let req = RpcRequest::new(
                None,
                CallerClaim {
                    harness: Some("codex".to_string()),
                    native_session_id: Some(sid.to_string()),
                    ..CallerClaim::default()
                },
                RpcMethod::RecordCompaction {
                    harness: "codex".to_string(),
                    native_session_id: sid.to_string(),
                    attachment_id: None,
                    agent_id: input.agent_id.clone(),
                },
            );
            let _ = client.call_within_deadline(&req, deadline);
            ("post_compact", serde_json::json!({}))
        }
        "pre-tool-use" => {
            let self_bin = env::current_exe().ok();
            match classify_codex_pre_tool_use(&input, self_bin.as_deref()) {
                CodexPreToolDecision::Ignore => ("ignored", serde_json::json!({})),
                CodexPreToolDecision::Deny { reason } => ("denied", codex_deny_output(&reason)),
                CodexPreToolDecision::RelayRootCommand { argv } => {
                    let (mutating, method) = match parse_relayed_callyard_argv(&argv) {
                        Ok(m) => m,
                        Err(msg) => return ("parse_rejected", codex_relay_output(&msg, false)),
                    };

                    let op_id = mutating.then(|| format!("op-{}", Uuid::now_v7().simple()));
                    let tool_use_id = input
                        .tool_use_id
                        .clone()
                        .unwrap_or_else(|| format!("tu-{}", Uuid::now_v7().simple()));
                    let client = BrokerClient::for_hook_from_env();
                    let req = RpcRequest::new(
                        op_id,
                        CallerClaim {
                            harness: Some("codex".to_string()),
                            native_session_id: Some(sid.to_string()),
                            tool_use_id: Some(tool_use_id),
                            ..CallerClaim::default()
                        },
                        method,
                    );

                    let mut res = client.call_within_deadline(&req, deadline);
                    if matches!(
                        &res,
                        Err(ClientError::Broker(err)) if err.code == ErrorCode::StaleAttachment
                    ) {
                        if let Err(reg_err) = register_on_hook_sock(
                            "codex",
                            sid,
                            input.cwd.as_deref().unwrap_or("."),
                            input.permission_mode.as_deref().unwrap_or("never"),
                            input.model.as_deref(),
                            endpoint_meta,
                            None,
                            None,
                            deadline,
                        ) {
                            return (
                                "reg_failed",
                                codex_relay_output(
                                    &format!(
                                        "callyard relay failed (session registration): {reg_err}"
                                    ),
                                    false,
                                ),
                            );
                        }
                        res = client.call_within_deadline(&req, deadline);
                    }

                    match res {
                        Ok(val) => (
                            "relayed",
                            codex_relay_output(&crate::format_rpc_result(&val), true),
                        ),
                        Err(err) => ("relay_error", codex_relay_output(&err.to_string(), false)),
                    }
                }
            }
        }
        "post-tool-use" => {
            if input.is_subagent() {
                return ("subagent_ignored", serde_json::json!({}));
            }
            let actual_outcome = extract_post_tool_outcome(raw_stdin);
            let client = BrokerClient::for_hook_from_env();
            let method = if let Some(tid) = input
                .tool_use_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                RpcMethod::CorrelateToolResult {
                    harness: "codex".to_string(),
                    native_session_id: sid.to_string(),
                    attachment_id: None,
                    tool_use_id: tid.to_string(),
                    outcome: actual_outcome,
                    state: "working".to_string(),
                    agent_id: input.agent_id.clone(),
                }
            } else {
                RpcMethod::ReportAttachmentState {
                    harness: "codex".to_string(),
                    native_session_id: sid.to_string(),
                    attachment_id: None,
                    state: "working".to_string(),
                    agent_id: input.agent_id.clone(),
                }
            };
            let req = RpcRequest::new(
                None,
                CallerClaim {
                    harness: Some("codex".to_string()),
                    native_session_id: Some(sid.to_string()),
                    ..CallerClaim::default()
                },
                method,
            );
            let _ = client.call_within_deadline(&req, deadline);
            ("post_tool_working", serde_json::json!({}))
        }
        _ => ("unknown_event", serde_json::json!({})),
    }
}

fn codex_endpoint_meta() -> serde_json::Value {
    let mut map = serde_json::Map::new();
    if let Ok(home) = env::var("CODEX_HOME")
        && !home.trim().is_empty()
    {
        map.insert("codex_home".to_string(), serde_json::Value::String(home));
    }
    if let Ok(sock) = env::var("CALLYARD_CODEX_APP_SERVER_SOCK")
        && !sock.trim().is_empty()
    {
        map.insert(
            "app_server_sock".to_string(),
            serde_json::Value::String(sock),
        );
    }
    serde_json::Value::Object(map)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct DevinLocalState {
    #[serde(default)]
    active_subagents: Vec<String>,
    #[serde(default)]
    active_background_subagents: Vec<String>,
    #[serde(default)]
    last_compact_turn_id: Option<String>,
}

fn devin_state_file_path(sid: &str) -> Option<PathBuf> {
    let rt_dir = env::var("CALLYARD_RUNTIME_DIR")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map_or_else(default_runtime_dir, PathBuf::from);
    let _ = ensure_socket_dir(&rt_dir).ok()?;
    let digest = sha256_hex(sid.as_bytes());
    let short = &digest[..16];
    Some(rt_dir.join(format!("devin-state-{short}.json")))
}

/// Exclusive `flock` guard protecting concurrent read-modify-write of a session's `DevinLocalState`
/// (`M5.5 H2`).
struct DevinStateLock {
    file: fs::File,
}

impl Drop for DevinStateLock {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        unsafe {
            let _ = libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

#[allow(unsafe_code)]
fn lock_devin_local_state(sid: &str) -> Result<DevinStateLock, ()> {
    let path = devin_state_file_path(sid).ok_or(())?;
    let lock_path = path.with_extension("lock");
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&lock_path)
        .map_err(|_| ())?;
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(());
    }
    Ok(DevinStateLock { file })
}

/// Loads `DevinLocalState` strictly: returns `Ok(default)` ONLY when the state file does not yet
/// exist (`NotFound`), and returns `Err(())` on I/O or JSON corruption so `PreToolUse` fails
/// closed (`M5.5 H2`).
fn load_devin_local_state_checked(sid: &str) -> Result<DevinLocalState, ()> {
    let path = devin_state_file_path(sid).ok_or(())?;
    let mut f = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(DevinLocalState::default()),
        Err(_) => return Err(()),
    };
    let mut raw = String::new();
    f.read_to_string(&mut raw).map_err(|_| ())?;
    serde_json::from_str(&raw).map_err(|_| ())
}

fn save_devin_local_state_checked(sid: &str, st: &DevinLocalState) -> Result<(), ()> {
    let path = devin_state_file_path(sid).ok_or(())?;
    let bytes = serde_json::to_vec(st).map_err(|_| ())?;
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    let mut f = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp)
        .map_err(|_| ())?;
    if f.write_all(&bytes).is_ok() && fs::rename(&tmp, &path).is_ok() {
        Ok(())
    } else {
        let _ = fs::remove_file(&tmp);
        Err(())
    }
}

fn remove_devin_local_state(sid: &str) {
    if let Some(path) = devin_state_file_path(sid) {
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(path.with_extension("lock"));
    }
}

fn devin_permission_mode_for_input(input: &DevinHookInput) -> String {
    input
        .permission_mode
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .or_else(|| {
            env::var("DEVIN_PERMISSION_MODE")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| "normal".to_string())
}

fn devin_daemon_sock_path() -> Option<PathBuf> {
    if let Ok(explicit) = env::var("CALLYARD_DEVIN_DAEMON_SOCK")
        && !explicit.trim().is_empty()
    {
        return Some(PathBuf::from(explicit));
    }
    let data_home = env::var("XDG_DATA_HOME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            env::var("HOME")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .map(|h| PathBuf::from(h).join(".local/share"))
        })?;
    Some(data_home.join("devin/cli/daemon/daemon.sock"))
}

fn devin_endpoint_meta(cwd: &str) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    map.insert(
        "cwd".to_string(),
        serde_json::Value::String(cwd.to_string()),
    );
    if let Some(sock) = devin_daemon_sock_path()
        && verify_devin_daemon_socket(&sock).is_ok()
    {
        map.insert(
            "devin_daemon_sock".to_string(),
            serde_json::Value::String(sock.to_string_lossy().into_owned()),
        );
    }
    serde_json::Value::Object(map)
}

fn handle_devin_hook(
    event: &str,
    raw_stdin: &str,
    deadline: Instant,
) -> (&'static str, serde_json::Value, Option<(String, i64, i64)>) {
    let client = BrokerClient::for_hook_from_env();
    handle_devin_hook_with_client(event, raw_stdin, deadline, &client)
}

#[allow(clippy::too_many_lines)]
fn handle_devin_hook_with_client(
    event: &str,
    raw_stdin: &str,
    deadline: Instant,
    hook_client: &BrokerClient,
) -> (&'static str, serde_json::Value, Option<(String, i64, i64)>) {
    let input: DevinHookInput = serde_json::from_str(raw_stdin).unwrap_or_default();
    let Some(sid) = input
        .session_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return ("no_sid", serde_json::json!({}), None);
    };

    let cwd = input
        .cwd
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(ToString::to_string)
        .or_else(|| {
            env::var("DEVIN_PROJECT_DIR")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })
        .unwrap_or_else(|| {
            env::current_dir()
                .map_or_else(|_| ".".to_string(), |p| p.to_string_lossy().into_owned())
        });
    let endpoint_meta = devin_endpoint_meta(&cwd);
    let perm_mode = devin_permission_mode_for_input(&input);

    match event.to_ascii_lowercase().as_str() {
        "session-start" => {
            if input.has_explicit_subagent_id() {
                return ("subagent_ignored", serde_json::json!({}), None);
            }
            // `L3`: Clear any stale subagent tracking left by an earlier crash mid-subagent.
            if let Ok(_guard) = lock_devin_local_state(sid) {
                let mut st = load_devin_local_state_checked(sid).unwrap_or_default();
                if !st.active_subagents.is_empty() || !st.active_background_subagents.is_empty() {
                    st.active_subagents.clear();
                    st.active_background_subagents.clear();
                    let _ = save_devin_local_state_checked(sid, &st);
                }
            }
            let _ = register_on_hook_client(
                hook_client,
                "devin",
                sid,
                &cwd,
                &perm_mode,
                input.model.as_deref(),
                endpoint_meta,
                Some("startup"),
                None,
                deadline,
            );
            ("session_start", serde_json::json!({}), None)
        }
        "session-end" => {
            if input.has_explicit_subagent_id() {
                return ("subagent_ignored", serde_json::json!({}), None);
            }
            remove_devin_local_state(sid);
            let reason = input
                .reason
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("other")
                .to_string();
            let root_pid =
                find_harness_ancestor_pid(current_ppid(), "devin").unwrap_or_else(current_ppid);
            let req = RpcRequest::new(
                None,
                CallerClaim {
                    harness: Some("devin".to_string()),
                    native_session_id: Some(sid.to_string()),
                    ..CallerClaim::default()
                },
                RpcMethod::SessionEnd {
                    harness: "devin".to_string(),
                    native_session_id: sid.to_string(),
                    reason,
                    root_pid,
                    agent_id: input.agent_id.clone(),
                },
            );
            let _ = hook_client.call_within_deadline(&req, deadline);
            ("session_end", serde_json::json!({}), None)
        }
        "user-prompt-submit" => {
            if input.has_explicit_subagent_id() {
                return ("subagent_ignored", serde_json::json!({}), None);
            }
            let prompt_text = input.prompt.as_deref().unwrap_or("");
            let mut observed_delivery = false;
            if let Some((short_id, envelope_sha256)) = extract_incoming_envelope_sha256(prompt_text)
            {
                let corr = input
                    .prompt_id
                    .clone()
                    .unwrap_or_else(|| format!("devin-ups-{}", Uuid::now_v7().simple()));
                let obs_req = RpcRequest::new(
                    None,
                    CallerClaim {
                        harness: Some("devin".to_string()),
                        native_session_id: Some(sid.to_string()),
                        ..CallerClaim::default()
                    },
                    RpcMethod::ObservePrompt {
                        harness: "devin".to_string(),
                        native_session_id: sid.to_string(),
                        short_id,
                        envelope_sha256,
                        native_corr_id: corr,
                    },
                );
                if let Ok(RpcResult::PromptObserved {
                    resolved_delivery_id: Some(_),
                    ..
                }) = hook_client.call_within_deadline(&obs_req, deadline)
                {
                    observed_delivery = true;
                }
            }

            let state_req = RpcRequest::new(
                None,
                CallerClaim {
                    harness: Some("devin".to_string()),
                    native_session_id: Some(sid.to_string()),
                    ..CallerClaim::default()
                },
                RpcMethod::ReportAttachmentState {
                    harness: "devin".to_string(),
                    native_session_id: sid.to_string(),
                    attachment_id: None,
                    state: "working".to_string(),
                    agent_id: input.agent_id.clone(),
                },
            );
            let _ = hook_client.call_within_deadline(&state_req, deadline);

            let has_inline_guidance =
                prompt_text.contains("Callyard standing guidance (post-compaction reminder):");
            if has_inline_guidance && observed_delivery {
                // `H3`: If ACP delivery settled `Unknown` before `ObservePrompt` promoted it,
                // acknowledge the already-prepended guidance here so Mail #2 does not re-prepend it.
                let chk_req = RpcRequest::new(
                    None,
                    CallerClaim {
                        harness: Some("devin".to_string()),
                        native_session_id: Some(sid.to_string()),
                        ..CallerClaim::default()
                    },
                    RpcMethod::CheckGuidance {
                        harness: "devin".to_string(),
                        native_session_id: sid.to_string(),
                        attachment_id: String::new(),
                    },
                );
                if let Ok(RpcResult::GuidanceCheck {
                    restore_guidance: true,
                    compaction_epoch,
                    membership_epoch,
                    ..
                }) = hook_client.call_within_deadline(&chk_req, deadline)
                {
                    let ack_req = RpcRequest::new(
                        None,
                        CallerClaim {
                            harness: Some("devin".to_string()),
                            native_session_id: Some(sid.to_string()),
                            ..CallerClaim::default()
                        },
                        RpcMethod::AckGuidance {
                            harness: "devin".to_string(),
                            native_session_id: sid.to_string(),
                            attachment_id: String::new(),
                            epoch: compaction_epoch,
                            membership_epoch,
                        },
                    );
                    let _ = hook_client.call_within_deadline(&ack_req, deadline);
                }
            } else if !has_inline_guidance {
                // If guidance is pending on a manual turn, inject via `additionalContext` and
                // defer `AckGuidance` until AFTER hook stdout flushes (`L1`).
                let chk_req = RpcRequest::new(
                    None,
                    CallerClaim {
                        harness: Some("devin".to_string()),
                        native_session_id: Some(sid.to_string()),
                        ..CallerClaim::default()
                    },
                    RpcMethod::CheckGuidance {
                        harness: "devin".to_string(),
                        native_session_id: sid.to_string(),
                        attachment_id: String::new(),
                    },
                );
                if let Ok(RpcResult::GuidanceCheck {
                    restore_guidance: true,
                    compaction_epoch,
                    membership_epoch,
                    guidance_text,
                    ..
                }) = hook_client.call_within_deadline(&chk_req, deadline)
                {
                    let g = guidance_text
                        .as_deref()
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or(STANDING_GUIDANCE);
                    return (
                        "ups_guidance",
                        devin_additional_context_output("UserPromptSubmit", g),
                        Some((sid.to_string(), compaction_epoch, membership_epoch)),
                    );
                }
            }
            ("user_prompt_submit", serde_json::json!({}), None)
        }
        "pre-tool-use" => {
            let lock_res = lock_devin_local_state(sid);
            let state_res = lock_res
                .as_ref()
                .ok()
                .and_then(|_| load_devin_local_state_checked(sid).ok());
            // `H2`: Fail closed if state lock/read/parse failed so corruption cannot bypass subagent denial.
            let subagent_active = match &state_res {
                Some(st) => {
                    !st.active_subagents.is_empty() || !st.active_background_subagents.is_empty()
                }
                None => true,
            };
            let self_bin = env::current_exe().ok();
            match classify_devin_pre_tool_use(&input, subagent_active, self_bin.as_deref()) {
                DevinPreToolDecision::Ignore => ("ignored", serde_json::json!({}), None),
                DevinPreToolDecision::TrackSubagentStart {
                    tool_use_id,
                    is_background,
                } => {
                    if let (Ok(_guard), Some(mut st)) = (lock_res, state_res) {
                        let list = if is_background {
                            &mut st.active_background_subagents
                        } else {
                            &mut st.active_subagents
                        };
                        if !list.contains(&tool_use_id) {
                            list.push(tool_use_id);
                            if list.len() > 32 {
                                list.remove(0);
                            }
                            if save_devin_local_state_checked(sid, &st).is_err() {
                                return (
                                    "subagent_state_err",
                                    devin_deny_output(
                                        "callyard: failed to persist subagent state (fail-closed)",
                                    ),
                                    None,
                                );
                            }
                        }
                    } else {
                        return (
                            "subagent_state_err",
                            devin_deny_output(
                                "callyard: failed to lock/load subagent state (fail-closed)",
                            ),
                            None,
                        );
                    }
                    ("subagent_tracked", serde_json::json!({}), None)
                }
                DevinPreToolDecision::Deny { reason } => {
                    let tag = if subagent_active || input.has_explicit_subagent_id() {
                        "subagent_denied"
                    } else {
                        "denied"
                    };
                    (tag, devin_deny_output(&reason), None)
                }
                DevinPreToolDecision::RelayRootCommand { argv } => {
                    drop(lock_res);
                    let (mutating, method) = match parse_relayed_callyard_argv(&argv) {
                        Ok(m) => m,
                        Err(msg) => return ("parse_rejected", devin_deny_output(&msg), None),
                    };

                    let op_id = mutating.then(|| format!("op-{}", Uuid::now_v7().simple()));
                    let tool_use_id = input
                        .tool_use_id
                        .clone()
                        .unwrap_or_else(|| format!("tu-{}", Uuid::now_v7().simple()));
                    let req = RpcRequest::new(
                        op_id,
                        CallerClaim {
                            harness: Some("devin".to_string()),
                            native_session_id: Some(sid.to_string()),
                            tool_use_id: Some(tool_use_id),
                            ..CallerClaim::default()
                        },
                        method,
                    );

                    let mut res = hook_client.call_within_deadline(&req, deadline);
                    if matches!(
                        &res,
                        Err(ClientError::Broker(err)) if err.code == ErrorCode::StaleAttachment
                    ) {
                        if let Err(reg_err) = register_on_hook_client(
                            hook_client,
                            "devin",
                            sid,
                            &cwd,
                            &perm_mode,
                            input.model.as_deref(),
                            endpoint_meta,
                            Some("startup"),
                            None,
                            deadline,
                        ) {
                            return (
                                "reg_failed",
                                devin_relay_updated_input_output(
                                    input.tool_input.as_ref(),
                                    &format!(
                                        "callyard relay failed (session registration): {reg_err}"
                                    ),
                                    false,
                                ),
                                None,
                            );
                        }
                        res = hook_client.call_within_deadline(&req, deadline);
                    }

                    match res {
                        Ok(val) => (
                            "relayed",
                            devin_relay_updated_input_output(
                                input.tool_input.as_ref(),
                                &crate::format_rpc_result(&val),
                                true,
                            ),
                            None,
                        ),
                        Err(err) => (
                            "relay_error",
                            devin_relay_updated_input_output(
                                input.tool_input.as_ref(),
                                &err.to_string(),
                                false,
                            ),
                            None,
                        ),
                    }
                }
            }
        }
        "post-tool-use" => {
            let tool_name = input
                .tool_name
                .as_deref()
                .map_or("", str::trim)
                .to_ascii_lowercase();
            if tool_name == "run_subagent" {
                if let Ok(_guard) = lock_devin_local_state(sid)
                    && let Ok(mut st) = load_devin_local_state_checked(sid)
                {
                    // `H2`: Only remove the exact matching foreground `tool_use_id`; NEVER pop an
                    // unrelated subagent's entry and NEVER clear `active_background_subagents` here.
                    if let Some(tid) = input
                        .tool_use_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        let before = st.active_subagents.len();
                        st.active_subagents.retain(|x| x != tid);
                        if st.active_subagents.len() != before {
                            let _ = save_devin_local_state_checked(sid, &st);
                        }
                    } else if st.active_subagents.iter().any(|x| x == "run_subagent") {
                        st.active_subagents.retain(|x| x != "run_subagent");
                        let _ = save_devin_local_state_checked(sid, &st);
                    }
                }
                return ("subagent_ended", serde_json::json!({}), None);
            }
            if input.has_explicit_subagent_id() {
                return ("subagent_ignored", serde_json::json!({}), None);
            }
            let subagent_active = lock_devin_local_state(sid)
                .ok()
                .and_then(|_g| load_devin_local_state_checked(sid).ok())
                .is_none_or(|st| {
                    !st.active_subagents.is_empty() || !st.active_background_subagents.is_empty()
                });
            if subagent_active {
                return ("subagent_tool_ignored", serde_json::json!({}), None);
            }
            if !matches!(tool_name.as_str(), "exec" | "bash" | "shell") {
                return ("ignored", serde_json::json!({}), None);
            }
            let actual_outcome = extract_post_tool_outcome(raw_stdin);
            let method = if let Some(tid) = input
                .tool_use_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                RpcMethod::CorrelateToolResult {
                    harness: "devin".to_string(),
                    native_session_id: sid.to_string(),
                    attachment_id: None,
                    tool_use_id: tid.to_string(),
                    outcome: actual_outcome,
                    state: "working".to_string(),
                    agent_id: input.agent_id.clone(),
                }
            } else {
                RpcMethod::ReportAttachmentState {
                    harness: "devin".to_string(),
                    native_session_id: sid.to_string(),
                    attachment_id: None,
                    state: "working".to_string(),
                    agent_id: input.agent_id.clone(),
                }
            };
            let req = RpcRequest::new(
                None,
                CallerClaim {
                    harness: Some("devin".to_string()),
                    native_session_id: Some(sid.to_string()),
                    ..CallerClaim::default()
                },
                method,
            );
            let _ = hook_client.call_within_deadline(&req, deadline);
            ("post_tool_working", serde_json::json!({}), None)
        }
        "subagent-stop" => {
            if let Ok(_guard) = lock_devin_local_state(sid)
                && let Ok(mut st) = load_devin_local_state_checked(sid)
            {
                let maybe_id = input
                    .tool_use_id
                    .as_deref()
                    .or(input.subagent_id.as_deref())
                    .or(input.agent_id.as_deref())
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                if let Some(id) = maybe_id {
                    let before_bg = st.active_background_subagents.len();
                    st.active_background_subagents.retain(|x| x != id);
                    st.active_subagents.retain(|x| x != id);
                    // If `SubagentStop` sends a subagent UUID rather than the launch `tool_use_id`,
                    // pop one background entry cleanly.
                    if st.active_background_subagents.len() == before_bg
                        && !st.active_background_subagents.is_empty()
                    {
                        st.active_background_subagents.remove(0);
                    }
                } else if !st.active_background_subagents.is_empty() {
                    st.active_background_subagents.remove(0);
                }
                let _ = save_devin_local_state_checked(sid, &st);
            }
            ("subagent_stop", serde_json::json!({}), None)
        }
        "stop" => {
            if input.has_explicit_subagent_id() {
                return ("subagent_ignored", serde_json::json!({}), None);
            }
            // Clear foreground `active_subagents` at turn boundary, while preserving any
            // `active_background_subagents` until `SubagentStop` (`M5.5 H2`).
            if let Ok(_guard) = lock_devin_local_state(sid)
                && let Ok(mut st) = load_devin_local_state_checked(sid)
                && !st.active_subagents.is_empty()
            {
                st.active_subagents.clear();
                let _ = save_devin_local_state_checked(sid, &st);
            }
            let req = RpcRequest::new(
                None,
                CallerClaim {
                    harness: Some("devin".to_string()),
                    native_session_id: Some(sid.to_string()),
                    ..CallerClaim::default()
                },
                RpcMethod::ReportAttachmentState {
                    harness: "devin".to_string(),
                    native_session_id: sid.to_string(),
                    attachment_id: None,
                    state: "idle".to_string(),
                    agent_id: input.agent_id.clone(),
                },
            );
            let _ = hook_client.call_within_deadline(&req, deadline);
            ("stop_idle", serde_json::json!({}), None)
        }
        "pre-compact" => ("pre_compact", serde_json::json!({}), None),
        "post-compact" => {
            if input.has_explicit_subagent_id() {
                return ("subagent_ignored", serde_json::json!({}), None);
            }
            let turn_id = input
                .turn_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
            let deduped = lock_devin_local_state(sid)
                .ok()
                .and_then(|_g| load_devin_local_state_checked(sid).ok())
                .is_some_and(|st| turn_id.is_some() && st.last_compact_turn_id == turn_id);
            if deduped {
                return ("post_compact_deduped", serde_json::json!({}), None);
            }
            let req = RpcRequest::new(
                None,
                CallerClaim {
                    harness: Some("devin".to_string()),
                    native_session_id: Some(sid.to_string()),
                    ..CallerClaim::default()
                },
                RpcMethod::RecordCompaction {
                    harness: "devin".to_string(),
                    native_session_id: sid.to_string(),
                    attachment_id: None,
                    agent_id: input.agent_id.clone(),
                },
            );
            if hook_client.call_within_deadline(&req, deadline).is_ok() {
                if turn_id.is_some()
                    && let Ok(_guard) = lock_devin_local_state(sid)
                    && let Ok(mut st) = load_devin_local_state_checked(sid)
                {
                    st.last_compact_turn_id = turn_id;
                    let _ = save_devin_local_state_checked(sid, &st);
                }
                ("post_compact", serde_json::json!({}), None)
            } else {
                ("post_compact_failed", serde_json::json!({}), None)
            }
        }
        _ => ("unknown_event", serde_json::json!({}), None),
    }
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct AgyLocalState {
    #[serde(default)]
    detected_checkpoint_count: usize,
    #[serde(default)]
    recorded_checkpoint_count: usize,
    #[serde(default)]
    checkpoint_offset: u64,
    #[serde(default)]
    checkpoint_inode: u64,
    #[serde(default)]
    pending_unsynced_compaction: bool,
    #[serde(default)]
    pending_local_guidance: bool,
    #[serde(default)]
    locally_guided_awaiting_stop: bool,
    #[serde(default)]
    locally_guided_pending_ack: bool,
    #[serde(default)]
    locally_guided_covered_offset: u64,
    #[serde(default)]
    locally_guided_covered_inode: u64,
    #[serde(default)]
    joined_confirmed: bool,
    #[serde(default)]
    pending_guidance_epoch: Option<i64>,
    #[serde(default)]
    pending_guidance_membership_epoch: Option<i64>,
    #[serde(default)]
    pending_fallback_delivery_id: Option<String>,
    #[serde(default)]
    pending_fallback_attempt_id: Option<String>,
    #[serde(default)]
    pending_fallback_short_id: Option<String>,
    #[serde(default)]
    pending_fallback_envelope_sha256: Option<String>,
    #[serde(default)]
    pending_fallback_step_index: Option<i64>,
    #[serde(default)]
    pending_fallback_scan_offset: u64,
    #[serde(default)]
    pending_fallback_confirmed_locally: bool,
    #[serde(default)]
    last_slash_step_index: Option<i64>,
    #[serde(default)]
    last_slash_input_sha256: Option<String>,
    #[serde(default)]
    observed_short_ids: Vec<String>,
}

impl AgyLocalState {
    fn clear_pending_fallback(&mut self) {
        self.pending_fallback_delivery_id = None;
        self.pending_fallback_attempt_id = None;
        self.pending_fallback_short_id = None;
        self.pending_fallback_envelope_sha256 = None;
        self.pending_fallback_step_index = None;
        self.pending_fallback_scan_offset = 0;
        self.pending_fallback_confirmed_locally = false;
    }
}

fn is_terminal_fallback_broker_err(err: &ClientError) -> bool {
    matches!(
        err,
        ClientError::Broker(e)
            if matches!(
                e.code,
                ErrorCode::NotFound | ErrorCode::Forbidden | ErrorCode::BadRequest
            )
    )
}

#[cfg(test)]
thread_local! {
    static TEST_AGY_STATE_DIR: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}

/// Always stores `agy` hook cursor state inside the private `0700` Callyard **state** directory
/// (`~/.local/state/callyard/agy-hook-state/`, NEVER `/tmp` which `agy --sandbox` can write to
/// per `ADR-0007` / `Opus H3`, and NEVER `artifactDirectoryPath` per `O-H2`)!
/// Unit tests inject a disposable temp root via `TEST_AGY_STATE_DIR` (`Astra M7`).
fn agy_state_file_path(_hook_client: &BrokerClient, cid: &str) -> PathBuf {
    let short_hash = &sha256_hex(cid.as_bytes())[..16];
    #[cfg(test)]
    if let Some(override_root) = TEST_AGY_STATE_DIR.with(|c| c.borrow().clone()) {
        return override_root
            .join("agy-hook-state")
            .join(format!("agy-state-{short_hash}.json"));
    }
    default_state_dir()
        .join("agy-hook-state")
        .join(format!("agy-state-{short_hash}.json"))
}

fn load_agy_local_state(path: &Path) -> AgyLocalState {
    let Ok(mut f) = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
    else {
        return AgyLocalState::default();
    };
    let mut s = String::new();
    if f.read_to_string(&mut s).is_err() {
        return AgyLocalState::default();
    }
    serde_json::from_str::<AgyLocalState>(&s).unwrap_or_default()
}

/// Atomically persists `AgyLocalState` inside a verified `0700` non-symlink state directory using
/// `O_NOFOLLOW | O_CREAT | O_EXCL` + mode `0600` + random temp filename (`Opus H3`, `Astra M6`).
fn save_agy_local_state(path: &Path, state: &AgyLocalState) -> io::Result<()> {
    let Some(parent) = path.parent() else {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "agy state path has no parent",
        ));
    };
    if let Some(grandparent) = parent.parent()
        && let Err(e) = fs::symlink_metadata(grandparent)
        && e.kind() == ErrorKind::NotFound
    {
        ensure_socket_dir(grandparent)?;
    }
    ensure_socket_dir(parent)?;
    if fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "refusing to replace symlinked agy state file",
        ));
    }
    let bytes = serde_json::to_vec(state)
        .map_err(|e| io::Error::new(ErrorKind::InvalidData, e.to_string()))?;
    let tmp_name = format!(
        ".tmp-{}-{}.json",
        std::process::id(),
        Uuid::now_v7().simple()
    );
    let tmp = parent.join(tmp_name);
    let mut fh = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp)?;
    if let Err(err) = fh.write_all(&bytes).and_then(|()| fh.sync_all()) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    drop(fh);
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

/// Non-secret `agy` metadata persisted to SQLite (`O-M4`, `O-M5`, `Opus LOW`: NEVER stores
/// `csrf_token`, `ls_address`, or caller-controlled `agentapi_bin` in SQLite!).
fn agy_endpoint_meta(input: &AgyHookInput) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    if let Some(tp) = input.transcript_path.as_deref() {
        map.insert(
            "transcript_path".to_string(),
            serde_json::Value::String(tp.to_string()),
        );
    }
    if let Some(ad) = input.artifact_directory_path.as_deref() {
        map.insert(
            "artifact_directory_path".to_string(),
            serde_json::Value::String(ad.to_string()),
        );
    }
    serde_json::Value::Object(map)
}
fn default_agy_config_path() -> Option<PathBuf> {
    env::var("HOME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(|h| PathBuf::from(h).join(".gemini/config/config.json"))
}

fn handle_agy_hook(
    event: &str,
    raw_stdin: &str,
    deadline: Instant,
) -> (&'static str, serde_json::Value) {
    let source_meta = env::var("ANTIGRAVITY_SOURCE_METADATA").ok();
    let agy_cfg = default_agy_config_path();
    handle_agy_hook_with_client_and_config(
        event,
        raw_stdin,
        source_meta.as_deref(),
        agy_cfg.as_deref(),
        deadline,
        &BrokerClient::for_hook_from_env(),
    )
}

#[cfg_attr(not(test), allow(dead_code))]
fn handle_agy_hook_with_client(
    event: &str,
    raw_stdin: &str,
    source_metadata_env: Option<&str>,
    deadline: Instant,
    hook_client: &BrokerClient,
) -> (&'static str, serde_json::Value) {
    handle_agy_hook_with_client_and_config(
        event,
        raw_stdin,
        source_metadata_env,
        None,
        deadline,
        hook_client,
    )
}

#[allow(clippy::too_many_lines)]
fn handle_agy_hook_with_client_and_config(
    event: &str,
    raw_stdin: &str,
    source_metadata_env: Option<&str>,
    agy_config: Option<&Path>,
    deadline: Instant,
    hook_client: &BrokerClient,
) -> (&'static str, serde_json::Value) {
    let input: AgyHookInput = serde_json::from_str(raw_stdin).unwrap_or_default();
    let Some(cid) = input
        .conversation_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return ("no_cid", serde_json::json!({}));
    };

    match event.to_ascii_lowercase().as_str() {
        "session-start" => {
            if input.is_subagent(source_metadata_env) {
                return ("subagent_ignored", serde_json::json!({}));
            }
            let _ = register_on_hook_client_with_agy(
                hook_client,
                "agy",
                cid,
                input.effective_cwd(),
                "default",
                input.model_name.as_deref(),
                agy_endpoint_meta(&input),
                None,
                None,
                agy_config,
                deadline,
            );
            ("session_start", serde_json::json!({}))
        }
        "pre-tool-use" => {
            let self_bin = env::current_exe().ok();
            match classify_agy_pre_tool_use(&input, self_bin.as_deref(), source_metadata_env) {
                AgyPreToolDecision::Ignore => ("ignored", serde_json::json!({})),
                AgyPreToolDecision::Deny { reason } => ("denied", agy_deny_output(&reason)),
                AgyPreToolDecision::AuthorizeRootCall {
                    argv,
                    command_sha256: _,
                } => {
                    let (mutating, parsed_method) = match parse_relayed_callyard_argv(&argv) {
                        Ok(m) => m,
                        Err(msg) => {
                            return (
                                "parse_rejected",
                                agy_deny_output(&format!("callyard hook rejected command: {msg}")),
                            );
                        }
                    };
                    // Require a real `toolCall.id` from the hook payload or `ANTIGRAVITY_SOURCE_METADATA`
                    // (fail closed instead of fabricating a random ID on `PreToolUse`, `O-L1`).
                    let Some(tool_use_id) = input.resolved_tool_call_id(source_metadata_env) else {
                        return (
                            "missing_tool_call_id",
                            agy_deny_output(
                                "callyard hook denied call: missing required `toolCall.id` (`ADR-0009`)",
                            ),
                        );
                    };
                    let root_pid = find_harness_ancestor_pid(current_ppid(), "agy")
                        .unwrap_or_else(current_ppid);
                    let (sandbox_mode, _) = derive_real_sandbox_and_permission_with_agy(
                        "agy",
                        root_pid,
                        input.effective_cwd(),
                        "default",
                        agy_config,
                    );

                    // Under `agy --sandbox`, run outside-sandbox UDS relay (`ADR-0005`) so the
                    // command works cleanly without network access inside the sandbox AND relays
                    // transient RAM-only LS credentials when present (`Opus M2`)!
                    if sandbox_mode == "sandbox" {
                        let op_id = mutating.then(|| format!("op-{}", Uuid::now_v7().simple()));
                        let agy_ls_address = env::var("ANTIGRAVITY_LS_ADDRESS")
                            .ok()
                            .filter(|s| !s.trim().is_empty());
                        let agy_csrf_token = env::var("ANTIGRAVITY_CSRF_TOKEN")
                            .ok()
                            .filter(|s| !s.trim().is_empty());
                        let req = RpcRequest::new(
                            op_id,
                            CallerClaim {
                                harness: Some("agy".to_string()),
                                native_session_id: Some(cid.to_string()),
                                tool_use_id: Some(tool_use_id),
                                agy_ls_address,
                                agy_csrf_token,
                                ..CallerClaim::default()
                            },
                            parsed_method,
                        );
                        let mut res = hook_client.call_within_deadline(&req, deadline);
                        if matches!(
                            &res,
                            Err(ClientError::Broker(err)) if err.code == ErrorCode::StaleAttachment
                        ) {
                            if let Err(reg_err) = register_on_hook_client_with_agy(
                                hook_client,
                                "agy",
                                cid,
                                input.effective_cwd(),
                                "default",
                                input.model_name.as_deref(),
                                agy_endpoint_meta(&input),
                                None,
                                None,
                                agy_config,
                                deadline,
                            ) {
                                return (
                                    "reg_failed",
                                    agy_relay_output(
                                        &format!(
                                            "callyard relay failed (session registration): {reg_err}"
                                        ),
                                        false,
                                    ),
                                );
                            }
                            res = hook_client.call_within_deadline(&req, deadline);
                        }
                        return match res {
                            Ok(val) => (
                                "relayed",
                                agy_relay_output(&crate::format_rpc_result(&val), true),
                            ),
                            Err(err) => ("relay_error", agy_relay_output(&err.to_string(), false)),
                        };
                    }

                    // Default unsandboxed mode: mint single-use call ticket bound to canonical
                    // `RpcMethod` digest + `toolCall.id` (`ADR-0008`, `ADR-0009`).
                    let command_sha256 = match canonical_request_digest(&parsed_method) {
                        Ok(d) => d,
                        Err(err) => {
                            return (
                                "digest_error",
                                agy_deny_output(&format!("callyard hook digest error: {err}")),
                            );
                        }
                    };
                    let make_auth_req = || {
                        RpcRequest::new(
                            None,
                            CallerClaim {
                                harness: Some("agy".to_string()),
                                native_session_id: Some(cid.to_string()),
                                ..CallerClaim::default()
                            },
                            RpcMethod::AuthorizeCall {
                                harness: "agy".to_string(),
                                native_session_id: cid.to_string(),
                                attachment_id: None,
                                tool_use_id: tool_use_id.clone(),
                                command_sha256: command_sha256.clone(),
                                agent_id: None,
                                ttl_secs: Some(60),
                            },
                        )
                    };
                    let mut res = hook_client.call_within_deadline(&make_auth_req(), deadline);
                    if matches!(
                        &res,
                        Err(ClientError::Broker(err)) if err.code == ErrorCode::StaleAttachment
                    ) {
                        if let Err(reg_err) = register_on_hook_client_with_agy(
                            hook_client,
                            "agy",
                            cid,
                            input.effective_cwd(),
                            "default",
                            input.model_name.as_deref(),
                            agy_endpoint_meta(&input),
                            None,
                            None,
                            agy_config,
                            deadline,
                        ) {
                            return (
                                "reg_failed",
                                agy_deny_output(&format!(
                                    "callyard hook failed closed (session registration): {reg_err}"
                                )),
                            );
                        }
                        res = hook_client.call_within_deadline(&make_auth_req(), deadline);
                    }
                    let callyard_bin = self_bin
                        .unwrap_or_else(|| PathBuf::from("callyard"))
                        .to_string_lossy()
                        .into_owned();
                    match res {
                        Ok(RpcResult::CallTicket { ticket, .. }) => (
                            "ticket_minted",
                            agy_inject_ticket_output(&callyard_bin, &ticket, &argv),
                        ),
                        Ok(_) => (
                            "unexpected_resp",
                            agy_deny_output(
                                "callyard hook: unexpected response while minting call ticket",
                            ),
                        ),
                        Err(err) => (
                            "auth_denied",
                            agy_deny_output(&format!(
                                "callyard hook denied call authorization: {err}"
                            )),
                        ),
                    }
                }
            }
        }
        "post-tool-use" => {
            if input.is_subagent(source_metadata_env) {
                return ("subagent_ignored", serde_json::json!({}));
            }
            let actual_outcome = extract_post_tool_outcome(raw_stdin);
            let method = if let Some(tid) = input
                .tool_call
                .as_ref()
                .and_then(|tc| tc.id.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                RpcMethod::CorrelateToolResult {
                    harness: "agy".to_string(),
                    native_session_id: cid.to_string(),
                    attachment_id: None,
                    tool_use_id: tid.to_string(),
                    outcome: actual_outcome,
                    state: "working".to_string(),
                    agent_id: None,
                }
            } else {
                RpcMethod::ReportAttachmentState {
                    harness: "agy".to_string(),
                    native_session_id: cid.to_string(),
                    attachment_id: None,
                    state: "working".to_string(),
                    agent_id: None,
                }
            };
            let req = RpcRequest::new(
                None,
                CallerClaim {
                    harness: Some("agy".to_string()),
                    native_session_id: Some(cid.to_string()),
                    ..CallerClaim::default()
                },
                method,
            );
            let _ = hook_client.call_within_deadline(&req, deadline);
            ("post_tool_working", serde_json::json!({}))
        }
        "pre-invocation" => {
            if input.is_subagent(source_metadata_env) {
                return ("subagent_ignored", serde_json::json!({}));
            }
            let invocation_num = input.strict_invocation_num();
            let Some(inv_n) = invocation_num.filter(|&n| n >= 0) else {
                return ("non_zero_invocation", serde_json::json!({}));
            };
            let is_turn_start = inv_n == 0;

            let state_path = agy_state_file_path(hook_client, cid);
            let mut local_state = load_agy_local_state(&state_path);

            // 1. Deterministic zero-token `/callyard <args...>` interception (`M5-01`, `O-H3`, `A-M4`, `Astra M6`):
            //    - Bare `/callyard` falls through to `SKILL.md` for suggestion.
            //    - Also intercepts mid-turn queued `/callyard <args...>` when `invocationNum > 0`,
            //      strictly gated on a brand-new concrete non-`SYSTEM_MESSAGE` transcript step so
            //      an already-handled slash or `agentapi` wake-up can NEVER re-fire.
            //    - Guard against `agy` echoing a stale `lastUserInput` on a subsequent `agentapi`
            //      `SYSTEM_MESSAGE` wake-up turn (`O-H3`, `Astra M6`): require EITHER a concrete
            //      non-`SYSTEM_MESSAGE` transcript step (`latest_step.is_some()`) OR brand-new
            //      turn 0 (`is_turn_start && initial_num_steps == Some(0)` with unseen input digest).
            let slash_parse = parse_agy_preinvocation_slash(input.last_user_input.as_deref());
            if matches!(
                slash_parse,
                AgySlashParse::Parsed(_) | AgySlashParse::Malformed(_)
            ) {
                let latest_step = input
                    .transcript_path
                    .as_deref()
                    .and_then(|tp| latest_agy_transcript_input_step(Path::new(tp)));
                let trimmed_input = input.last_user_input.as_deref().unwrap_or("").trim();
                let raw_input_sha = sha256_hex(trimmed_input.as_bytes());
                let (can_treat_as_fresh_slash, cur_step_idx) = match latest_step.as_ref() {
                    Some(step) if step.step_type == "SYSTEM_MESSAGE" => (false, step.step_index),
                    Some(step) if step.step_type == "USER_INPUT" && step.step_index >= 0 => {
                        let content_matches = if is_turn_start {
                            step.content.is_empty() || step.content.contains(trimmed_input)
                        } else {
                            // Mid-turn queued slash (`invocationNum > 0`): require explicit
                            // transcript content match so a stale `lastUserInput` never re-fires!
                            !trimmed_input.is_empty() && step.content.contains(trimmed_input)
                        };
                        (
                            content_matches
                                && local_state.last_slash_step_index != Some(step.step_index),
                            step.step_index,
                        )
                    }
                    _ => {
                        // Transcript absent: ONLY allow fresh slash on brand-new turn 0 (`invocationNum == 0`
                        // and `initial_num_steps == Some(0)`) whose exact input digest was not already executed!
                        let is_turn_zero = is_turn_start && input.initial_num_steps == Some(0);
                        let fresh = is_turn_zero
                            && local_state.last_slash_step_index != Some(0)
                            && local_state.last_slash_input_sha256.as_deref()
                                != Some(raw_input_sha.as_str());
                        (fresh, 0)
                    }
                };
                if can_treat_as_fresh_slash {
                    local_state.last_slash_step_index = Some(cur_step_idx);
                    local_state.last_slash_input_sha256 = Some(raw_input_sha);
                    let _ = save_agy_local_state(&state_path, &local_state);
                    let out_msg = match slash_parse {
                        AgySlashParse::Malformed(err) => format!("callyard: {err}"),
                        AgySlashParse::Parsed(slash_args) => {
                            match parse_relayed_callyard_argv(&slash_args) {
                                Ok((mutating, method)) => {
                                    let op_id =
                                        mutating.then(|| format!("op-{}", Uuid::now_v7().simple()));
                                    let req = RpcRequest::new(
                                        op_id,
                                        CallerClaim {
                                            harness: Some("agy".to_string()),
                                            native_session_id: Some(cid.to_string()),
                                            tool_use_id: Some(format!(
                                                "preinv-{cid}-step-{cur_step_idx}"
                                            )),
                                            ..CallerClaim::default()
                                        },
                                        method,
                                    );
                                    let mut res = hook_client.call_within_deadline(&req, deadline);
                                    if matches!(
                                        &res,
                                        Err(ClientError::Broker(err)) if err.code == ErrorCode::StaleAttachment
                                    ) && register_on_hook_client_with_agy(
                                        hook_client,
                                        "agy",
                                        cid,
                                        input.effective_cwd(),
                                        "default",
                                        input.model_name.as_deref(),
                                        agy_endpoint_meta(&input),
                                        None,
                                        None,
                                        agy_config,
                                        deadline,
                                    )
                                    .is_ok()
                                    {
                                        res = hook_client.call_within_deadline(&req, deadline);
                                    }
                                    match res {
                                        Ok(val) => crate::format_rpc_result(&val),
                                        Err(err) => format!("callyard: {err}"),
                                    }
                                }
                                Err(msg) => format!("callyard: {msg}"),
                            }
                        }
                        _ => unreachable!(),
                    };
                    return (
                        "slash_terminated",
                        agy_preinvocation_output(&[], Some(&out_msg)),
                    );
                }
            }

            // Enforce strict `invocationNum === 0` integer check (`ADR-0009`) for guidance/fallback injection.
            if !is_turn_start {
                return ("non_zero_invocation", serde_json::json!({}));
            }

            let mut state_dirty = false;
            let mut system_messages: Vec<String> = Vec::new();
            let mut injected_fallback = false;
            let mut injected_guidance = false;

            // Helper: call broker with one transparent `StaleAttachment` / `Forbidden` / `PeerPidMismatch`
            // re-registration attempt (`O-M10`, two-window `obs-*` observer recording on `agy --resume`).
            let call_with_rereg = |req: &RpcRequest| -> Result<RpcResult, ClientError> {
                let res = hook_client.call_within_deadline(req, deadline);
                if matches!(
                    &res,
                    Err(ClientError::Broker(err))
                        if err.code == ErrorCode::StaleAttachment
                            || err.code == ErrorCode::Forbidden
                            || err.code == ErrorCode::PeerPidMismatch
                ) && register_on_hook_client(
                    hook_client,
                    "agy",
                    cid,
                    input.effective_cwd(),
                    "default",
                    input.model_name.as_deref(),
                    agy_endpoint_meta(&input),
                    None,
                    None,
                    deadline,
                )
                .is_ok()
                {
                    return hook_client.call_within_deadline(req, deadline);
                }
                res
            };

            // 2. Incrementally detect new `CHECKPOINT` compaction transitions past 16 MiB within
            //    the 150 ms hook deadline, persisting `detected_checkpoint_count` SEPARATELY from
            //    `recorded_checkpoint_count` AND preserving `pending_local_guidance` across BOTH
            //    transcript rotation/replacement and failed RPCs (`ADR-0009`, `Opus M1`, `Astra H5`)!
            let mut checkpoint_scan_incomplete = false;
            if let Some(tp) = input.transcript_path.as_deref() {
                // Reserve 25 ms headroom inside the 150 ms hook budget for RPCs and atomic state save (`Opus R6-L4`, `Astra R7-M4`).
                let cp_deadline = deadline
                    .checked_sub(Duration::from_millis(25))
                    .unwrap_or(deadline);
                let scan = callyard_harnesses::agy::count_agy_checkpoints_incremental_bounded(
                    Path::new(tp),
                    local_state.checkpoint_offset,
                    local_state.checkpoint_inode,
                    local_state.detected_checkpoint_count,
                    cp_deadline,
                );
                let (next_off, next_ino, cp_count) = (scan.next_offset, scan.inode, scan.count);
                checkpoint_scan_incomplete = !scan.completed;
                let transcript_replaced = local_state.checkpoint_inode != 0
                    && (next_ino != local_state.checkpoint_inode
                        || next_off < local_state.checkpoint_offset);
                if transcript_replaced {
                    // Transcript file rotated/replaced (`Astra H5`, `Astra R5-H4`, `Opus L3`):
                    // NEVER silently mark newly scanned checkpoints as recorded without a
                    // successful broker RPC, AND retain `pending_unsynced_compaction` even if the
                    // rotated file starts at 0 checkpoints so `RecordCompaction` still runs!
                    let had_unsynced = local_state.pending_unsynced_compaction
                        || local_state.detected_checkpoint_count
                            > local_state.recorded_checkpoint_count;
                    local_state.checkpoint_offset = next_off;
                    local_state.checkpoint_inode = next_ino;
                    local_state.detected_checkpoint_count = cp_count;
                    local_state.locally_guided_covered_offset = 0;
                    local_state.locally_guided_covered_inode = 0;
                    local_state.recorded_checkpoint_count = 0;
                    if cp_count > 0 || had_unsynced || local_state.pending_local_guidance {
                        local_state.pending_unsynced_compaction = true;
                        local_state.pending_local_guidance = true;
                        if cp_count > 0 {
                            local_state.locally_guided_awaiting_stop = false;
                            local_state.locally_guided_pending_ack = false;
                        }
                    }
                    state_dirty = true;
                } else if next_off != local_state.checkpoint_offset
                    || next_ino != local_state.checkpoint_inode
                    || cp_count != local_state.detected_checkpoint_count
                {
                    if cp_count > local_state.detected_checkpoint_count {
                        local_state.pending_unsynced_compaction = true;
                        // Only treat a newly discovered checkpoint as covered by a prior
                        // `locally_guided_pending_ack` if it ends within the transcript offset
                        // & inode captured at injection (`Opus R21-H2`, `Astra R21-H4`)!
                        let covered_by_prior_injection = local_state.locally_guided_pending_ack
                            && local_state.locally_guided_covered_inode != 0
                            && local_state.locally_guided_covered_inode == next_ino
                            && next_off <= local_state.locally_guided_covered_offset;
                        if !covered_by_prior_injection {
                            local_state.pending_local_guidance = true;
                            local_state.locally_guided_awaiting_stop = false;
                            local_state.locally_guided_pending_ack = false;
                        }
                    }
                    local_state.checkpoint_offset = next_off;
                    local_state.checkpoint_inode = next_ino;
                    local_state.detected_checkpoint_count = cp_count;
                    local_state.locally_guided_covered_offset = 0;
                    local_state.locally_guided_covered_inode = 0;
                    state_dirty = true;
                }
                if local_state.pending_unsynced_compaction
                    || local_state.detected_checkpoint_count > local_state.recorded_checkpoint_count
                {
                    let cmp_req = RpcRequest::new(
                        None,
                        CallerClaim {
                            harness: Some("agy".to_string()),
                            native_session_id: Some(cid.to_string()),
                            ..CallerClaim::default()
                        },
                        RpcMethod::RecordCompaction {
                            harness: "agy".to_string(),
                            native_session_id: cid.to_string(),
                            attachment_id: None,
                            agent_id: None,
                        },
                    );
                    if let Ok(RpcResult::CompactionRecorded {
                        compaction_epoch,
                        membership_epoch,
                        ..
                    }) = call_with_rereg(&cmp_req)
                    {
                        local_state.recorded_checkpoint_count =
                            local_state.detected_checkpoint_count;
                        local_state.pending_unsynced_compaction = false;
                        if compaction_epoch > 0 {
                            local_state.joined_confirmed = true;
                        }
                        if membership_epoch > 0 {
                            local_state.pending_guidance_membership_epoch = Some(membership_epoch);
                        }
                        state_dirty = true;
                    }
                }
            }

            // 3. Inject standing guidance BEFORE Mail #1 reaches the model; commit `/guidance-ack`
            //    strictly AFTER `Stop` (`ADR-0009`, `Astra R5-H3`, `Astra R5-H4`). Also fail-safe
            //    inject local guidance ONCE when `RecordCompaction` or `CheckGuidance` transiently
            //    fails for a joined session with a detected compaction (`Astra H5`), reconciling
            //    the ack strictly AFTER the originating `Stop` has run (`locally_guided_pending_ack`)
            //    so `PreInvocation` NEVER acknowledges before `Stop`!
            let check_req = RpcRequest::new(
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
            );
            match call_with_rereg(&check_req) {
                Ok(RpcResult::GuidanceCheck {
                    restore_guidance: true,
                    compaction_epoch,
                    membership_epoch,
                    is_joined,
                    guidance_text,
                    ..
                }) => {
                    local_state.joined_confirmed = is_joined || compaction_epoch > 0;
                    let same_guided_epoch = local_state
                        .pending_guidance_membership_epoch
                        .is_none_or(|m| m == membership_epoch)
                        && local_state
                            .pending_guidance_epoch
                            .is_none_or(|e| e >= compaction_epoch);
                    if !checkpoint_scan_incomplete
                        && local_state.locally_guided_pending_ack
                        && membership_epoch > 0
                        && same_guided_epoch
                    {
                        // Originating `Stop` ALREADY confirmed Turn #1 finished after guidance was
                        // injected (either outage local injection OR failed `Stop` ack, `Astra R5-H4`,
                        // `Opus R6-L5`): reconcile ack WITHOUT duplicating banner!
                        let ack_req = RpcRequest::new(
                            None,
                            CallerClaim {
                                harness: Some("agy".to_string()),
                                native_session_id: Some(cid.to_string()),
                                ..CallerClaim::default()
                            },
                            RpcMethod::AckGuidance {
                                harness: "agy".to_string(),
                                native_session_id: cid.to_string(),
                                attachment_id: String::new(),
                                epoch: compaction_epoch,
                                membership_epoch,
                            },
                        );
                        if call_with_rereg(&ack_req).is_ok() {
                            local_state.locally_guided_pending_ack = false;
                            local_state.pending_guidance_epoch = None;
                            local_state.pending_guidance_membership_epoch = None;
                        } else {
                            local_state.pending_guidance_epoch = Some(compaction_epoch);
                            local_state.pending_guidance_membership_epoch = Some(membership_epoch);
                        }
                        local_state.pending_local_guidance = false;
                        state_dirty = true;
                    } else {
                        // Either normal post-compaction injection OR prior outage-injected turn
                        // never reached `Stop` (`locally_guided_awaiting_stop`): inject guidance
                        // and defer `AckGuidance` strictly until `Stop` (`ADR-0009`, `Astra R5-H4`)!
                        let g = guidance_text
                            .unwrap_or_else(|| callyard_harnesses::STANDING_GUIDANCE.to_string());
                        system_messages.push(g);
                        local_state.pending_guidance_epoch = Some(compaction_epoch);
                        local_state.pending_guidance_membership_epoch =
                            (membership_epoch > 0).then_some(membership_epoch);
                        local_state.pending_local_guidance = false;
                        local_state.locally_guided_awaiting_stop = false;
                        injected_guidance = true;
                        state_dirty = true;
                    }
                }
                Ok(RpcResult::GuidanceCheck {
                    restore_guidance: false,
                    compaction_epoch,
                    is_joined,
                    ..
                }) => {
                    let joined_now = is_joined || compaction_epoch > 0;
                    if local_state.joined_confirmed != joined_now {
                        local_state.joined_confirmed = joined_now;
                        state_dirty = true;
                    }
                    if !checkpoint_scan_incomplete
                        && !local_state.pending_unsynced_compaction
                        && local_state.detected_checkpoint_count
                            == local_state.recorded_checkpoint_count
                    {
                        if local_state.pending_local_guidance
                            || local_state.locally_guided_awaiting_stop
                            || local_state.locally_guided_pending_ack
                        {
                            local_state.pending_local_guidance = false;
                            local_state.locally_guided_awaiting_stop = false;
                            local_state.locally_guided_pending_ack = false;
                            state_dirty = true;
                        }
                    } else if (local_state.pending_local_guidance || checkpoint_scan_incomplete)
                        && !local_state.locally_guided_awaiting_stop
                        && (!local_state.locally_guided_pending_ack || checkpoint_scan_incomplete)
                        && joined_now
                    {
                        // `RecordCompaction` failed on this turn, so broker still reports
                        // `restore_guidance: false` even though we detected a new checkpoint on
                        // a joined session: inject standing guidance ONCE and wait for `Stop` (`Astra R5-H4`).
                        let cur_file_len = input
                            .transcript_path
                            .as_deref()
                            .and_then(|p| std::fs::metadata(p).ok())
                            .map_or(local_state.checkpoint_offset, |m| m.len());
                        system_messages.push(callyard_harnesses::STANDING_GUIDANCE.to_string());
                        local_state.pending_local_guidance = false;
                        local_state.locally_guided_awaiting_stop = true;
                        local_state.locally_guided_covered_offset = cur_file_len;
                        local_state.locally_guided_covered_inode = local_state.checkpoint_inode;
                        injected_guidance = true;
                        state_dirty = true;
                    }
                }
                Ok(_) => {}
                Err(_) => {
                    if (local_state.pending_local_guidance || checkpoint_scan_incomplete)
                        && !local_state.locally_guided_awaiting_stop
                        && (!local_state.locally_guided_pending_ack || checkpoint_scan_incomplete)
                        && local_state.joined_confirmed
                    {
                        let cur_file_len = input
                            .transcript_path
                            .as_deref()
                            .and_then(|p| std::fs::metadata(p).ok())
                            .map_or(local_state.checkpoint_offset, |m| m.len());
                        system_messages.push(callyard_harnesses::STANDING_GUIDANCE.to_string());
                        local_state.pending_local_guidance = false;
                        local_state.locally_guided_awaiting_stop = true;
                        local_state.locally_guided_covered_offset = cur_file_len;
                        local_state.locally_guided_covered_inode = local_state.checkpoint_inode;
                        injected_guidance = true;
                        state_dirty = true;
                    }
                }
            }

            // 3b. Before claiming any new fallback delivery, reconcile any leftover pending
            //     fallback confirmation from an interrupted/failed prior `Stop` (`Opus LOW`,
            //     `Opus #1`, `Opus L4`, `Astra H3`, `Astra H4`, `Astra R5-H2`). Deadline-bounded
            //     and offset-resumable so large transcripts never breach 150 ms or lose evidence!
            if let (Some(prev_dlv), Some(prev_att)) = (
                local_state.pending_fallback_delivery_id.clone(),
                local_state.pending_fallback_attempt_id.clone(),
            ) {
                let prev_short = local_state
                    .pending_fallback_short_id
                    .as_deref()
                    .unwrap_or("")
                    .to_string();
                let prev_sha = local_state
                    .pending_fallback_envelope_sha256
                    .as_deref()
                    .unwrap_or("")
                    .to_string();
                let scan_deadline = deadline
                    .checked_sub(Duration::from_millis(25))
                    .unwrap_or(deadline);
                let scan_outcome = if local_state.pending_fallback_confirmed_locally {
                    callyard_harnesses::agy::AgyFallbackScanResult::Found {
                        next_offset: local_state.pending_fallback_scan_offset,
                    }
                } else if let Some(tp) = input.transcript_path.as_deref() {
                    callyard_harnesses::agy::transcript_contains_agy_fallback_envelope_bounded(
                        Path::new(tp),
                        &prev_short,
                        &prev_sha,
                        local_state.pending_fallback_step_index,
                        local_state.pending_fallback_scan_offset,
                        scan_deadline,
                    )
                } else {
                    callyard_harnesses::agy::AgyFallbackScanResult::NotFound { next_offset: 0 }
                };
                match scan_outcome {
                    callyard_harnesses::agy::AgyFallbackScanResult::DeadlineExceeded {
                        next_offset,
                    } => {
                        local_state.pending_fallback_scan_offset = next_offset;
                        state_dirty = true;
                    }
                    callyard_harnesses::agy::AgyFallbackScanResult::Found { next_offset } => {
                        local_state.pending_fallback_scan_offset = next_offset;
                        let conf_req = RpcRequest::new(
                            None,
                            CallerClaim {
                                harness: Some("agy".to_string()),
                                native_session_id: Some(cid.to_string()),
                                ..CallerClaim::default()
                            },
                            RpcMethod::ConfirmAgyFallback {
                                harness: "agy".to_string(),
                                native_session_id: cid.to_string(),
                                delivery_id: prev_dlv,
                                attempt_id: prev_att,
                            },
                        );
                        match call_with_rereg(&conf_req) {
                            Ok(_) => {
                                local_state.clear_pending_fallback();
                                state_dirty = true;
                            }
                            Err(ClientError::Broker(e)) if e.code == ErrorCode::BadRequest => {
                                let obs_req = RpcRequest::new(
                                    None,
                                    CallerClaim {
                                        harness: Some("agy".to_string()),
                                        native_session_id: Some(cid.to_string()),
                                        ..CallerClaim::default()
                                    },
                                    RpcMethod::ObservePrompt {
                                        harness: "agy".to_string(),
                                        native_session_id: cid.to_string(),
                                        short_id: prev_short,
                                        envelope_sha256: prev_sha,
                                        native_corr_id: format!(
                                            "agy-fallback-late-{}",
                                            Uuid::now_v7().simple()
                                        ),
                                    },
                                );
                                match call_with_rereg(&obs_req) {
                                    Ok(_) => {
                                        local_state.clear_pending_fallback();
                                        state_dirty = true;
                                    }
                                    Err(obs_err) if is_terminal_fallback_broker_err(&obs_err) => {
                                        local_state.clear_pending_fallback();
                                        state_dirty = true;
                                    }
                                    Err(_) => {
                                        local_state.pending_fallback_confirmed_locally = true;
                                        state_dirty = true;
                                    }
                                }
                            }
                            Err(err) if is_terminal_fallback_broker_err(&err) => {
                                local_state.clear_pending_fallback();
                                state_dirty = true;
                            }
                            Err(_) => {
                                local_state.pending_fallback_confirmed_locally = true;
                                state_dirty = true;
                            }
                        }
                    }
                    callyard_harnesses::agy::AgyFallbackScanResult::NotFound { .. } => {
                        local_state.clear_pending_fallback();
                        state_dirty = true;
                    }
                }
            }

            // 4. Durable, barrier-serialized, SINGLE-ENVELOPE next-turn fallback (`O-H2`, `A-H1`, `Opus H2`, `Astra H2`):
            //    Skip claiming if remaining hook deadline is < 35 ms (avoids claiming `attempting`
            //    right before a local timeout!), and bind confirmation to positive originating-turn
            //    transcript correlation (`short_id` + `envelope_sha256`, `Astra H3`)!
            let cur_turn_step = input
                .transcript_path
                .as_deref()
                .and_then(|tp| latest_agy_transcript_input_step(Path::new(tp)))
                .map(|s| s.step_index)
                .or(input.initial_num_steps);
            if local_state.pending_fallback_delivery_id.is_none()
                && deadline.saturating_duration_since(Instant::now()) >= Duration::from_millis(35)
            {
                let fb_req = RpcRequest::new(
                    None,
                    CallerClaim {
                        harness: Some("agy".to_string()),
                        native_session_id: Some(cid.to_string()),
                        ..CallerClaim::default()
                    },
                    RpcMethod::CheckPendingFallbackMail {
                        harness: "agy".to_string(),
                        native_session_id: cid.to_string(),
                    },
                );
                if let Ok(RpcResult::PendingFallbackMail { items }) = call_with_rereg(&fb_req)
                    && let Some(item) = items.into_iter().next()
                {
                    if !injected_guidance
                        && local_state.pending_local_guidance
                        && !local_state.locally_guided_awaiting_stop
                        && !local_state.locally_guided_pending_ack
                    {
                        // Joined conversation (it just claimed a fallback delivery!) with a
                        // failed/unsynced compaction check: prepend guidance BEFORE Mail #1 (`Astra H5`).
                        system_messages.push(callyard_harnesses::STANDING_GUIDANCE.to_string());
                        local_state.pending_local_guidance = false;
                        local_state.locally_guided_awaiting_stop = true;
                        injected_guidance = true;
                    }
                    local_state.joined_confirmed = true;
                    system_messages.push(format_agy_next_turn_fallback(
                        &item.sender_label,
                        &item.short_id,
                        &item.last_error,
                        &item.rendered_text,
                    ));
                    local_state.pending_fallback_delivery_id = Some(item.delivery_id);
                    local_state.pending_fallback_attempt_id = Some(item.attempt_id);
                    local_state.pending_fallback_short_id = Some(item.short_id);
                    local_state.pending_fallback_envelope_sha256 = Some(item.envelope_sha256);
                    local_state.pending_fallback_step_index = cur_turn_step;
                    local_state.pending_fallback_scan_offset = input
                        .transcript_path
                        .as_deref()
                        .and_then(|tp| fs::metadata(tp).ok())
                        .map_or(0, |m| m.len());
                    local_state.pending_fallback_confirmed_locally = false;
                    injected_fallback = true;
                    state_dirty = true;
                }
            }

            if state_dirty && let Err(err) = save_agy_local_state(&state_path, &local_state) {
                eprintln!("callyard: failed saving agy hook state: {err}");
            }
            let tag = match (injected_fallback, injected_guidance) {
                (true, true) => "pre_invocation_guidance_and_fallback",
                (true, false) => "pre_invocation_fallback_injected",
                (false, true) => "pre_invocation_guidance_injected",
                (false, false) => "pre_invocation_noop",
            };
            (tag, agy_preinvocation_output(&system_messages, None))
        }
        "stop" => {
            if input.is_subagent(source_metadata_env) {
                return ("subagent_ignored", serde_json::json!({}));
            }
            let call_with_rereg = |req: &RpcRequest| -> Result<RpcResult, ClientError> {
                let res = hook_client.call_within_deadline(req, deadline);
                if matches!(
                    &res,
                    Err(ClientError::Broker(err)) if err.code == ErrorCode::StaleAttachment
                ) && register_on_hook_client(
                    hook_client,
                    "agy",
                    cid,
                    input.effective_cwd(),
                    "default",
                    input.model_name.as_deref(),
                    agy_endpoint_meta(&input),
                    None,
                    None,
                    deadline,
                )
                .is_ok()
                {
                    return hook_client.call_within_deadline(req, deadline);
                }
                res
            };

            // 1. Commit pending post-compaction guidance ack AND confirm any claimed next-turn
            //    fallback delivery strictly AFTER the originating turn finishes (`ADR-0009`, `O-H2`, `A-H1`, `Astra H2`).
            let state_path = agy_state_file_path(hook_client, cid);
            let mut local_state = load_agy_local_state(&state_path);
            let mut dirty = false;
            if let (Some(ep), Some(mem_ep)) = (
                local_state.pending_guidance_epoch,
                local_state.pending_guidance_membership_epoch,
            ) && mem_ep > 0
            {
                let ack_req = RpcRequest::new(
                    None,
                    CallerClaim {
                        harness: Some("agy".to_string()),
                        native_session_id: Some(cid.to_string()),
                        ..CallerClaim::default()
                    },
                    RpcMethod::AckGuidance {
                        harness: "agy".to_string(),
                        native_session_id: cid.to_string(),
                        attachment_id: String::new(),
                        epoch: ep,
                        membership_epoch: mem_ep,
                    },
                );
                if call_with_rereg(&ack_req).is_ok() {
                    local_state.pending_guidance_epoch = None;
                    local_state.pending_guidance_membership_epoch = None;
                    local_state.locally_guided_awaiting_stop = false;
                    local_state.locally_guided_pending_ack = false;
                    dirty = true;
                } else {
                    // Originating turn already received the guidance banner and reached `Stop`,
                    // so graduate to `locally_guided_pending_ack` to reconcile after broker
                    // recovery WITHOUT repeating the banner (`Opus R6-L5`).
                    local_state.locally_guided_awaiting_stop = false;
                    local_state.locally_guided_pending_ack = true;
                    dirty = true;
                }
            } else if local_state.locally_guided_awaiting_stop
                || local_state.locally_guided_pending_ack
            {
                let mut resolved_ep = local_state.pending_guidance_epoch.unwrap_or(0);
                let mut resolved_mem = local_state.pending_guidance_membership_epoch.unwrap_or(0);
                if local_state.pending_unsynced_compaction
                    || local_state.detected_checkpoint_count > local_state.recorded_checkpoint_count
                {
                    let cmp_req = RpcRequest::new(
                        None,
                        CallerClaim {
                            harness: Some("agy".to_string()),
                            native_session_id: Some(cid.to_string()),
                            ..CallerClaim::default()
                        },
                        RpcMethod::RecordCompaction {
                            harness: "agy".to_string(),
                            native_session_id: cid.to_string(),
                            attachment_id: None,
                            agent_id: None,
                        },
                    );
                    if let Ok(RpcResult::CompactionRecorded {
                        compaction_epoch,
                        membership_epoch,
                        ..
                    }) = call_with_rereg(&cmp_req)
                    {
                        local_state.recorded_checkpoint_count =
                            local_state.detected_checkpoint_count;
                        local_state.pending_unsynced_compaction = false;
                        resolved_ep = compaction_epoch;
                        resolved_mem = membership_epoch;
                    }
                }
                if resolved_ep <= 0 || resolved_mem <= 0 {
                    let check_req = RpcRequest::new(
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
                    );
                    if let Ok(RpcResult::GuidanceCheck {
                        compaction_epoch,
                        membership_epoch,
                        ..
                    }) = call_with_rereg(&check_req)
                    {
                        resolved_ep = compaction_epoch;
                        resolved_mem = membership_epoch;
                    }
                }
                let mut acked_now = false;
                if resolved_ep > 0 && resolved_mem > 0 {
                    let ack_req = RpcRequest::new(
                        None,
                        CallerClaim {
                            harness: Some("agy".to_string()),
                            native_session_id: Some(cid.to_string()),
                            ..CallerClaim::default()
                        },
                        RpcMethod::AckGuidance {
                            harness: "agy".to_string(),
                            native_session_id: cid.to_string(),
                            attachment_id: String::new(),
                            epoch: resolved_ep,
                            membership_epoch: resolved_mem,
                        },
                    );
                    if call_with_rereg(&ack_req).is_ok() {
                        acked_now = true;
                    }
                }
                if acked_now {
                    local_state.locally_guided_awaiting_stop = false;
                    local_state.locally_guided_pending_ack = false;
                    local_state.pending_local_guidance = false;
                    local_state.pending_guidance_epoch = None;
                    local_state.pending_guidance_membership_epoch = None;
                    dirty = true;
                } else {
                    // Broker remained unavailable at `Stop`: mark `Stop` as completed so the next
                    // `PreInvocation` after recovery reconciles without duplicating the banner.
                    local_state.locally_guided_awaiting_stop = false;
                    local_state.locally_guided_pending_ack = true;
                    if resolved_ep > 0 {
                        local_state.pending_guidance_epoch = Some(resolved_ep);
                    }
                    if resolved_mem > 0 {
                        local_state.pending_guidance_membership_epoch = Some(resolved_mem);
                    }
                    dirty = true;
                }
            }
            if let (Some(fb_dlv), Some(fb_att)) = (
                local_state.pending_fallback_delivery_id.clone(),
                local_state.pending_fallback_attempt_id.clone(),
            ) {
                // Fail closed & deadline-bounded (`Astra H3`, `Astra H4`, `Astra R5-H2`, `Opus #1`, `Opus L4`):
                // require POSITIVE originating-turn transcript evidence that the injected fallback
                // `SYSTEM_MESSAGE` envelope (`short_id` + `envelope_sha256`) actually entered this
                // conversation's transcript at or after `claimed_step`!
                // - `DeadlineExceeded`: advance `pending_fallback_scan_offset` and PRESERVE markers!
                // - `NotFound`: clear markers without confirming (daemon settles to `unknown`).
                // - `Found` + `BadRequest` (already settled `unknown`): resolve via `ObservePrompt`.
                // - `Found` + transient transport error: PRESERVE (`pending_fallback_confirmed_locally = true`).
                let fb_short = local_state
                    .pending_fallback_short_id
                    .as_deref()
                    .unwrap_or("")
                    .to_string();
                let fb_sha = local_state
                    .pending_fallback_envelope_sha256
                    .as_deref()
                    .unwrap_or("")
                    .to_string();
                let scan_deadline = deadline
                    .checked_sub(Duration::from_millis(25))
                    .unwrap_or(deadline);
                let scan_outcome = if local_state.pending_fallback_confirmed_locally {
                    callyard_harnesses::agy::AgyFallbackScanResult::Found {
                        next_offset: local_state.pending_fallback_scan_offset,
                    }
                } else if let Some(tp) = input.transcript_path.as_deref() {
                    callyard_harnesses::agy::transcript_contains_agy_fallback_envelope_bounded(
                        Path::new(tp),
                        &fb_short,
                        &fb_sha,
                        local_state.pending_fallback_step_index,
                        local_state.pending_fallback_scan_offset,
                        scan_deadline,
                    )
                } else {
                    callyard_harnesses::agy::AgyFallbackScanResult::NotFound { next_offset: 0 }
                };
                match scan_outcome {
                    callyard_harnesses::agy::AgyFallbackScanResult::DeadlineExceeded {
                        next_offset,
                    } => {
                        local_state.pending_fallback_scan_offset = next_offset;
                        dirty = true;
                    }
                    callyard_harnesses::agy::AgyFallbackScanResult::Found { next_offset } => {
                        local_state.pending_fallback_scan_offset = next_offset;
                        let conf_req = RpcRequest::new(
                            None,
                            CallerClaim {
                                harness: Some("agy".to_string()),
                                native_session_id: Some(cid.to_string()),
                                ..CallerClaim::default()
                            },
                            RpcMethod::ConfirmAgyFallback {
                                harness: "agy".to_string(),
                                native_session_id: cid.to_string(),
                                delivery_id: fb_dlv,
                                attempt_id: fb_att,
                            },
                        );
                        match call_with_rereg(&conf_req) {
                            Ok(_) => {
                                local_state.clear_pending_fallback();
                                dirty = true;
                            }
                            Err(ClientError::Broker(e)) if e.code == ErrorCode::BadRequest => {
                                let obs_req = RpcRequest::new(
                                    None,
                                    CallerClaim {
                                        harness: Some("agy".to_string()),
                                        native_session_id: Some(cid.to_string()),
                                        ..CallerClaim::default()
                                    },
                                    RpcMethod::ObservePrompt {
                                        harness: "agy".to_string(),
                                        native_session_id: cid.to_string(),
                                        short_id: fb_short,
                                        envelope_sha256: fb_sha,
                                        native_corr_id: format!(
                                            "agy-fallback-late-{}",
                                            Uuid::now_v7().simple()
                                        ),
                                    },
                                );
                                match call_with_rereg(&obs_req) {
                                    Ok(_) => {
                                        local_state.clear_pending_fallback();
                                        dirty = true;
                                    }
                                    Err(obs_err) if is_terminal_fallback_broker_err(&obs_err) => {
                                        local_state.clear_pending_fallback();
                                        dirty = true;
                                    }
                                    Err(_) => {
                                        local_state.pending_fallback_confirmed_locally = true;
                                        dirty = true;
                                    }
                                }
                            }
                            Err(err) if is_terminal_fallback_broker_err(&err) => {
                                local_state.clear_pending_fallback();
                                dirty = true;
                            }
                            Err(_) => {
                                local_state.pending_fallback_confirmed_locally = true;
                                dirty = true;
                            }
                        }
                    }
                    callyard_harnesses::agy::AgyFallbackScanResult::NotFound { .. } => {
                        // Unconfirmed/ambiguous turn: clear local pending markers so a subsequent
                        // unrelated turn can never falsely confirm this delivery (daemon settles it to `unknown`).
                        local_state.clear_pending_fallback();
                        dirty = true;
                    }
                }
            }

            // 2. Correlate recent unobserved `SYSTEM_MESSAGE` incoming peer envelopes (ignoring
            //    `USER_INPUT`), caching `short_id` ONLY when the broker confirms a positive match
            //    (`resolved_delivery_id: Some(_)`, `Astra M1`)!
            if let Some(tp) = input.transcript_path.as_deref() {
                let envelopes = extract_agy_stop_incoming_envelopes(Path::new(tp), 6);
                for (short_id, envelope_sha256) in envelopes {
                    if local_state
                        .observed_short_ids
                        .iter()
                        .any(|s| s == &short_id)
                    {
                        continue;
                    }
                    let obs_req = RpcRequest::new(
                        None,
                        CallerClaim {
                            harness: Some("agy".to_string()),
                            native_session_id: Some(cid.to_string()),
                            ..CallerClaim::default()
                        },
                        RpcMethod::ObservePrompt {
                            harness: "agy".to_string(),
                            native_session_id: cid.to_string(),
                            short_id: short_id.clone(),
                            envelope_sha256,
                            native_corr_id: format!("agy-stop-{}", Uuid::now_v7().simple()),
                        },
                    );
                    if let Ok(RpcResult::PromptObserved {
                        resolved_delivery_id: Some(_),
                        ..
                    }) = call_with_rereg(&obs_req)
                    {
                        local_state.observed_short_ids.push(short_id);
                        if local_state.observed_short_ids.len() > 32 {
                            let drop_n = local_state.observed_short_ids.len() - 32;
                            local_state.observed_short_ids.drain(..drop_n);
                        }
                        dirty = true;
                    }
                }
            }
            if dirty && let Err(err) = save_agy_local_state(&state_path, &local_state) {
                eprintln!("callyard: failed saving agy stop state: {err}");
            }

            // 3. Report `idle` state.
            let state_req = RpcRequest::new(
                None,
                CallerClaim {
                    harness: Some("agy".to_string()),
                    native_session_id: Some(cid.to_string()),
                    ..CallerClaim::default()
                },
                RpcMethod::ReportAttachmentState {
                    harness: "agy".to_string(),
                    native_session_id: cid.to_string(),
                    attachment_id: None,
                    state: "idle".to_string(),
                    agent_id: None,
                },
            );
            let _ = call_with_rereg(&state_req);
            ("stop_idle", serde_json::json!({}))
        }
        _ => ("unknown_event", serde_json::json!({})),
    }
}

fn detect_installed_agy_version() -> String {
    if let Ok(v) = env::var("ANTIGRAVITY_LS_VERSION")
        && !v.trim().is_empty()
    {
        return v.trim().to_string();
    }
    if let Some((bin, _)) = resolve_agentapi_command()
        && let Ok(out) = Command::new(bin).arg("--version").output()
        && out.status.success()
    {
        let s = String::from_utf8_lossy(&out.stdout);
        if let Some(first) = s.lines().map(str::trim).find(|l| !l.is_empty()) {
            return first.to_string();
        }
    }
    "unknown".to_string()
}

/// Long-running LS-level `callyard hook agy sidecar` bridge (`adapters/agy-plugin/sidecars/callyard-bridge`).
///
/// Authenticates to `plugin.sock` (`/agy-bridge/hello` + `/agy-bridge/events`) under a verified
/// live `agy` ancestor (`O-H1`), detects real `agy` version (`Opus LOW`), keeps `ANTIGRAVITY_CSRF_TOKEN`
/// and `ANTIGRAVITY_LS_ADDRESS` strictly in process RAM (`O-M5`), and dynamically delivers live mail
/// to ANY conversation `ev.target_native_session_id` owned by this `agy` instance across conversation
/// changes and daemon restarts via trusted local `agentapi send-message` (NEVER `--as-user`, `Astra B2`)!
#[allow(clippy::too_many_lines)]
fn run_agy_sidecar() -> ExitCode {
    #[derive(Deserialize)]
    struct BridgeHelloResp {
        ok: bool,
        bridge_id: String,
        bridge_token: String,
    }

    // Refuse to run inside an `agy` subagent (`O-H1`).
    let fixed_cid = env::var("ANTIGRAVITY_CONVERSATION_ID")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if let (Some(cid), Ok(raw_meta)) = (
        fixed_cid.as_deref(),
        env::var("ANTIGRAVITY_SOURCE_METADATA"),
    ) && let Ok(meta) = serde_json::from_str::<AgySourceMetadata>(&raw_meta)
        && let Some(root) = meta
            .root_conversation_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        && root != cid
    {
        return ExitCode::FAILURE;
    }

    let ls_addr = env::var("ANTIGRAVITY_LS_ADDRESS")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let csrf = env::var("ANTIGRAVITY_CSRF_TOKEN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let (Some(ls_addr), Some(csrf)) = (ls_addr, csrf) else {
        // Exit non-zero so `restart_policy: on-failure` retries cleanly if launched before env readiness (`O-M7`).
        return ExitCode::FAILURE;
    };

    let agy_version = detect_installed_agy_version();
    let plugin_sock = default_runtime_dir().join(PLUGIN_SOCK_NAME);
    let initial_ppid = std::os::unix::process::parent_id();
    let parent_alive = || -> bool {
        let cur_ppid = std::os::unix::process::parent_id();
        cur_ppid > 1 && cur_ppid == initial_ppid && callyard_daemon::is_pid_alive(initial_ppid)
    };
    let mut backoff = Duration::from_millis(500);

    loop {
        if !parent_alive() {
            // Parent `agy` process exited -> terminate sidecar cleanly (`Opus LOW`).
            return ExitCode::SUCCESS;
        }
        if verify_client_endpoint(&plugin_sock).is_err() {
            std::thread::sleep(backoff);
            backoff = (backoff * 2).min(Duration::from_secs(5));
            continue;
        }
        let hello_body = serde_json::json!({
            "harness_version": agy_version,
        });
        let Some(reg) = uds_http_post_json::<_, BridgeHelloResp>(
            &plugin_sock,
            "/agy-bridge/hello",
            None,
            &hello_body,
        ) else {
            std::thread::sleep(backoff);
            backoff = (backoff * 2).min(Duration::from_secs(5));
            continue;
        };
        if !reg.ok || reg.bridge_id.is_empty() || reg.bridge_token.is_empty() {
            std::thread::sleep(backoff);
            backoff = (backoff * 2).min(Duration::from_secs(5));
            continue;
        }
        backoff = Duration::from_millis(500);

        let Ok(mut stream) = UnixStream::connect(&plugin_sock) else {
            std::thread::sleep(backoff);
            continue;
        };
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let req_head = format!(
            "GET /agy-bridge/events?bridge_id={} HTTP/1.1\r\nHost: localhost\r\nX-Callyard-Hook-Token: {}\r\nConnection: close\r\n\r\n",
            reg.bridge_id, reg.bridge_token
        );
        if stream.write_all(req_head.as_bytes()).is_err() || stream.flush().is_err() {
            std::thread::sleep(backoff);
            continue;
        }
        let mut reader = BufReader::new(stream);
        let mut status_line = String::new();
        if reader.read_line(&mut status_line).is_err() || !status_line.contains(" 200 ") {
            std::thread::sleep(backoff);
            continue;
        }
        loop {
            let mut hdr = String::new();
            match reader.read_line(&mut hdr) {
                Ok(0) | Err(_) => break,
                Ok(_) if hdr == "\r\n" || hdr == "\n" => break,
                Ok(_) => {}
            }
        }
        // Preserve partial NDJSON line bytes across 5-second read timeouts so a stall mid-line
        // never drops an in-flight event (`Opus R25 L-5`).
        let mut line = String::new();
        loop {
            if !parent_alive() {
                return ExitCode::SUCCESS;
            }
            match reader.read_line(&mut line) {
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    if line.len() > 4 * 1024 * 1024 {
                        line.clear();
                    }
                }
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        line.clear();
                        continue;
                    }
                    let parsed = serde_json::from_str::<PluginOutboundEvent>(trimmed);
                    line.clear();
                    let Ok(ev) = parsed else {
                        continue;
                    };
                    let target_cid = ev
                        .target_native_session_id
                        .as_deref()
                        .or(fixed_cid.as_deref())
                        .unwrap_or("");
                    let ack = dispatch_agy_sidecar_event(
                        target_cid,
                        &reg.bridge_id,
                        &ls_addr,
                        &csrf,
                        &ev,
                    );
                    let _ = uds_http_post_json::<_, serde_json::Value>(
                        &plugin_sock,
                        "/agy-bridge/ack",
                        Some(&reg.bridge_token),
                        &ack,
                    );
                }
            }
        }
        std::thread::sleep(backoff);
    }
}

fn dispatch_agy_sidecar_event(
    cid: &str,
    att_id: &str,
    ls_addr: &str,
    csrf: &str,
    ev: &PluginOutboundEvent,
) -> PluginAckRequest {
    let Some((agentapi_bin, prefix_args)) = resolve_agentapi_command() else {
        return PluginAckRequest {
            delivery_id: ev.delivery_id.clone(),
            attempt_id: ev.attempt_id.clone(),
            sid: cid.to_string(),
            att: att_id.to_string(),
            ok: false,
            submit_rejected_before_enqueue: true,
            native_corr_id: None,
            error: Some("agy sidecar: trusted agentapi/agy binary not found".to_string()),
            guidance_included: false,
            compaction_epoch: ev.compaction_epoch,
        };
    };
    if ls_addr.trim().is_empty() || csrf.trim().is_empty() {
        return PluginAckRequest {
            delivery_id: ev.delivery_id.clone(),
            attempt_id: ev.attempt_id.clone(),
            sid: cid.to_string(),
            att: att_id.to_string(),
            ok: false,
            submit_rejected_before_enqueue: true,
            native_corr_id: None,
            error: Some("agy sidecar: missing ANTIGRAVITY_LS_ADDRESS/CSRF_TOKEN".to_string()),
            guidance_included: false,
            compaction_epoch: ev.compaction_epoch,
        };
    }
    let target_cid = ev.target_native_session_id.as_deref().unwrap_or(cid);
    let send_args = build_agentapi_send_args(target_cid, &ev.short_id, &ev.text);
    match run_agentapi_send_bounded(
        &agentapi_bin,
        &prefix_args,
        &send_args,
        ls_addr,
        csrf,
        DEFAULT_AGY_PUSH_TIMEOUT,
        Box::new(|| {}),
    ) {
        AgentApiRunOutcome::Accepted => PluginAckRequest {
            delivery_id: ev.delivery_id.clone(),
            attempt_id: ev.attempt_id.clone(),
            sid: cid.to_string(),
            att: att_id.to_string(),
            ok: true,
            submit_rejected_before_enqueue: false,
            native_corr_id: Some(format!("agy-sc-{}", ev.attempt_id)),
            error: None,
            guidance_included: false,
            compaction_epoch: ev.compaction_epoch,
        },
        AgentApiRunOutcome::RejectedBeforeEnqueue(reason) => PluginAckRequest {
            delivery_id: ev.delivery_id.clone(),
            attempt_id: ev.attempt_id.clone(),
            sid: cid.to_string(),
            att: att_id.to_string(),
            ok: false,
            submit_rejected_before_enqueue: true,
            native_corr_id: None,
            error: Some(reason),
            guidance_included: false,
            compaction_epoch: ev.compaction_epoch,
        },
        AgentApiRunOutcome::Uncertain(reason) => PluginAckRequest {
            delivery_id: ev.delivery_id.clone(),
            attempt_id: ev.attempt_id.clone(),
            sid: cid.to_string(),
            att: att_id.to_string(),
            ok: false,
            submit_rejected_before_enqueue: false,
            native_corr_id: None,
            error: Some(reason),
            guidance_included: false,
            compaction_epoch: ev.compaction_epoch,
        },
    }
}

fn uds_http_post_json<Req: Serialize, Resp: serde::de::DeserializeOwned>(
    sock: &Path,
    path: &str,
    token: Option<&str>,
    body: &Req,
) -> Option<Resp> {
    let payload = serde_json::to_vec(body).ok()?;
    let mut stream = UnixStream::connect(sock).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let token_hdr = token
        .map(|t| format!("X-Callyard-Hook-Token: {t}\r\n"))
        .unwrap_or_default();
    let req_head = format!(
        "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{token_hdr}Connection: close\r\n\r\n",
        payload.len()
    );
    stream.write_all(req_head.as_bytes()).ok()?;
    stream.write_all(&payload).ok()?;
    stream.flush().ok()?;
    let mut raw = String::new();
    stream.read_to_string(&mut raw).ok()?;
    let (head, body_str) = raw.split_once("\r\n\r\n")?;
    if !head.starts_with("HTTP/1.1 200") {
        return None;
    }
    serde_json::from_str(body_str).ok()
}

/// Derives real harness sandbox & permission modes strictly from actual process CLI arguments
/// and layered harness configuration files (`Medium 2`) — NEVER trusting synthetic env overrides
/// like `CALLYARD_SANDBOX_MODE`, and NEVER overstating isolation when CLI `-c`/`--profile` or
/// project/local Claude settings can weaken the sandbox!
fn derive_real_sandbox_and_permission_with_agy(
    harness: &str,
    root_pid: u32,
    cwd: &str,
    hook_permission_mode: &str,
    agy_config: Option<&Path>,
) -> (String, String) {
    let cmdline = process_cmdline(root_pid);
    let claude_user_settings = env::var("CLAUDE_CONFIG_DIR")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(|d| PathBuf::from(d).join("settings.json"))
        .or_else(|| {
            env::var("HOME")
                .ok()
                .map(|h| PathBuf::from(h).join(".claude/settings.json"))
        });
    let codex_config = env::var("CODEX_HOME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(|d| PathBuf::from(d).join("config.toml"))
        .or_else(|| {
            env::var("HOME")
                .ok()
                .map(|h| PathBuf::from(h).join(".codex/config.toml"))
        });
    let codex_sandbox_env = env::var("CODEX_SANDBOX")
        .ok()
        .filter(|s| !s.trim().is_empty());

    if harness == "devin" {
        // `M4`: Rely on per-session `DEVIN_SANDBOX` env var (set by Devin for hooks in both daemon
        // and in-process modes). Only inspect `cmdline` when `root_pid` is an in-process `devin`
        // (NOT `devin daemon`) and `--sandbox` appears as a CLI flag before `--` or prompt args.
        let env_sandbox =
            env::var("DEVIN_SANDBOX").is_ok_and(|v| v.eq_ignore_ascii_case("true") || v == "1");
        let cli_sandbox = !env_sandbox
            && env::var("DEVIN_SANDBOX").is_err()
            && cmdline.as_deref().is_some_and(|c| {
                let toks: Vec<&str> = c.split_whitespace().collect();
                let is_daemon = toks.get(1).copied() == Some("daemon");
                if is_daemon {
                    return false;
                }
                for tok in toks.iter().skip(1) {
                    if *tok == "--" || !tok.starts_with('-') {
                        break;
                    }
                    if *tok == "--sandbox" {
                        return true;
                    }
                }
                false
            });
        let sb = if env_sandbox || cli_sandbox {
            "sandbox".to_string()
        } else {
            "default".to_string()
        };
        return (sb, hook_permission_mode.to_string());
    }

    derive_sandbox_and_permission_from_inputs_with_agy(
        harness,
        cmdline.as_deref(),
        Path::new(cwd),
        hook_permission_mode,
        claude_user_settings.as_deref(),
        codex_config.as_deref(),
        codex_sandbox_env.as_deref(),
        agy_config,
    )
}

#[cfg_attr(not(test), allow(dead_code))]
fn derive_sandbox_and_permission_from_inputs(
    harness: &str,
    cmdline: Option<&str>,
    cwd: &Path,
    hook_permission_mode: &str,
    claude_user_settings: Option<&Path>,
    codex_config: Option<&Path>,
    codex_sandbox_env: Option<&str>,
) -> (String, String) {
    derive_sandbox_and_permission_from_inputs_with_agy(
        harness,
        cmdline,
        cwd,
        hook_permission_mode,
        claude_user_settings,
        codex_config,
        codex_sandbox_env,
        None,
    )
}

#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
fn derive_sandbox_and_permission_from_inputs_with_agy(
    harness: &str,
    cmdline: Option<&str>,
    cwd: &Path,
    hook_permission_mode: &str,
    claude_user_settings: Option<&Path>,
    codex_config: Option<&Path>,
    codex_sandbox_env: Option<&str>,
    agy_config: Option<&Path>,
) -> (String, String) {
    // If live process command line could not be read (`ps` failed), fail conservative (`unknown`)
    // rather than assuming no CLI sandbox overrides were passed!
    let Some(cmdline_str) = cmdline.filter(|s| !s.trim().is_empty()) else {
        return ("unknown".to_string(), hook_permission_mode.to_string());
    };
    let tokens: Vec<&str> = cmdline_str.split_whitespace().collect();

    match harness {
        "claude" => {
            let skip_perms = tokens.contains(&"--dangerously-skip-permissions");
            let perm = if skip_perms {
                "dangerously-skip-permissions".to_string()
            } else {
                hook_permission_mode.to_string()
            };

            // Determine active settings sources (user, project, local) honoring `--setting-sources`.
            let setting_sources = extract_flag_value(&tokens, "--setting-sources");
            let mut allow_user = true;
            let mut allow_project = true;
            let mut allow_local = true;
            if let Some(ref src_spec) = setting_sources {
                allow_user = false;
                allow_project = false;
                allow_local = false;
                for part in src_spec.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    match part {
                        "user" => allow_user = true,
                        "project" => allow_project = true,
                        "local" => allow_local = true,
                        _ => return ("unknown".to_string(), perm),
                    }
                }
            }

            // Evaluate Claude Code settings layers from lowest to highest precedence:
            //   1. user (`$CLAUDE_CONFIG_DIR/settings.json` or `~/.claude/settings.json`)
            //   2. project (`<cwd>/.claude/settings.json`)
            //   3. project local (`<cwd>/.claude/settings.local.json`)
            //   4. explicit CLI `--settings <path-or-json>`
            // A higher layer setting `sandbox.enabled = false` overrides a lower layer's `true`.
            // Any existing layer that fails to parse returns `"unknown"` (fail conservative!).
            let mut effective_enabled: Option<bool> = None;
            let mut candidate_paths: Vec<PathBuf> = Vec::new();
            if allow_user && let Some(p) = claude_user_settings {
                candidate_paths.push(p.to_path_buf());
            }
            if allow_project {
                candidate_paths.push(cwd.join(".claude/settings.json"));
            }
            if allow_local {
                candidate_paths.push(cwd.join(".claude/settings.local.json"));
            }
            for path in candidate_paths {
                if !path.exists() {
                    continue;
                }
                match read_claude_sandbox_enabled_checked(&path) {
                    Ok(Some(b)) => effective_enabled = Some(b),
                    Ok(None) => {}
                    Err(()) => return ("unknown".to_string(), perm),
                }
            }

            for spec in extract_all_flag_values(&tokens, "--settings") {
                let parsed = if spec.trim_start().starts_with('{') {
                    parse_claude_sandbox_enabled_str(&spec)
                } else {
                    read_claude_sandbox_enabled_checked(Path::new(&spec))
                };
                match parsed {
                    Ok(Some(b)) => effective_enabled = Some(b),
                    Ok(None) => {}
                    Err(()) => return ("unknown".to_string(), perm),
                }
            }

            let sandbox = match effective_enabled {
                Some(true) => "sandbox-enabled".to_string(),
                Some(false) | None => "default".to_string(),
            };
            (sandbox, perm)
        }
        "codex" => {
            if tokens
                .iter()
                .any(|&t| t == "--dangerously-bypass-approvals-and-sandbox" || t == "--yolo")
            {
                return ("danger-full-access".to_string(), "never".to_string());
            }

            // Walk CLI flags in order so later `-s`/`--sandbox`/`-c sandbox_mode=...` overrides win,
            // and `-p`/`--profile` or `-c profile=...` are accounted for without overstating isolation!
            let mut cli_sandbox: Option<String> = None;
            let mut cli_profile: Option<String> = None;
            let mut ambiguous_cli_override = false;

            let mut idx = 0usize;
            while idx < tokens.len() {
                let tok = tokens[idx];
                // Handle `--flag=val`, `-f=val`, attached short flags (`-s<val>`, `-p<val>`, `-c<kv>`),
                // and space-separated `-f <val>` / `--flag <val>`.
                let (flag, inline_val) = if let Some((f, v)) = tok.split_once('=') {
                    if f == "-s"
                        || f == "--sandbox"
                        || f == "-p"
                        || f == "--profile"
                        || f == "-c"
                        || f == "--config"
                    {
                        (f, Some(v))
                    } else if let Some(rest) = tok.strip_prefix("-c")
                        && !rest.is_empty()
                    {
                        ("-c", Some(rest))
                    } else if let Some(rest) = tok.strip_prefix("-s")
                        && !rest.is_empty()
                    {
                        ("-s", Some(rest))
                    } else if let Some(rest) = tok.strip_prefix("-p")
                        && !rest.is_empty()
                    {
                        ("-p", Some(rest))
                    } else {
                        (f, Some(v))
                    }
                } else if let Some(rest) = tok.strip_prefix("-s")
                    && !rest.is_empty()
                {
                    ("-s", Some(rest))
                } else if let Some(rest) = tok.strip_prefix("-p")
                    && !rest.is_empty()
                {
                    ("-p", Some(rest))
                } else if let Some(rest) = tok.strip_prefix("-c")
                    && !rest.is_empty()
                {
                    ("-c", Some(rest))
                } else {
                    (tok, None)
                };
                match flag {
                    "-s" | "--sandbox" => {
                        let val = inline_val
                            .map(ToString::to_string)
                            .or_else(|| tokens.get(idx + 1).map(|s| (*s).to_string()));
                        if inline_val.is_none() && val.is_some() {
                            idx += 1;
                        }
                        if let Some(v) = val {
                            cli_sandbox = Some(strip_toml_quotes(&v));
                        } else {
                            ambiguous_cli_override = true;
                        }
                    }
                    "-p" | "--profile" => {
                        let val = inline_val
                            .map(ToString::to_string)
                            .or_else(|| tokens.get(idx + 1).map(|s| (*s).to_string()));
                        if inline_val.is_none() && val.is_some() {
                            idx += 1;
                        }
                        if let Some(v) = val {
                            cli_profile = Some(strip_toml_quotes(&v));
                        } else {
                            ambiguous_cli_override = true;
                        }
                    }
                    "-c" | "--config" => {
                        let val = inline_val
                            .map(ToString::to_string)
                            .or_else(|| tokens.get(idx + 1).map(|s| (*s).to_string()));
                        if inline_val.is_none() && val.is_some() {
                            idx += 1;
                        }
                        if let Some(kv) = val {
                            if let Some((k, v)) = kv.split_once('=') {
                                let k_norm = k.trim().to_ascii_lowercase();
                                let v_clean = strip_toml_quotes(v);
                                if k_norm == "sandbox_mode" && !v_clean.is_empty() {
                                    cli_sandbox = Some(v_clean);
                                } else if k_norm == "profile" && !v_clean.is_empty() {
                                    cli_profile = Some(v_clean);
                                } else if k_norm.contains("sandbox") || k_norm.contains("profile") {
                                    ambiguous_cli_override = true;
                                }
                            } else {
                                ambiguous_cli_override = true;
                            }
                        } else {
                            ambiguous_cli_override = true;
                        }
                    }
                    _ => {}
                }
                idx += 1;
            }

            if ambiguous_cli_override {
                return ("unknown".to_string(), hook_permission_mode.to_string());
            }
            if let Some(sb) = cli_sandbox {
                return (sb, hook_permission_mode.to_string());
            }
            if let Some(sb) = codex_sandbox_env {
                return (sb.to_string(), hook_permission_mode.to_string());
            }

            let mut cfg_info = codex_config
                .and_then(read_codex_config_sandbox_info)
                .unwrap_or_default();

            // Layer project-level `.codex/config.toml` files walking from ancestor directories
            // down to `cwd` (`M2a` Round 5 Low #3):
            // - If a project directory is explicitly trusted in user `config.toml` (`[projects."..."]`),
            //   layer its settings normally.
            // - If project trust is untrusted or unknown, compute BOTH user-only and layered
            //   sandbox modes and pick the WEAKER (less isolated) label so we NEVER overstate
            //   isolation regardless of whether Codex trusted the project config!
            let user_only_sb = resolve_codex_effective_sandbox(&cfg_info, cli_profile.as_deref());
            let mut project_cfgs = Vec::new();
            let mut cur_dir = Some(cwd);
            while let Some(dir) = cur_dir {
                let candidate = dir.join(".codex/config.toml");
                if candidate.exists() {
                    project_cfgs.push((dir.to_path_buf(), candidate));
                }
                if dir.join(".git").exists() {
                    break;
                }
                cur_dir = dir.parent();
            }
            project_cfgs.reverse();

            let mut any_untrusted_project_cfg = false;
            for (dir, project_codex_cfg) in project_cfgs {
                let Some(proj) = read_codex_config_sandbox_info(&project_codex_cfg) else {
                    return ("unknown".to_string(), hook_permission_mode.to_string());
                };
                if !is_codex_project_trusted(&cfg_info, &dir) {
                    any_untrusted_project_cfg = true;
                }
                if proj.top_level_sandbox_mode.is_some() {
                    cfg_info.top_level_sandbox_mode = proj.top_level_sandbox_mode;
                }
                if proj.default_profile.is_some() {
                    cfg_info.default_profile = proj.default_profile;
                }
                for (k, v) in proj.profile_sandbox_modes {
                    cfg_info.profile_sandbox_modes.insert(k, v);
                }
            }

            let layered_sb = resolve_codex_effective_sandbox(&cfg_info, cli_profile.as_deref());
            let sandbox = if any_untrusted_project_cfg {
                weaker_codex_sandbox_mode(&user_only_sb, &layered_sb).to_string()
            } else {
                layered_sb
            };
            (sandbox, hook_permission_mode.to_string())
        }
        "agy" => {
            // `agy` uses Go `flag` syntax: both `-flag` / `--flag` and `-flag=val` / `--flag=val`
            // (`Astra H3`). Parse conservatively so isolation is never overstated!
            let skip_perms =
                parse_go_bool_flag(&tokens, "dangerously-skip-permissions", true).unwrap_or(false);
            let perm = if skip_perms {
                "dangerously-skip-permissions".to_string()
            } else {
                hook_permission_mode.to_string()
            };
            let cli_sandbox = parse_go_bool_flag(&tokens, "sandbox", false);
            let sandbox = match cli_sandbox {
                Some(true) => "sandbox".to_string(),
                Some(false) => "default".to_string(),
                None => match agy_config.map(read_agy_terminal_sandbox_enabled_bounded) {
                    Some(Ok(Some(true))) => "sandbox".to_string(),
                    Some(Ok(Some(false) | None)) | None => "default".to_string(),
                    // Unreadable, oversized, or corrupt config fails conservative -> `unknown`
                    // so `SessionStart` never overstates OS isolation (`Astra M4`).
                    Some(Err(())) => "unknown".to_string(),
                },
            };
            (sandbox, perm)
        }
        _ => ("unknown".to_string(), hook_permission_mode.to_string()),
    }
}

fn strip_toml_quotes(raw: &str) -> String {
    raw.trim()
        .trim_matches('"')
        .trim_matches('\'')
        .trim()
        .to_string()
}

fn extract_flag_value(tokens: &[&str], flag: &str) -> Option<String> {
    extract_all_flag_values(tokens, flag).into_iter().last()
}

fn extract_all_flag_values(tokens: &[&str], flag: &str) -> Vec<String> {
    let prefix = format!("{flag}=");
    let mut out = Vec::new();
    let mut idx = 0usize;
    while idx < tokens.len() {
        let tok = tokens[idx];
        if tok == flag {
            if let Some(&next) = tokens.get(idx + 1) {
                out.push(next.to_string());
                idx += 1;
            }
        } else if let Some(val) = tok.strip_prefix(&prefix) {
            out.push(val.to_string());
        }
        idx += 1;
    }
    out
}

fn parse_claude_sandbox_enabled_str(raw: &str) -> Result<Option<bool>, ()> {
    let val: serde_json::Value = serde_json::from_str(raw).map_err(|_| ())?;
    Ok(val
        .get("sandbox")
        .and_then(|s| s.get("enabled"))
        .and_then(serde_json::Value::as_bool))
}

const MAX_AGY_CONFIG_BYTES: u64 = 256 * 1024;

/// Parses Go `flag`-style boolean flags (`-name`, `--name`, `-name=val`, `--name=val`) before `--`.
/// When `conservative_unknown_val` is `true`, an unrecognized `=val` returns `Some(true)` so
/// dangerous relaxation flags like `--dangerously-skip-permissions=...` never under-report risk.
fn parse_go_bool_flag(
    tokens: &[&str],
    flag_name: &str,
    conservative_unknown_val: bool,
) -> Option<bool> {
    let mut result = None;
    for &tok in tokens.iter().skip(1) {
        if tok == "--" {
            break;
        }
        let stripped = tok.strip_prefix("--").or_else(|| tok.strip_prefix('-'));
        let Some(rest) = stripped else {
            continue;
        };
        if rest == flag_name {
            result = Some(true);
        } else if let Some(val) = rest
            .strip_prefix(flag_name)
            .and_then(|s| s.strip_prefix('='))
        {
            match val.trim() {
                "1" | "t" | "T" | "true" | "TRUE" | "True" => result = Some(true),
                "0" | "f" | "F" | "false" | "FALSE" | "False" => result = Some(false),
                _ => {
                    if conservative_unknown_val {
                        result = Some(true);
                    }
                }
            }
        }
    }
    result
}

/// Bounded read of `agy` `~/.gemini/config/config.json` (`<= 256 KiB`, `Astra M4`):
/// returns `Ok(None)` when absent, `Ok(Some(bool))` when parsed cleanly, or `Err(())` on I/O,
/// size-cap, or JSON parse failure.
fn read_agy_terminal_sandbox_enabled_bounded(config_path: &Path) -> Result<Option<bool>, ()> {
    let file = match fs::File::open(config_path) {
        Ok(f) => f,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(()),
    };
    let mut buf = Vec::new();
    if file
        .take(MAX_AGY_CONFIG_BYTES + 1)
        .read_to_end(&mut buf)
        .is_err()
    {
        return Err(());
    }
    if (buf.len() as u64) > MAX_AGY_CONFIG_BYTES {
        return Err(());
    }
    let val: serde_json::Value = serde_json::from_slice(&buf).map_err(|_| ())?;
    Ok(val
        .get("userSettings")
        .and_then(|u| u.get("enableTerminalSandbox"))
        .and_then(serde_json::Value::as_bool))
}

fn read_claude_sandbox_enabled_checked(settings_path: &Path) -> Result<Option<bool>, ()> {
    let raw = fs::read_to_string(settings_path).map_err(|_| ())?;
    parse_claude_sandbox_enabled_str(&raw)
}

#[derive(Default)]
struct CodexConfigSandboxInfo {
    top_level_sandbox_mode: Option<String>,
    default_profile: Option<String>,
    profile_sandbox_modes: std::collections::HashMap<String, String>,
    project_trust_levels: std::collections::HashMap<String, String>,
}

fn resolve_codex_effective_sandbox(
    cfg_info: &CodexConfigSandboxInfo,
    cli_profile: Option<&str>,
) -> String {
    let effective_profile = cli_profile
        .map(ToString::to_string)
        .or_else(|| cfg_info.default_profile.clone());
    if let Some(prof) = effective_profile {
        cfg_info
            .profile_sandbox_modes
            .get(&prof)
            .cloned()
            .unwrap_or_else(|| "unknown".to_string())
    } else {
        cfg_info
            .top_level_sandbox_mode
            .clone()
            .unwrap_or_else(|| "unknown".to_string())
    }
}

fn is_codex_project_trusted(cfg_info: &CodexConfigSandboxInfo, dir: &Path) -> bool {
    let raw = dir.to_string_lossy();
    if cfg_info
        .project_trust_levels
        .get(raw.as_ref())
        .is_some_and(|v| v.eq_ignore_ascii_case("trusted"))
    {
        return true;
    }
    if let Ok(canon) = fs::canonicalize(dir) {
        let canon_str = canon.to_string_lossy();
        if cfg_info
            .project_trust_levels
            .get(canon_str.as_ref())
            .is_some_and(|v| v.eq_ignore_ascii_case("trusted"))
        {
            return true;
        }
    }
    false
}

/// Returns the weaker (less isolated) of two Codex sandbox labels so uncertain project trust
/// NEVER overstates OS isolation (`M2a` Round 5 Low #3).
fn weaker_codex_sandbox_mode<'a>(a: &'a str, b: &'a str) -> &'a str {
    const fn rank(s: &str) -> u8 {
        match s.as_bytes() {
            b"danger-full-access" => 0,
            b"workspace-write" | b"default" => 2,
            b"read-only" => 3,
            _ => 1,
        }
    }
    if rank(a) <= rank(b) { a } else { b }
}

fn read_codex_config_sandbox_info(config_path: &Path) -> Option<CodexConfigSandboxInfo> {
    let raw = fs::read_to_string(config_path).ok()?;
    let mut info = CodexConfigSandboxInfo::default();
    let mut current_section: Option<String> = None;

    for line in raw.lines() {
        let without_comment = line.split('#').next().unwrap_or("").trim();
        if without_comment.is_empty() {
            continue;
        }
        if let Some(header) = without_comment
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
        {
            current_section = Some(header.trim().to_string());
            continue;
        }
        let Some((lhs, rhs)) = without_comment.split_once('=') else {
            continue;
        };
        let key = lhs.trim();
        let val = strip_toml_quotes(rhs);
        if val.is_empty() {
            continue;
        }
        match current_section.as_deref() {
            None => {
                if key == "sandbox_mode" {
                    info.top_level_sandbox_mode = Some(val);
                } else if key == "profile" {
                    info.default_profile = Some(val);
                }
            }
            Some(sec) => {
                if let Some(prof_raw) = sec.strip_prefix("profiles.") {
                    let prof_name = strip_toml_quotes(prof_raw);
                    if !prof_name.is_empty() && !prof_name.contains('.') && key == "sandbox_mode" {
                        info.profile_sandbox_modes.insert(prof_name, val);
                    }
                } else if let Some(proj_raw) = sec.strip_prefix("projects.") {
                    let proj_path = strip_toml_quotes(proj_raw);
                    if !proj_path.is_empty() && key == "trust_level" {
                        info.project_trust_levels.insert(proj_path, val);
                    }
                }
            }
        }
    }
    Some(info)
}

#[allow(clippy::too_many_arguments)]
fn register_on_hook_sock(
    harness: &str,
    native_session_id: &str,
    cwd: &str,
    permission_mode: &str,
    model: Option<&str>,
    endpoint_meta: serde_json::Value,
    start_source: Option<&str>,
    derived_from_session_id: Option<&str>,
    deadline: Instant,
) -> Result<Option<callyard_protocol::ReclaimCandidate>, String> {
    let client = BrokerClient::for_hook_from_env();
    register_on_hook_client(
        &client,
        harness,
        native_session_id,
        cwd,
        permission_mode,
        model,
        endpoint_meta,
        start_source,
        derived_from_session_id,
        deadline,
    )
}

#[allow(clippy::too_many_arguments)]
fn register_on_hook_client(
    client: &BrokerClient,
    harness: &str,
    native_session_id: &str,
    cwd: &str,
    permission_mode: &str,
    model: Option<&str>,
    endpoint_meta: serde_json::Value,
    start_source: Option<&str>,
    derived_from_session_id: Option<&str>,
    deadline: Instant,
) -> Result<Option<callyard_protocol::ReclaimCandidate>, String> {
    let agy_cfg = default_agy_config_path();
    register_on_hook_client_with_agy(
        client,
        harness,
        native_session_id,
        cwd,
        permission_mode,
        model,
        endpoint_meta,
        start_source,
        derived_from_session_id,
        agy_cfg.as_deref(),
        deadline,
    )
}

#[allow(clippy::too_many_arguments)]
fn register_on_hook_client_with_agy(
    client: &BrokerClient,
    harness: &str,
    native_session_id: &str,
    cwd: &str,
    permission_mode: &str,
    model: Option<&str>,
    endpoint_meta: serde_json::Value,
    start_source: Option<&str>,
    derived_from_session_id: Option<&str>,
    agy_config: Option<&Path>,
    deadline: Instant,
) -> Result<Option<callyard_protocol::ReclaimCandidate>, String> {
    let root_pid = find_harness_ancestor_pid(current_ppid(), harness).unwrap_or_else(current_ppid);
    let (sandbox_mode, derived_perm) = derive_real_sandbox_and_permission_with_agy(
        harness,
        root_pid,
        cwd,
        permission_mode,
        agy_config,
    );

    let mut merged_meta = if endpoint_meta.is_object() {
        endpoint_meta
    } else {
        serde_json::json!({})
    };
    enrich_endpoint_meta_with_host_surface(
        &mut merged_meta,
        harness,
        native_session_id,
        root_pid,
        cwd,
    );

    let req = RpcRequest::new(
        None,
        CallerClaim::default(),
        RpcMethod::RegisterSession {
            harness: harness.to_string(),
            profile_ns: "default".to_string(),
            native_session_id: native_session_id.to_string(),
            root_pid,
            harness_version: "unknown".to_string(),
            sandbox_mode,
            permission_mode: derived_perm,
            cwd: cwd.to_string(),
            git_branch: None,
            model: model.map(ToString::to_string),
            endpoint_meta: merged_meta,
            agent_id: None,
            start_source: start_source.map(ToString::to_string),
            derived_from_session_id: derived_from_session_id.map(ToString::to_string),
        },
    );
    match client.call_within_deadline(&req, deadline) {
        Ok(RpcResult::RegisteredSession {
            reclaim_candidate, ..
        }) => Ok(reclaim_candidate),
        Ok(_) => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}

/// Populates `root_pid_start_time`, `resume_cmd`, and instant zero-subprocess terminal host
/// routing fields + `host_env_hints` into `endpoint_meta` (`<0.1 ms` inside the 150 ms hook
/// budget; full `cmux`/`rex`/`tmux` CLI metadata & OS window enrichment runs asynchronously
/// inside `callyard-daemon`!).
#[allow(clippy::too_many_lines)]
fn enrich_endpoint_meta_with_host_surface(
    meta: &mut serde_json::Value,
    harness: &str,
    native_session_id: &str,
    root_pid: u32,
    cwd: &str,
) {
    let Some(obj) = meta.as_object_mut() else {
        return;
    };
    if let Some(start_ts) = process_start_time_secs(root_pid) {
        obj.insert(
            "root_pid_start_time".to_string(),
            serde_json::json!(start_ts),
        );
    }
    let resume_cmd = callyard_protocol::format_safe_resume_cmd(harness, native_session_id);
    obj.entry("resume_cmd".to_string())
        .or_insert_with(|| serde_json::json!(resume_cmd));

    // If caller already injected explicit host fields (e.g., tests), preserve them.
    if obj.contains_key("host_kind") {
        return;
    }

    let env_map: std::collections::HashMap<String, String> = env::vars().collect();
    let mut hints = serde_json::Map::new();
    for key in [
        "CMUX_TUI_TERMINAL_ID",
        "CMUX_SURFACE_ID",
        "CMUX_TUI_SESSION_ID",
        "CMUX_WORKSPACE_ID",
        "CMUX_SOCKET_PATH",
        "CMUX_BUNDLE_ID",
        "REX_BLOCK",
        "REX_SERVER",
        "TMUX",
        "TMUX_PANE",
        "TERM_PROGRAM",
    ] {
        if let Some(val) = env_map.get(key).filter(|s| !s.trim().is_empty()) {
            hints.insert(key.to_string(), serde_json::json!(val));
        }
    }
    if !hints.is_empty() {
        obj.insert(
            "host_env_hints".to_string(),
            serde_json::Value::Object(hints),
        );
    }

    if let Some(surface) = env_map
        .get("CMUX_TUI_TERMINAL_ID")
        .or_else(|| env_map.get("CMUX_SURFACE_ID"))
        .filter(|s| !s.trim().is_empty())
    {
        obj.insert("host_kind".to_string(), serde_json::json!("cmux2"));
        obj.insert(
            "host_instance".to_string(),
            serde_json::json!(
                env_map
                    .get("CMUX_TUI_SESSION_ID")
                    .or_else(|| env_map.get("CMUX_SOCKET_PATH"))
                    .cloned()
                    .unwrap_or_else(|| "cmux2-default".to_string())
            ),
        );
        obj.insert("host_surface".to_string(), serde_json::json!(surface));
        if let Some(ws) = env_map.get("CMUX_WORKSPACE_ID") {
            obj.insert("host_workspace_id".to_string(), serde_json::json!(ws));
        }
        if let Some(sp) = env_map.get("CMUX_SOCKET_PATH") {
            obj.insert("host_socket_path".to_string(), serde_json::json!(sp));
        }
    } else if let Some(block) = env_map.get("REX_BLOCK").filter(|s| !s.trim().is_empty()) {
        obj.insert("host_kind".to_string(), serde_json::json!("rex"));
        obj.insert(
            "host_instance".to_string(),
            serde_json::json!("rex-default"),
        );
        obj.insert("host_surface".to_string(), serde_json::json!(block));
        if let Some(ep) = env_map
            .get("REX_SERVER")
            .filter(|s| s.starts_with("unix:///") || s.starts_with('/'))
        {
            obj.insert("host_socket_path".to_string(), serde_json::json!(ep));
        }
    } else if let (Some(tmux_env), Some(pane)) = (
        env_map.get("TMUX").filter(|s| !s.trim().is_empty()),
        env_map.get("TMUX_PANE").filter(|s| !s.trim().is_empty()),
    ) {
        let mut parts = tmux_env.split(',');
        let sock = parts.next().unwrap_or("");
        let pid_str = parts.next().unwrap_or("0");
        obj.insert("host_kind".to_string(), serde_json::json!("tmux"));
        obj.insert(
            "host_instance".to_string(),
            serde_json::json!(format!("{sock}:{pid_str}")),
        );
        obj.insert("host_surface".to_string(), serde_json::json!(pane));
        obj.insert("host_socket_path".to_string(), serde_json::json!(sock));
        obj.insert("host_pane_id".to_string(), serde_json::json!(pane));
    } else {
        obj.insert("host_kind".to_string(), serde_json::json!("plain"));
        obj.insert("host_instance".to_string(), serde_json::json!("plain"));
        obj.insert(
            "host_surface".to_string(),
            serde_json::json!(format!("pid:{root_pid}")),
        );
        obj.insert("host_cwd".to_string(), serde_json::json!(cwd));
    }
}

/// Parses a relayed `callyard ...` argv via the EXACT shared CLI parser (`H-A`) so flag order
/// (`callyard send @codex --type 2 "msg"`, `callyard reply k7q ready --note "x"`) is 100%
/// identical between interactive CLI execution and `PreToolUse` hooks!
pub fn parse_relayed_callyard_argv(argv: &[String]) -> Result<(bool, RpcMethod), String> {
    crate::parse_agent_cli_to_rpc(argv)
}

/// Splits `[@r1, @r2, body, words...]` from `callyard send` arguments.
pub fn split_send_recipients_and_body(args: &[String]) -> Result<(Vec<String>, String), String> {
    let mut recipients = Vec::new();
    let mut body_start = 0usize;
    for (idx, tok) in args.iter().enumerate() {
        if tok.starts_with('@') && body_start == idx {
            recipients.push(tok.clone());
            body_start = idx + 1;
        } else {
            break;
        }
    }
    if recipients.is_empty() {
        return Err(
            "send requires at least one `@recipient` (e.g. `callyard send @codex hello`)"
                .to_string(),
        );
    }
    let body = args[body_start..].join(" ");
    if body.trim().is_empty() {
        return Err("send requires a non-empty message body".to_string());
    }
    Ok((recipients, body))
}

#[cfg(test)]
mod tests {
    use super::*;
    use callyard_protocol::MessageType;

    #[test]
    fn hook_and_cli_parsers_produce_identical_rpc_methods_across_spec_flag_orders() {
        // H-A regression: documented SPEC flag order (`send @codex --type 2 ...`, `reply k7q ready --note ...`)
        // MUST parse identically to leading-flag order AND match CLI `canonical_request_digest`!
        let (m1, send_spec_order) = parse_relayed_callyard_argv(&[
            "send".into(),
            "@codex".into(),
            "--type".into(),
            "2".into(),
            "please review auth.rs".into(),
        ])
        .expect("spec order send");
        let (m2, send_flag_first) = parse_relayed_callyard_argv(&[
            "send".into(),
            "--type".into(),
            "2".into(),
            "@codex".into(),
            "please review auth.rs".into(),
        ])
        .expect("flag-first send");
        assert!(m1 && m2);
        assert_eq!(send_spec_order, send_flag_first);
        assert_eq!(
            canonical_request_digest(&send_spec_order).unwrap(),
            canonical_request_digest(&send_flag_first).unwrap()
        );
        assert!(matches!(
            send_spec_order,
            RpcMethod::Send {
                msg_type: MessageType::Request,
                ref recipients,
                ref body
            } if recipients == &["@codex"] && body == "please review auth.rs"
        ));

        let (m3, reply_spec_order) = parse_relayed_callyard_argv(&[
            "reply".into(),
            "k7q".into(),
            "ready".into(),
            "--note".into(),
            "stopped dev server".into(),
        ])
        .expect("spec order reply");
        let (m4, reply_flag_first) = parse_relayed_callyard_argv(&[
            "reply".into(),
            "--note".into(),
            "stopped dev server".into(),
            "k7q".into(),
            "ready".into(),
        ])
        .expect("flag-first reply");
        assert!(m3 && m4);
        assert_eq!(reply_spec_order, reply_flag_first);
        assert_eq!(
            canonical_request_digest(&reply_spec_order).unwrap(),
            canonical_request_digest(&reply_flag_first).unwrap()
        );

        // Forbidden flags & extra args still strictly rejected!
        assert!(
            parse_relayed_callyard_argv(&["leave".into(), "--for".into(), "@x".into()]).is_err()
        );
        assert!(parse_relayed_callyard_argv(&["list".into(), "extra".into()]).is_err());
        assert!(parse_relayed_callyard_argv(&["inbox".into(), "--all".into()]).is_err());
        assert!(
            parse_relayed_callyard_argv(&["show".into(), "k7q".into(), "extra".into()]).is_err()
        );
        assert!(
            parse_relayed_callyard_argv(&[
                "joinas".into(),
                "--session".into(),
                "sid-1".into(),
                "alpha".into(),
            ])
            .is_err()
        );
        assert!(
            parse_relayed_callyard_argv(&[
                "send".into(),
                "--bogus".into(),
                "@b".into(),
                "hi".into()
            ])
            .is_err()
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn sandbox_derivation_honors_codex_config_profiles_and_claude_project_overrides() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let codex_cfg = tmp.path().join("config.toml");
        fs::write(
            &codex_cfg,
            "sandbox_mode = \"workspace-write\"\n\n[profiles.full]\nsandbox_mode = \"danger-full-access\"\n",
        )
        .expect("write codex config");

        // 1. Codex `-c sandbox_mode=danger-full-access` overrides `workspace-write` config!
        let (sb1, _) = derive_sandbox_and_permission_from_inputs(
            "codex",
            Some("codex -c sandbox_mode=danger-full-access"),
            tmp.path(),
            "never",
            None,
            Some(&codex_cfg),
            None,
        );
        assert_eq!(sb1, "danger-full-access");

        // 1b. Attached short flags `-sdanger-full-access` and `-csandbox_mode=danger-full-access`!
        let (sb_short_s, _) = derive_sandbox_and_permission_from_inputs(
            "codex",
            Some("codex -sdanger-full-access"),
            tmp.path(),
            "never",
            None,
            Some(&codex_cfg),
            None,
        );
        assert_eq!(sb_short_s, "danger-full-access");
        let (sb_short_c, _) = derive_sandbox_and_permission_from_inputs(
            "codex",
            Some("codex -csandbox_mode=danger-full-access"),
            tmp.path(),
            "never",
            None,
            Some(&codex_cfg),
            None,
        );
        assert_eq!(sb_short_c, "danger-full-access");

        // 1c. Unreadable command line (`ps` failed -> `None`) fails conservative to `unknown`!
        let (sb_none, _) = derive_sandbox_and_permission_from_inputs(
            "codex",
            None,
            tmp.path(),
            "never",
            None,
            Some(&codex_cfg),
            None,
        );
        assert_eq!(sb_none, "unknown");

        // 2. Codex `--profile full` resolves `[profiles.full]` -> `danger-full-access`!
        let (sb2, _) = derive_sandbox_and_permission_from_inputs(
            "codex",
            Some("codex --profile full"),
            tmp.path(),
            "never",
            None,
            Some(&codex_cfg),
            None,
        );
        assert_eq!(sb2, "danger-full-access");

        // 2b. Attached `-pfull` short flag form (`M2a` Round 5 Low #4)!
        let (sb_short_p, _) = derive_sandbox_and_permission_from_inputs(
            "codex",
            Some("codex -pfull"),
            tmp.path(),
            "never",
            None,
            Some(&codex_cfg),
            None,
        );
        assert_eq!(sb_short_p, "danger-full-access");

        // 3. Codex `-p mystery` (profile without explicit sandbox_mode) fails conservative -> `unknown`!
        let (sb3, _) = derive_sandbox_and_permission_from_inputs(
            "codex",
            Some("codex -p mystery"),
            tmp.path(),
            "never",
            None,
            Some(&codex_cfg),
            None,
        );
        assert_eq!(sb3, "unknown");

        // 4. Plain Codex without overrides reads top-level `workspace-write` cleanly,
        //    and project `<cwd>/.codex/config.toml` overrides it when present!
        let (sb4, _) = derive_sandbox_and_permission_from_inputs(
            "codex",
            Some("codex --no-alt-screen"),
            tmp.path(),
            "never",
            None,
            Some(&codex_cfg),
            None,
        );
        assert_eq!(sb4, "workspace-write");

        let proj_ws = tmp.path().join("codex-proj");
        fs::create_dir_all(proj_ws.join(".codex")).expect("mkdir .codex");
        fs::write(
            proj_ws.join(".codex/config.toml"),
            "sandbox_mode = \"danger-full-access\"\n",
        )
        .expect("write project codex cfg");
        let (sb4_proj, _) = derive_sandbox_and_permission_from_inputs(
            "codex",
            Some("codex --no-alt-screen"),
            &proj_ws,
            "never",
            None,
            Some(&codex_cfg),
            None,
        );
        assert_eq!(sb4_proj, "danger-full-access");

        // 4b. Nested subdir inherits parent `.codex/config.toml` AND untrusted project config
        //     cannot UPGRADE isolation from `danger-full-access` to `workspace-write` (`Low #3`)!
        let nested_ws = proj_ws.join("subpkg");
        fs::create_dir_all(&nested_ws).expect("mkdir subpkg");
        let (sb4_nested, _) = derive_sandbox_and_permission_from_inputs(
            "codex",
            Some("codex --no-alt-screen"),
            &nested_ws,
            "never",
            None,
            Some(&codex_cfg),
            None,
        );
        assert_eq!(sb4_nested, "danger-full-access");

        let weak_user_cfg = tmp.path().join("weak-user.toml");
        fs::write(&weak_user_cfg, "sandbox_mode = \"danger-full-access\"\n").expect("write weak");
        let tight_untrusted = tmp.path().join("tight-untrusted");
        fs::create_dir_all(tight_untrusted.join(".codex")).expect("mkdir");
        fs::write(
            tight_untrusted.join(".codex/config.toml"),
            "sandbox_mode = \"workspace-write\"\n",
        )
        .expect("write tight");
        let (sb4_untrusted_no_upgrade, _) = derive_sandbox_and_permission_from_inputs(
            "codex",
            Some("codex --no-alt-screen"),
            &tight_untrusted,
            "never",
            None,
            Some(&weak_user_cfg),
            None,
        );
        assert_eq!(
            sb4_untrusted_no_upgrade, "danger-full-access",
            "untrusted project config must not overstate isolation above user danger-full-access"
        );

        // 4c. Unreadable project `.codex/config.toml` fails conservative -> `unknown` (`Low #4`)!
        let bad_proj = tmp.path().join("bad-proj");
        fs::create_dir_all(bad_proj.join(".codex/config.toml")).expect("mkdir dir as file");
        let (sb4_unreadable, _) = derive_sandbox_and_permission_from_inputs(
            "codex",
            Some("codex --no-alt-screen"),
            &bad_proj,
            "never",
            None,
            Some(&codex_cfg),
            None,
        );
        assert_eq!(sb4_unreadable, "unknown");

        // 5. Claude user `sandbox.enabled=true` overridden by project `<cwd>/.claude/settings.local.json`
        //    `sandbox.enabled=false` MUST NOT claim `sandbox-enabled`!
        let user_settings = tmp.path().join("user-settings.json");
        fs::write(&user_settings, r#"{"sandbox":{"enabled":true}}"#).expect("write user");
        let ws = tmp.path().join("ws");
        fs::create_dir_all(ws.join(".claude")).expect("mkdir .claude");
        fs::write(
            ws.join(".claude/settings.local.json"),
            r#"{"sandbox":{"enabled":false}}"#,
        )
        .expect("write local override");

        let (sb_claude_overridden, _) = derive_sandbox_and_permission_from_inputs(
            "claude",
            Some("claude --permission-mode default"),
            &ws,
            "default",
            Some(&user_settings),
            None,
            None,
        );
        assert_eq!(sb_claude_overridden, "default");

        // 6. Without project disable, user `sandbox.enabled=true` reports `sandbox-enabled`.
        fs::remove_file(ws.join(".claude/settings.local.json")).expect("rm local");
        let (sb_claude_enabled, _) = derive_sandbox_and_permission_from_inputs(
            "claude",
            Some("claude --permission-mode default"),
            &ws,
            "default",
            Some(&user_settings),
            None,
            None,
        );
        assert_eq!(sb_claude_enabled, "sandbox-enabled");
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn claude_session_start_clear_surfaces_reclaim_offer_via_additional_context() {
        // R4-M4 regression: after SessionEnd(reason="clear"), SessionStart(source="clear")
        // MUST surface the broker's `reclaim_candidate` via Claude `hookSpecificOutput.additionalContext`!
        use callyard_daemon::{
            BrokerConfig, DaemonServer, OperatorProbe, OperatorTerminalVerdict, PeerCreds,
            ServerConfig, SystemClock,
        };
        use std::sync::Arc;

        struct TestOpProbe {
            my_pid: u32,
        }
        impl OperatorProbe for TestOpProbe {
            fn check_current_process(&self) -> OperatorTerminalVerdict {
                OperatorTerminalVerdict::allowed(1, "/dev/ttys000")
            }
            fn check_peer_pid(&self, pid: u32) -> OperatorTerminalVerdict {
                if pid == self.my_pid {
                    OperatorTerminalVerdict::allowed(1, "/dev/ttys000")
                } else {
                    OperatorTerminalVerdict::denied(1, "not operator")
                }
            }
            fn is_pid_descendant_of(&self, ancestor_pid: u32, descendant_pid: u32) -> bool {
                ancestor_pid == descendant_pid || descendant_pid == self.my_pid
            }
            fn verify_harness_executable(&self, _pid: u32, _harness: &str) -> bool {
                true
            }
            fn is_self_callyard_binary(&self, pid: u32) -> bool {
                pid == self.my_pid
            }
            fn is_pid_alive(&self, _pid: u32) -> bool {
                true
            }
        }

        let tmp = tempfile::tempdir().expect("tempdir");
        let rt_dir = tmp.path().join("rt");
        let st_dir = tmp.path().join("st");
        let my_pid = std::process::id();
        let mut cfg = ServerConfig::with_dirs(rt_dir, st_dir);
        cfg.broker_config = BrokerConfig {
            dangerously_skip_guardrails: false,
            operator_probe: Arc::new(TestOpProbe { my_pid }),
            clock: Arc::new(SystemClock),
        };
        let srv = DaemonServer::start(cfg).expect("start daemon server");
        let hook_client = BrokerClient::new(srv.hook_sock().to_path_buf());

        let old_sid = "claude-r4m4-old";
        let new_sid = "claude-r4m4-new";
        let tr_path = tmp.path().join("cleared.jsonl");
        fs::write(
            &tr_path,
            format!(
                "{{\"type\":\"derived-from\",\"via\":\"clear\",\"sessions\":[{{\"id\":\"{old_sid}\"}}]}}\n"
            ),
        )
        .expect("write derived-from transcript");

        // 1. Register old session via `session-start`, then join as `@alpha`.
        let start_old = serde_json::json!({
            "session_id": old_sid,
            "cwd": tmp.path().to_string_lossy(),
            "permission_mode": "default",
            "source": "startup"
        })
        .to_string();
        let (out1, json1) = handle_claude_hook_with_client(
            "session-start",
            &start_old,
            Instant::now() + Duration::from_secs(2),
            &hook_client,
        );
        assert_eq!(out1, "session_start");
        assert!(json1.get("hookSpecificOutput").is_none());

        srv.broker()
            .handle_request(
                PeerCreds::new(501, my_pid),
                &RpcRequest::new(
                    None,
                    CallerClaim::default(),
                    RpcMethod::JoinAs {
                        name: Some("alpha".to_string()),
                        description: "frontend owner".to_string(),
                        target_session: Some(old_sid.to_string()),
                        reclaim: false,
                        confirmation_id: None,
                    },
                ),
            )
            .into_result()
            .expect("join alpha");

        // 2. Fire `SessionEnd(reason="clear")` for old session.
        let end_old = serde_json::json!({
            "session_id": old_sid,
            "reason": "clear"
        })
        .to_string();
        let (out_end, _) = handle_claude_hook_with_client(
            "session-end",
            &end_old,
            Instant::now() + Duration::from_secs(2),
            &hook_client,
        );
        assert_eq!(out_end, "session_end");

        // 3. Fire `SessionStart(source="clear")` for new session with `derived-from` transcript.
        let start_new = serde_json::json!({
            "session_id": new_sid,
            "cwd": tmp.path().to_string_lossy(),
            "permission_mode": "default",
            "source": "clear",
            "transcript_path": tr_path.to_string_lossy()
        })
        .to_string();
        let (out2, json2) = handle_claude_hook_with_client(
            "session-start",
            &start_new,
            Instant::now() + Duration::from_secs(2),
            &hook_client,
        );
        assert_eq!(out2, "session_start_reclaim_offer");
        assert_eq!(json2["hookSpecificOutput"]["hookEventName"], "SessionStart");
        let ctx = json2["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .expect("additionalContext string");
        assert!(
            ctx.contains("@alpha") && ctx.contains("joinas --reclaim") && ctx.contains(new_sid),
            "reclaim offer must mention @alpha, joinas --reclaim, and new session id: {ctx}"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn cli_and_plugin_agent_argv_parsers_match_digests_across_all_commands() {
        let valid_cases: &[&[&str]] = &[
            &["list"],
            &["who"],
            &["ls"],
            &["find", "backend"],
            &["inbox"],
            &["inbox", "--cursor", "cur-123"],
            &["show", "k7q"],
            &["op", "op-abc"],
            &["send", "@codex", "hello", "world"],
            &["send", "@codex", "--type", "2", "please", "review"],
            &["send", "--type=2", "@codex", "@pi", "multi", "req"],
            &[
                "send", "@codex", "wassup", "do", "stuff", "--kind", "request",
            ],
            &["send", "--kind=Reply", "@codex", "done"],
            &["send", "@codex", "--preview"],
            &["broadcast", "blah", "blah"],
            &[
                "broadcast",
                "--kind",
                "request",
                "@alpha",
                "please",
                "check",
            ],
            &["broadcast", "--type", "2", "- bullet item"],
            &["broadcast", "--preview"],
            &["broadcast", "--", "--preview=true"],
            &["reply", "k7q", "ready"],
            &["reply", "k7q", "@extra", "done", "--note", "resume"],
            &["joinas", "alpha", "--", "frontend", "lead"],
            &["leave"],
            &["rename", "beta"],
            &["describe", "--", "new", "desc"],
            &["subscribe", "join"],
            &["unsubscribe", "join"],
            &["pause", "busy"],
            &["resume", "--drop-held"],
            &["brb", "deploying", "--wait", "60"],
            &["brb", "--status"],
            &["brb", "--status", "r9k"],
            &["brb", "--cancel", "r9k"],
            &["alert", "need", "help"],
            &["alert", "--urgent", "build", "red"],
            &["owed"],
            &["owed", "--all"],
            &["dnd", "30m"],
            &["dnd", "off"],
            &["mute", "10m"],
            &["show", "#k7q"],
            &["reply", "#k7q", "ready"],
            &["send", "@codex", "- bullet item"],
            &["reply", "k7q", "- hyphen reply"],
            &["describe", "- leading hyphen desc"],
            &["pause", "- leading hyphen pause"],
            &["alert", "- leading hyphen alert"],
            &["dnd", "1h30m"],
            &["mute", "2m30s"],
            &["brb", "--status", "#r9k"],
            &["brb", "--cancel", "#r9k"],
            &["group", "list"],
            &["group", "create", "backend", "--description", "api team"],
        ];

        for raw in valid_cases {
            let argv: Vec<String> = raw.iter().map(|s| (*s).to_string()).collect();
            let (_, cli_method) = parse_relayed_callyard_argv(&argv)
                .unwrap_or_else(|e| panic!("CLI parser rejected {argv:?}: {e}"));
            let plugin_method = callyard_daemon::parse_plugin_agent_argv(&argv)
                .unwrap_or_else(|e| panic!("Plugin parser rejected {argv:?}: {e}"));
            let d_cli = canonical_request_digest(&cli_method).expect("cli digest");
            let d_plug = canonical_request_digest(&plugin_method).expect("plugin digest");
            assert_eq!(
                d_cli, d_plug,
                "digest mismatch for {argv:?}:\n  cli={cli_method:?}\n  plugin={plugin_method:?}"
            );
        }

        // Operator-only / forbidden / malformed commands MUST be rejected by BOTH parsers!
        let forbidden: &[&[&str]] = &[
            &["leave", "--for", "@other"],
            &["joinas", "x", "--reclaim"],
            &["joinas", "x", "--session", "sid-1"],
            &["brb", "reboot", "--then", "sudo reboot"],
            &["alert", "allow-urgent", "@bot"],
            &["hook", "claude", "stop"],
            &["daemon", "start"],
            &["send", "@codex", "--type", "2", "--kind", "fyi", "conflict"],
            &["broadcast", "--type", "1", "--kind", "request", "conflict"],
            &["broadcast", "--preview=true"],
            &["send", "@codex", "--preview=true"],
        ];
        for raw in forbidden {
            let argv: Vec<String> = raw.iter().map(|s| (*s).to_string()).collect();
            assert!(
                parse_relayed_callyard_argv(&argv).is_err(),
                "CLI parser must reject {argv:?}"
            );
            assert!(
                callyard_daemon::parse_plugin_agent_argv(&argv).is_err(),
                "Plugin parser must reject {argv:?}"
            );
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn agy_hooks_subagent_denial_preinvocation_slash_checkpoint_guidance_and_stop_ack() {
        use callyard_daemon::{
            DaemonServer, OperatorProbe, OperatorTerminalVerdict, PeerCreds, ServerConfig,
        };

        struct AgyTestProbe;
        impl OperatorProbe for AgyTestProbe {
            fn check_current_process(&self) -> OperatorTerminalVerdict {
                OperatorTerminalVerdict::allowed(100, "/dev/ttys001")
            }
            fn check_peer_pid(&self, _pid: u32) -> OperatorTerminalVerdict {
                OperatorTerminalVerdict::allowed(100, "/dev/ttys001")
            }
            fn is_pid_descendant_of(&self, _a: u32, _d: u32) -> bool {
                true
            }
            fn verify_harness_executable(&self, _pid: u32, _h: &str) -> bool {
                true
            }
            fn is_self_callyard_binary(&self, _pid: u32) -> bool {
                true
            }
            fn is_pid_alive(&self, _pid: u32) -> bool {
                true
            }
        }

        let tmp = tempfile::tempdir().expect("tmp");
        let _state_guard = AgyStateDirGuard::new(tmp.path().join("agy-test-state"));
        let rt = tmp.path().join("rt");
        let st = tmp.path().join("st");
        let art_dir = tmp.path().join("brain");
        let tr_path = tmp.path().join("transcript.jsonl");
        fs::write(
            &tr_path,
            "{\"step_index\":0,\"type\":\"USER_INPUT\",\"content\":\"/callyard list\"}\n",
        )
        .expect("write tr");

        let mut cfg = ServerConfig::with_dirs(rt, st);
        cfg.broker_config.operator_probe = std::sync::Arc::new(AgyTestProbe);
        let srv = DaemonServer::start(cfg).expect("start daemon");
        let hook_client = BrokerClient::new(srv.hook_sock().to_path_buf());
        let cid = "agy-root-cid-1";

        // 1. SessionStart registers root conversation.
        let ss = serde_json::json!({
            "conversationId": cid,
            "rootConversationId": cid,
            "cwd": tmp.path().to_string_lossy(),
            "transcriptPath": tr_path.to_string_lossy(),
            "artifactDirectoryPath": art_dir.to_string_lossy(),
        })
        .to_string();
        let (tag_ss, _) = handle_agy_hook_with_client(
            "session-start",
            &ss,
            None,
            Instant::now() + Duration::from_secs(2),
            &hook_client,
        );
        assert_eq!(tag_ss, "session_start");

        // 2. Subagent PreToolUse MUST be actively denied (`ADR-0009`).
        let sub_ptu = serde_json::json!({
            "conversationId": "agy-child-99",
            "rootConversationId": cid,
            "toolCall": {
                "id": "tc-sub-1",
                "name": "run_command",
                "args": { "CommandLine": "callyard send @peer spoof" }
            }
        })
        .to_string();
        let (tag_sub, json_sub) = handle_agy_hook_with_client(
            "pre-tool-use",
            &sub_ptu,
            None,
            Instant::now() + Duration::from_secs(2),
            &hook_client,
        );
        assert_eq!(tag_sub, "denied");
        assert_eq!(json_sub["decision"], "deny");

        // 3. Root PreToolUse mints single-use call ticket cleanly.
        let root_ptu = serde_json::json!({
            "conversationId": cid,
            "rootConversationId": cid,
            "cwd": tmp.path().to_string_lossy(),
            "toolCall": {
                "id": "tc-root-1",
                "name": "run_command",
                "args": { "CommandLine": "callyard list" }
            }
        })
        .to_string();
        let (tag_root, json_root) = handle_agy_hook_with_client(
            "pre-tool-use",
            &root_ptu,
            None,
            Instant::now() + Duration::from_secs(2),
            &hook_client,
        );
        assert_eq!(tag_root, "ticket_minted");
        assert!(
            json_root["overwrite"]["CommandLine"]
                .as_str()
                .is_some_and(|c| c.contains("CALLYARD_CALL_TICKET="))
        );

        // 4. PreInvocation `/callyard list` intercepts with zero tokens (`terminationBehavior == "terminate"`),
        //    while bare `/callyard` returns `{}` (falling through to SKILL.md)!
        let slash_list = serde_json::json!({
            "conversationId": cid,
            "rootConversationId": cid,
            "invocationNum": 0,
            "lastUserInput": "/callyard list",
            "transcriptPath": tr_path.to_string_lossy(),
            "artifactDirectoryPath": art_dir.to_string_lossy(),
        })
        .to_string();
        let (tag_slash, json_slash) = handle_agy_hook_with_client(
            "pre-invocation",
            &slash_list,
            None,
            Instant::now() + Duration::from_secs(2),
            &hook_client,
        );
        assert_eq!(tag_slash, "slash_terminated");
        assert_eq!(json_slash["terminationBehavior"], "terminate");

        let bare_slash = serde_json::json!({
            "conversationId": cid,
            "rootConversationId": cid,
            "invocationNum": 0,
            "lastUserInput": "/callyard",
            "transcriptPath": tr_path.to_string_lossy(),
            "artifactDirectoryPath": art_dir.to_string_lossy(),
        })
        .to_string();
        let (tag_bare, json_bare) = handle_agy_hook_with_client(
            "pre-invocation",
            &bare_slash,
            None,
            Instant::now() + Duration::from_secs(2),
            &hook_client,
        );
        assert_eq!(tag_bare, "pre_invocation_noop");
        assert!(json_bare.get("terminationBehavior").is_none());

        // 5. Join `agy` root, append a real `CHECKPOINT` to `transcript.jsonl`, and verify:
        //    - PreInvocation(0) injects `STANDING_GUIDANCE` BEFORE Mail #1, WITHOUT acking yet!
        //    - Stop commits `/guidance-ack` strictly AFTER turn finishes (`ADR-0009`), debouncing next turn!
        srv.broker()
            .handle_request(
                PeerCreds::new(callyard_daemon::current_euid(), std::process::id()),
                &RpcRequest::new(
                    None,
                    CallerClaim::default(),
                    RpcMethod::JoinAs {
                        name: Some("agy-main".to_string()),
                        target_session: Some(cid.to_string()),
                        reclaim: false,
                        description: "agy test".to_string(),
                        confirmation_id: None,
                    },
                ),
            )
            .into_result()
            .expect("join agy-main");

        let mut tr_fh = OpenOptions::new()
            .append(true)
            .open(&tr_path)
            .expect("open tr");
        writeln!(
            tr_fh,
            "{{\"type\":\"CHECKPOINT\",\"summary\":\"compacted\"}}"
        )
        .expect("cp");

        let pi_after_cp = serde_json::json!({
            "conversationId": cid,
            "rootConversationId": cid,
            "invocationNum": 0,
            "lastUserInput": "hello",
            "transcriptPath": tr_path.to_string_lossy(),
            "artifactDirectoryPath": art_dir.to_string_lossy(),
        })
        .to_string();
        let (tag_cp, json_cp) = handle_agy_hook_with_client(
            "pre-invocation",
            &pi_after_cp,
            None,
            Instant::now() + Duration::from_secs(2),
            &hook_client,
        );
        assert_eq!(tag_cp, "pre_invocation_guidance_injected");
        assert!(
            json_cp["injectSteps"][0]["systemMessage"]["systemMessage"]
                .as_str()
                .is_some_and(|s| s.contains("Callyard standing guidance"))
        );

        // Verify stale `lastUserInput` `/callyard list` is NOT re-executed when a `SYSTEM_MESSAGE`
        // wake-up turn arrives (`O-H3`)!
        writeln!(
            tr_fh,
            "{{\"step_index\":2,\"type\":\"SYSTEM_MESSAGE\",\"source\":\"SYSTEM\",\"content\":\"callyard @peer #abc type 1: wake\"}}"
        )
        .expect("sys");
        let stale_slash_on_wake = serde_json::json!({
            "conversationId": cid,
            "rootConversationId": cid,
            "invocationNum": 0,
            "lastUserInput": "/callyard list",
            "transcriptPath": tr_path.to_string_lossy(),
            "artifactDirectoryPath": art_dir.to_string_lossy(),
        })
        .to_string();
        let (tag_wake, json_wake) = handle_agy_hook_with_client(
            "pre-invocation",
            &stale_slash_on_wake,
            None,
            Instant::now() + Duration::from_secs(2),
            &hook_client,
        );
        assert_ne!(
            tag_wake, "slash_terminated",
            "stale lastUserInput must NEVER re-execute when latest transcript step is SYSTEM_MESSAGE"
        );
        assert!(json_wake.get("terminationBehavior").is_none());

        // Before `Stop`, guidance is STILL un-acked in SQLite (`ADR-0009`)!
        let conv_id = srv
            .broker()
            .store()
            .get_active_attachment_by_native("agy", cid)
            .expect("get att")
            .expect("att")
            .conversation_id;
        assert!(
            srv.broker()
                .store()
                .check_guidance(&conv_id)
                .expect("chk")
                .0,
            "guidance must NOT be acked before Stop"
        );

        // Now fire `Stop` -> commits ack -> next PreInvocation is debounced!
        let stop_ev = serde_json::json!({
            "conversationId": cid,
            "rootConversationId": cid,
            "transcriptPath": tr_path.to_string_lossy(),
            "artifactDirectoryPath": art_dir.to_string_lossy(),
        })
        .to_string();
        let (tag_stop, _) = handle_agy_hook_with_client(
            "stop",
            &stop_ev,
            None,
            Instant::now() + Duration::from_secs(2),
            &hook_client,
        );
        assert_eq!(tag_stop, "stop_idle");
        assert!(
            !srv.broker()
                .store()
                .check_guidance(&conv_id)
                .expect("chk2")
                .0,
            "guidance must be acked strictly after Stop"
        );

        let (tag_deb, _) = handle_agy_hook_with_client(
            "pre-invocation",
            &pi_after_cp,
            None,
            Instant::now() + Duration::from_secs(2),
            &hook_client,
        );
        assert_eq!(tag_deb, "pre_invocation_noop");

        let _ = fs::remove_file(agy_state_file_path(&hook_client, cid));
        srv.shutdown();
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn agy_round2_state_symlink_post_tool_outcome_and_checkpoint_retry() {
        use callyard_daemon::{
            DaemonServer, OperatorProbe, OperatorTerminalVerdict, PeerCreds, ServerConfig,
        };

        struct TestAgyProbe;
        impl OperatorProbe for TestAgyProbe {
            fn check_current_process(&self) -> OperatorTerminalVerdict {
                OperatorTerminalVerdict::allowed(10, "/dev/ttys001")
            }
            fn check_peer_pid(&self, _pid: u32) -> OperatorTerminalVerdict {
                OperatorTerminalVerdict::allowed(10, "/dev/ttys001")
            }
            fn is_pid_descendant_of(&self, _a: u32, _d: u32) -> bool {
                true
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

        // 1. `extract_post_tool_outcome` distinguishes ok vs error (`Astra M2`).
        assert_eq!(
            extract_post_tool_outcome(r#"{"tool_response":{"exit_code":0}}"#),
            "ok"
        );
        assert_eq!(
            extract_post_tool_outcome(r#"{"tool_response":{"is_error":true,"stderr":"boom"}}"#),
            "error"
        );
        assert_eq!(extract_post_tool_outcome(r#"{"exit_code":2}"#), "error");
        assert_eq!(
            extract_post_tool_outcome(r#"{"error":"permission denied"}"#),
            "error"
        );

        // 2. State file lives inside a 0700 state dir and rejects symlinked target (`Opus H3`, `Astra M6`).
        let tmp = tempfile::tempdir().expect("tempdir");
        let _state_guard = AgyStateDirGuard::new(tmp.path().join("agy-test-state"));
        let state_root = tmp.path().join("state");
        let state_dir = state_root.join("agy-hook-state");
        let victim = tmp.path().join("victim.txt");
        fs::write(&victim, "DO_NOT_OVERWRITE").expect("victim");
        fs::create_dir_all(&state_dir).expect("mkdir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::{PermissionsExt, symlink};
            fs::set_permissions(&state_root, fs::Permissions::from_mode(0o700)).expect("chmod");
            fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).expect("chmod");
            let state_path = state_dir.join("agy-state-test.json");
            symlink(&victim, &state_path).expect("symlink");
            let st = AgyLocalState {
                detected_checkpoint_count: 3,
                ..AgyLocalState::default()
            };
            assert!(save_agy_local_state(&state_path, &st).is_err());
            assert_eq!(
                fs::read_to_string(&victim).expect("read victim"),
                "DO_NOT_OVERWRITE"
            );
            fs::remove_file(&state_path).expect("unlink");
            save_agy_local_state(&state_path, &st).expect("clean save");
            let loaded = load_agy_local_state(&state_path);
            assert_eq!(loaded.detected_checkpoint_count, 3);
        }

        // 3. Failed `RecordCompaction` RPC preserves pending `detected_checkpoint_count > recorded_checkpoint_count`
        //    and retries cleanly on the next invocation even when scan cursor is at EOF (`Opus M1`, `Astra H5`)!
        let rt = tmp.path().join("rt");
        let st_dir = tmp.path().join("st");
        let mut cfg = ServerConfig::with_dirs(rt.clone(), st_dir);
        cfg.broker_config.operator_probe = std::sync::Arc::new(TestAgyProbe);
        let srv = DaemonServer::start(cfg).expect("start");
        let hook_client = BrokerClient::new(srv.hook_sock().to_path_buf());
        let offline_client = BrokerClient::new(rt.join("missing.sock"));

        let tr_path = tmp.path().join("tr.jsonl");
        fs::write(&tr_path, "{\"step_index\":0,\"type\":\"USER_INPUT\"}\n").expect("tr");
        let art_dir = tmp.path().join("art");
        fs::create_dir_all(&art_dir).expect("art");
        let cid_retry = format!("agy-r2-cp-retry-{}", Uuid::now_v7().simple());
        let state_file = agy_state_file_path(&hook_client, &cid_retry);
        let pi_base = serde_json::json!({
            "conversationId": cid_retry,
            "rootConversationId": cid_retry,
            "invocationNum": 0,
            "lastUserInput": "hi",
            "transcriptPath": tr_path.to_string_lossy(),
            "artifactDirectoryPath": art_dir.to_string_lossy(),
        })
        .to_string();
        let _ = handle_agy_hook_with_client(
            "pre-invocation",
            &pi_base,
            None,
            Instant::now() + Duration::from_secs(2),
            &hook_client,
        );
        let op_peer = PeerCreds::new(callyard_daemon::current_euid(), std::process::id());
        srv.broker()
            .handle_request(
                op_peer,
                &RpcRequest::new(
                    None,
                    CallerClaim::default(),
                    RpcMethod::JoinAs {
                        name: Some("agy-retry".to_string()),
                        target_session: Some(cid_retry.clone()),
                        reclaim: false,
                        description: "cp retry".to_string(),
                        confirmation_id: None,
                    },
                ),
            )
            .into_result()
            .expect("join");

        let mut tr_fh = OpenOptions::new()
            .append(true)
            .open(&tr_path)
            .expect("open tr");
        writeln!(
            tr_fh,
            "{{\"step_index\":1,\"type\":\"CHECKPOINT\",\"summary\":\"compacted\"}}"
        )
        .expect("cp");
        let _ = handle_agy_hook_with_client(
            "pre-invocation",
            &pi_base,
            None,
            Instant::now() + Duration::from_secs(2),
            &offline_client,
        );
        let conv_id = srv
            .broker()
            .store()
            .get_active_attachment_by_native("agy", &cid_retry)
            .expect("get")
            .expect("att")
            .conversation_id;
        assert!(
            !srv.broker()
                .store()
                .check_guidance(&conv_id)
                .expect("chk")
                .0,
            "offline call could not record compaction yet"
        );

        let (tag_live, json_live) = handle_agy_hook_with_client(
            "pre-invocation",
            &pi_base,
            None,
            Instant::now() + Duration::from_secs(2),
            &hook_client,
        );
        assert_eq!(tag_live, "pre_invocation_guidance_injected");
        assert!(
            json_live["injectSteps"][0]["systemMessage"]["systemMessage"]
                .as_str()
                .is_some_and(|s| s.contains("Callyard standing guidance"))
        );
        assert!(
            srv.broker()
                .store()
                .check_guidance(&conv_id)
                .expect("chk2")
                .0
        );

        // 4. `Astra M6`: unavailable transcript on non-zero turn (`initialNumSteps: 5`) MUST NOT
        //    execute stale `/callyard list` input!
        let missing_tr_slash = serde_json::json!({
            "conversationId": cid_retry,
            "rootConversationId": cid_retry,
            "invocationNum": 0,
            "initialNumSteps": 5,
            "lastUserInput": "/callyard list",
            "transcriptPath": tmp.path().join("does-not-exist.jsonl").to_string_lossy(),
            "artifactDirectoryPath": art_dir.to_string_lossy(),
        })
        .to_string();
        let (tag_missing, json_missing) = handle_agy_hook_with_client(
            "pre-invocation",
            &missing_tr_slash,
            None,
            Instant::now() + Duration::from_secs(2),
            &hook_client,
        );
        assert_ne!(
            tag_missing, "slash_terminated",
            "unavailable transcript on later turn must never execute stale slash"
        );
        assert!(json_missing.get("terminationBehavior").is_none());

        let _ = fs::remove_file(&state_file);
        srv.shutdown();
    }

    struct AgyStateDirGuard {
        prev: Option<PathBuf>,
    }

    impl AgyStateDirGuard {
        fn new(root: PathBuf) -> Self {
            let prev = TEST_AGY_STATE_DIR.with(|c| c.borrow_mut().replace(root));
            Self { prev }
        }
    }

    impl Drop for AgyStateDirGuard {
        fn drop(&mut self) {
            TEST_AGY_STATE_DIR.with(|c| {
                *c.borrow_mut() = self.prev.take();
            });
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn agy_round3_isolated_state_unrelated_stop_rejection_rotation_and_failed_rpc_guidance() {
        use callyard_daemon::{
            DaemonServer, OperatorProbe, OperatorTerminalVerdict, PeerCreds, ServerConfig,
        };
        use callyard_protocol::{DeliveryStatus, MessageType};

        struct R3Probe;
        impl OperatorProbe for R3Probe {
            fn check_current_process(&self) -> OperatorTerminalVerdict {
                OperatorTerminalVerdict::allowed(10, "/dev/ttys001")
            }
            fn check_peer_pid(&self, _pid: u32) -> OperatorTerminalVerdict {
                OperatorTerminalVerdict::allowed(10, "/dev/ttys001")
            }
            fn is_pid_descendant_of(&self, _a: u32, _d: u32) -> bool {
                true
            }
            fn verify_harness_executable(&self, _pid: u32, _h: &str) -> bool {
                true
            }
            fn is_self_callyard_binary(&self, _pid: u32) -> bool {
                true
            }
            fn is_pid_alive(&self, _pid: u32) -> bool {
                true
            }
        }

        let tmp = tempfile::tempdir().expect("tmp");
        let isolated_state_root = tmp.path().join("isolated-agy-state");
        let _guard = AgyStateDirGuard::new(isolated_state_root.clone());

        let rt = tmp.path().join("rt");
        let st_dir = tmp.path().join("st");
        let mut cfg = ServerConfig::with_dirs(rt.clone(), st_dir);
        cfg.broker_config.operator_probe = std::sync::Arc::new(R3Probe);
        cfg.worker_poll_interval = Duration::from_secs(600);
        let srv = DaemonServer::start(cfg).expect("start");
        let hook_client = BrokerClient::new(srv.hook_sock().to_path_buf());
        let offline_client = BrokerClient::new(rt.join("offline.sock"));
        let op_peer = PeerCreds::new(callyard_daemon::current_euid(), std::process::id());

        let cid = "agy-r3-cid";
        // 1. `Astra M7`: state file MUST live under the disposable temp root, never operator state.
        let sp = agy_state_file_path(&hook_client, cid);
        assert!(
            sp.starts_with(&isolated_state_root),
            "hook test state must stay isolated inside tempdir: {}",
            sp.display()
        );

        let tr_path = tmp.path().join("tr.jsonl");
        fs::write(
            &tr_path,
            "{\"step_index\":0,\"type\":\"USER_INPUT\",\"content\":\"init\"}\n",
        )
        .expect("tr");
        let art_dir = tmp.path().join("art");
        fs::create_dir_all(&art_dir).expect("art");

        let pi_json = serde_json::json!({
            "conversationId": cid,
            "rootConversationId": cid,
            "invocationNum": 0,
            "lastUserInput": "hi",
            "transcriptPath": tr_path.to_string_lossy(),
            "artifactDirectoryPath": art_dir.to_string_lossy(),
        })
        .to_string();
        let _ = handle_agy_hook_with_client(
            "pre-invocation",
            &pi_json,
            None,
            Instant::now() + Duration::from_secs(2),
            &hook_client,
        );
        srv.broker()
            .handle_request(
                op_peer,
                &RpcRequest::new(
                    None,
                    CallerClaim::default(),
                    RpcMethod::JoinAs {
                        name: Some("agy-r3".to_string()),
                        target_session: Some(cid.to_string()),
                        reclaim: false,
                        description: "r3 test".to_string(),
                        confirmation_id: None,
                    },
                ),
            )
            .into_result()
            .expect("join");
        // Establish `joined_confirmed = true` via live PreInvocation check.
        let _ = handle_agy_hook_with_client(
            "pre-invocation",
            &pi_json,
            None,
            Instant::now() + Duration::from_secs(2),
            &hook_client,
        );

        // 2. `Astra H5` (failed RPC guidance): append CHECKPOINT, call with offline broker ->
        //    MUST immediately inject `STANDING_GUIDANCE` locally for joined session!
        let mut fh = OpenOptions::new()
            .append(true)
            .open(&tr_path)
            .expect("open");
        writeln!(
            fh,
            "{{\"step_index\":1,\"type\":\"CHECKPOINT\",\"summary\":\"c1\"}}"
        )
        .expect("cp");
        drop(fh);
        let (tag_off, json_off) = handle_agy_hook_with_client(
            "pre-invocation",
            &pi_json,
            None,
            Instant::now() + Duration::from_secs(2),
            &offline_client,
        );
        assert_eq!(
            tag_off, "pre_invocation_guidance_injected",
            "joined agy session must inject local standing guidance even if broker RPC fails"
        );
        assert!(
            json_off["injectSteps"][0]["systemMessage"]["systemMessage"]
                .as_str()
                .is_some_and(|s| s.contains("Callyard standing guidance"))
        );

        // 2b. `Astra R5-H4`: While originating `Stop` has NOT run yet, `PreInvocation` MUST NOT
        //     prematurely acknowledge guidance even if the broker is healthy!
        let conv_id = srv
            .broker()
            .store()
            .get_active_attachment_by_native("agy", cid)
            .expect("get att")
            .expect("att")
            .conversation_id;
        let stop_json = serde_json::json!({
            "conversationId": cid,
            "rootConversationId": cid,
            "transcriptPath": tr_path.to_string_lossy(),
            "artifactDirectoryPath": art_dir.to_string_lossy(),
        })
        .to_string();
        // First simulate `Stop` while broker is STILL down -> graduates `awaiting_stop -> pending_ack`
        let _ = handle_agy_hook_with_client(
            "stop",
            &stop_json,
            None,
            Instant::now() + Duration::from_secs(2),
            &offline_client,
        );
        let (_, comp_before_rec, del_before_rec) = srv
            .broker()
            .store()
            .check_guidance(&conv_id)
            .expect("check before recovery");
        assert_eq!(comp_before_rec, 0);
        assert_eq!(del_before_rec, 0);

        // Now broker recovers AFTER originating `Stop` has completed (`Astra H5`, `Astra R5-H4`):
        // `PreInvocation` reconciles `RecordCompaction` + `AckGuidance` WITHOUT duplicating the banner!
        let (tag_sync, json_sync) = handle_agy_hook_with_client(
            "pre-invocation",
            &pi_json,
            None,
            Instant::now() + Duration::from_secs(2),
            &hook_client,
        );
        assert_eq!(
            tag_sync, "pre_invocation_noop",
            "broker recovery after completed Stop must ack without duplicate injection (ADR-0009)"
        );
        assert!(
            json_sync.get("injectSteps").is_none(),
            "no duplicate injectSteps after outage local guidance: {json_sync}"
        );
        let (restore_after_sync, comp_ep_after, del_ep_after) = srv
            .broker()
            .store()
            .check_guidance(&conv_id)
            .expect("check guidance");
        assert!(!restore_after_sync);
        assert_eq!(comp_ep_after, 1);
        assert_eq!(del_ep_after, 1);

        // 2c. `Astra R5-H4` ordering check: another outage compaction injected at `PreInvocation`
        //     where the broker returns BEFORE `Stop` MUST NOT ack prior to `Stop`!
        let mut fh2 = OpenOptions::new()
            .append(true)
            .open(&tr_path)
            .expect("open2");
        writeln!(
            fh2,
            "{{\"step_index\":2,\"type\":\"CHECKPOINT\",\"summary\":\"c2\"}}"
        )
        .expect("cp2");
        drop(fh2);
        let (tag_off2, _) = handle_agy_hook_with_client(
            "pre-invocation",
            &pi_json,
            None,
            Instant::now() + Duration::from_secs(2),
            &offline_client,
        );
        assert_eq!(tag_off2, "pre_invocation_guidance_injected");
        // Broker comes back BEFORE `Stop` runs; `Stop` itself records & acks cleanly!
        let _ = handle_agy_hook_with_client(
            "stop",
            &stop_json,
            None,
            Instant::now() + Duration::from_secs(2),
            &hook_client,
        );
        let (restore_after_stop2, comp_ep2, del_ep2) = srv
            .broker()
            .store()
            .check_guidance(&conv_id)
            .expect("check guidance after stop2");
        assert!(!restore_after_stop2);
        assert_eq!(comp_ep2, 2);
        assert_eq!(del_ep2, 2);

        // 3. `Astra H5` + `Astra R5-H4` + `Opus L3`:
        //    (a) Rotate to a 1-checkpoint file -> MUST record & inject guidance.
        let rotated_tr = tmp.path().join("tr-rotated.jsonl");
        fs::write(
            &rotated_tr,
            "{\"step_index\":0,\"type\":\"CHECKPOINT\",\"summary\":\"rot\"}\n",
        )
        .expect("rot");
        fs::rename(&rotated_tr, &tr_path).expect("rename rot");
        let (tag_rot, json_rot) = handle_agy_hook_with_client(
            "pre-invocation",
            &pi_json,
            None,
            Instant::now() + Duration::from_secs(2),
            &hook_client,
        );
        assert_eq!(
            tag_rot, "pre_invocation_guidance_injected",
            "rotated transcript checkpoint must trigger RecordCompaction and guidance injection"
        );
        assert!(
            json_rot["injectSteps"][0]["systemMessage"]["systemMessage"]
                .as_str()
                .is_some_and(|s| s.contains("Callyard standing guidance"))
        );
        let _ = handle_agy_hook_with_client(
            "stop",
            &stop_json,
            None,
            Instant::now() + Duration::from_secs(2),
            &hook_client,
        );

        //    (b) `Opus L3` / `Astra R5-H4`: unsynced compaction followed by rotation to a
        //        ZERO-checkpoint file while broker is healthy MUST NOT lose the compaction!
        let mut fh3 = OpenOptions::new()
            .append(true)
            .open(&tr_path)
            .expect("open3");
        writeln!(
            fh3,
            "{{\"step_index\":1,\"type\":\"CHECKPOINT\",\"summary\":\"unsynced-before-zero-rot\"}}"
        )
        .expect("cp3");
        drop(fh3);
        // Detect checkpoint during outage (unjoined or broker down, so unsynced; we force an
        // unsynced state via `offline_client` while `joined_confirmed` is temporarily false, or
        // simply verify that `pending_unsynced_compaction` survives rotation to 0 checkpoints!)
        let state_path = agy_state_file_path(&hook_client, cid);
        let mut st_before_rot = load_agy_local_state(&state_path);
        st_before_rot.detected_checkpoint_count += 1;
        st_before_rot.pending_unsynced_compaction = true;
        st_before_rot.pending_local_guidance = true;
        save_agy_local_state(&state_path, &st_before_rot).expect("save st");
        let zero_rot = tmp.path().join("tr-zero-rot.jsonl");
        fs::write(
            &zero_rot,
            "{\"step_index\":0,\"type\":\"USER_INPUT\",\"content\":\"fresh rotated file\"}\n",
        )
        .expect("zero rot");
        fs::rename(&zero_rot, &tr_path).expect("rename zero rot");
        let (tag_empty_rot, json_empty_rot) = handle_agy_hook_with_client(
            "pre-invocation",
            &pi_json,
            None,
            Instant::now() + Duration::from_secs(2),
            &hook_client,
        );
        assert_eq!(
            tag_empty_rot, "pre_invocation_guidance_injected",
            "unsynced compaction surviving rotation to 0 checkpoints must still record & inject guidance (`Astra R5-H4`, `Opus L3`)"
        );
        assert!(
            json_empty_rot["injectSteps"][0]["systemMessage"]["systemMessage"]
                .as_str()
                .is_some_and(|s| s.contains("Callyard standing guidance"))
        );
        let _ = handle_agy_hook_with_client(
            "stop",
            &stop_json,
            None,
            Instant::now() + Duration::from_secs(2),
            &hook_client,
        );

        // 4. `Astra H3`: Enqueue a failed-live-push delivery eligible for fallback, claim it via
        //    PreInvocation, then fire an UNRELATED `Stop` (transcript has NO matching SYSTEM_MESSAGE).
        //    Delivery MUST remain `Attempting` (NOT falsely promoted to `Accepted`)!
        let RpcResult::MessageSent {
            short_id,
            delivery_ids,
            ..
        } = srv
            .broker()
            .handle_request(
                op_peer,
                &RpcRequest::new(
                    None,
                    CallerClaim::default(),
                    RpcMethod::Send {
                        msg_type: MessageType::Fyi,
                        recipients: vec!["@agy-r3".to_string()],
                        body: "fallback correlation test".to_string(),
                    },
                ),
            )
            .into_result()
            .expect("send")
        else {
            panic!("expected MessageSent");
        };
        let dlv_id = delivery_ids[0].clone();
        // Mark last_error so `claim_next_agy_fallback_delivery` picks it up as live-push-failed.
        let store = srv.broker().store();
        let now = srv.broker().now_secs();
        let c1 = store
            .claim_next_delivery("test-w", 1, now, Some(callyard_store::DeliveryLane::Peer))
            .expect("claim1")
            .expect("c1");
        assert_eq!(c1.delivery_id, dlv_id);
        assert!(
            store
                .commit_attempting(
                    &dlv_id,
                    "test-w",
                    1,
                    c1.expected_attachment_gen,
                    "atm-live-fail",
                    &"a".repeat(64),
                    now,
                )
                .expect("commit1")
        );
        store
            .record_attempt_retryable(
                &dlv_id,
                "atm-live-fail",
                "agy live credentials unavailable",
                now + 60,
                now,
            )
            .expect("retryable1");

        let (tag_fb, json_fb) = handle_agy_hook_with_client(
            "pre-invocation",
            &pi_json,
            None,
            Instant::now() + Duration::from_secs(2),
            &hook_client,
        );
        assert_eq!(tag_fb, "pre_invocation_fallback_injected");
        let injected_text = json_fb["injectSteps"][0]["systemMessage"]["systemMessage"]
            .as_str()
            .expect("injected fallback text")
            .to_string();
        assert!(injected_text.contains(&short_id));

        // Append an UNRELATED turn (USER_INPUT + PLANNER_RESPONSE, NO injected fallback SYSTEM_MESSAGE)
        // and fire `Stop`: MUST NOT confirm delivery!
        let mut fh = OpenOptions::new()
            .append(true)
            .open(&tr_path)
            .expect("open");
        writeln!(
            fh,
            "{{\"step_index\":2,\"type\":\"USER_INPUT\",\"content\":\"unrelated\"}}"
        )
        .expect("u");
        writeln!(
            fh,
            "{{\"step_index\":3,\"type\":\"PLANNER_RESPONSE\",\"content\":\"unrelated reply\"}}"
        )
        .expect("p");
        drop(fh);
        let _ = handle_agy_hook_with_client(
            "stop",
            &stop_json,
            None,
            Instant::now() + Duration::from_secs(2),
            &hook_client,
        );
        let d_after_unrelated = store.get_delivery(&dlv_id).expect("get").expect("exists");
        assert_eq!(
            d_after_unrelated.status,
            DeliveryStatus::Attempting,
            "unrelated Stop without transcript envelope MUST NOT promote Attempting -> Accepted"
        );

        // Now test positive correlation with a fresh second delivery whose injected SYSTEM_MESSAGE
        // DOES appear in transcript.jsonl at step_index >= claimed_step!
        // First settle the earlier stale attempt to `unknown` so the lane unblocks cleanly.
        assert_eq!(
            store
                .settle_stale_agy_fallback_deliveries(now + 200)
                .expect("settle"),
            1
        );
        assert_eq!(
            store
                .get_delivery(&dlv_id)
                .expect("get")
                .expect("ex")
                .status,
            DeliveryStatus::Unknown
        );

        let RpcResult::MessageSent {
            delivery_ids: delivery_ids2,
            ..
        } = srv
            .broker()
            .handle_request(
                op_peer,
                &RpcRequest::new(
                    None,
                    CallerClaim::default(),
                    RpcMethod::Send {
                        msg_type: MessageType::Fyi,
                        recipients: vec!["@agy-r3".to_string()],
                        body: "fallback positive correlation".to_string(),
                    },
                ),
            )
            .into_result()
            .expect("send2")
        else {
            panic!("expected MessageSent");
        };
        let dlv_id2 = delivery_ids2[0].clone();
        let c2 = store
            .claim_next_delivery(
                "test-w",
                1,
                now + 201,
                Some(callyard_store::DeliveryLane::Peer),
            )
            .expect("claim2")
            .expect("c2");
        assert_eq!(c2.delivery_id, dlv_id2);
        assert!(
            store
                .commit_attempting(
                    &dlv_id2,
                    "test-w",
                    1,
                    c2.expected_attachment_gen,
                    "atm-live-fail-2",
                    &"b".repeat(64),
                    now + 201,
                )
                .expect("commit2")
        );
        store
            .record_attempt_retryable(
                &dlv_id2,
                "atm-live-fail-2",
                "agy live credentials unavailable",
                now + 260,
                now + 201,
            )
            .expect("retryable2");
        let (tag_fb2, json_fb2) = handle_agy_hook_with_client(
            "pre-invocation",
            &pi_json,
            None,
            Instant::now() + Duration::from_secs(2),
            &hook_client,
        );
        assert_eq!(tag_fb2, "pre_invocation_fallback_injected");
        let injected2 = json_fb2["injectSteps"][0]["systemMessage"]["systemMessage"]
            .as_str()
            .expect("injected2");
        let mut fh = OpenOptions::new()
            .append(true)
            .open(&tr_path)
            .expect("open");
        writeln!(
            fh,
            "{}",
            serde_json::json!({
                "step_index": 4,
                "type": "SYSTEM_MESSAGE",
                "source": "SYSTEM",
                "content": injected2
            })
        )
        .expect("sys");
        drop(fh);
        let _ = handle_agy_hook_with_client(
            "stop",
            &stop_json,
            None,
            Instant::now() + Duration::from_secs(2),
            &hook_client,
        );
        let d2 = store.get_delivery(&dlv_id2).expect("get2").expect("ex2");
        assert_eq!(
            d2.status,
            DeliveryStatus::Accepted,
            "Stop with matching originating-turn SYSTEM_MESSAGE envelope MUST confirm delivery"
        );

        // 5. `Astra H4` + `Opus #1`: Transient RPC outage during confirmed `Stop` MUST preserve
        //    confirmed pending markers (`pending_fallback_confirmed_locally = true`) across the
        //    outage AND reconcile cleanly on the next `PreInvocation` when the broker returns —
        //    AND even if the delivery was already settled `unknown` (e.g. >90s / ceiling),
        //    `ObservePrompt` resolves it via exact attempt+SHA-bound native evidence!
        let RpcResult::MessageSent {
            delivery_ids: delivery_ids3,
            ..
        } = srv
            .broker()
            .handle_request(
                op_peer,
                &RpcRequest::new(
                    None,
                    CallerClaim::default(),
                    RpcMethod::Send {
                        msg_type: MessageType::Fyi,
                        recipients: vec!["@agy-r3".to_string()],
                        body: "fallback transient outage + late ObservePrompt".to_string(),
                    },
                ),
            )
            .into_result()
            .expect("send3")
        else {
            panic!("expected MessageSent");
        };
        let dlv_id3 = delivery_ids3[0].clone();
        let c3 = store
            .claim_next_delivery(
                "test-w",
                1,
                now + 300,
                Some(callyard_store::DeliveryLane::Peer),
            )
            .expect("claim3")
            .expect("c3");
        assert_eq!(c3.delivery_id, dlv_id3);
        assert!(
            store
                .commit_attempting(
                    &dlv_id3,
                    "test-w",
                    1,
                    c3.expected_attachment_gen,
                    "atm-live-fail-3",
                    &"c".repeat(64),
                    now + 300,
                )
                .expect("commit3")
        );
        store
            .record_attempt_retryable(
                &dlv_id3,
                "atm-live-fail-3",
                "agy live credentials unavailable",
                now + 360,
                now + 300,
            )
            .expect("retryable3");
        let (tag_fb3, json_fb3) = handle_agy_hook_with_client(
            "pre-invocation",
            &pi_json,
            None,
            Instant::now() + Duration::from_secs(2),
            &hook_client,
        );
        assert_eq!(tag_fb3, "pre_invocation_fallback_injected");
        let injected3 = json_fb3["injectSteps"][0]["systemMessage"]["systemMessage"]
            .as_str()
            .expect("injected3");
        let mut fh = OpenOptions::new()
            .append(true)
            .open(&tr_path)
            .expect("open3");
        writeln!(
            fh,
            "{}",
            serde_json::json!({
                "step_index": 5,
                "type": "SYSTEM_MESSAGE",
                "source": "SYSTEM_SDK",
                "content": format!("<SYSTEM_MESSAGE>\n{injected3}\n</SYSTEM_MESSAGE>")
            })
        )
        .expect("sys3");
        drop(fh);
        // Fire `Stop` while broker is OFFLINE -> confirmed pending state MUST be preserved!
        let _ = handle_agy_hook_with_client(
            "stop",
            &stop_json,
            None,
            Instant::now() + Duration::from_secs(2),
            &offline_client,
        );
        let saved_after_off = load_agy_local_state(&agy_state_file_path(&hook_client, cid));
        assert_eq!(
            saved_after_off.pending_fallback_delivery_id.as_deref(),
            Some(dlv_id3.as_str()),
            "confirmed fallback marker MUST survive transient RPC outage on Stop (Astra H4)"
        );
        assert!(saved_after_off.pending_fallback_confirmed_locally);
        // Simulate periodic sweeper hitting the 30-min ceiling -> settles d3 to `Unknown`
        assert_eq!(
            store
                .settle_stale_agy_fallback_deliveries(now + 3000)
                .expect("settle ceiling"),
            1
        );
        assert_eq!(
            store
                .get_delivery(&dlv_id3)
                .expect("get3")
                .expect("ex3")
                .status,
            DeliveryStatus::Unknown
        );
        // When broker comes back on next `PreInvocation`, Step 3b sees `InvalidState` on
        // `ConfirmAgyFallback` and resolves `Unknown -> Accepted` via exact SHA `ObservePrompt` (`Opus #1`)!
        let _ = handle_agy_hook_with_client(
            "pre-invocation",
            &pi_json,
            None,
            Instant::now() + Duration::from_secs(2),
            &hook_client,
        );
        let d3_final = store.get_delivery(&dlv_id3).expect("g3f").expect("e3f");
        assert_eq!(
            d3_final.status,
            DeliveryStatus::Accepted,
            "late ObservePrompt with exact SYSTEM_SDK SHA-256 must resolve settled unknown fallback (Opus #1)"
        );

        // 6. `Astra R5-H1`: Full hook-to-store negative control — missing `step_index` and
        //    missing `[Callyard next-turn fallback ...]` prefix `SYSTEM_SDK` fixtures MUST NOT
        //    settle `attempting` or `unknown` deliveries to `Accepted` via generic `Stop` observation!
        let RpcResult::MessageSent {
            delivery_ids: delivery_ids4,
            ..
        } = srv
            .broker()
            .handle_request(
                op_peer,
                &RpcRequest::new(
                    None,
                    CallerClaim::default(),
                    RpcMethod::Send {
                        msg_type: MessageType::Fyi,
                        recipients: vec!["@agy-r3".to_string()],
                        body: "fallback missing step_index".to_string(),
                    },
                ),
            )
            .into_result()
            .expect("send4")
        else {
            panic!("expected MessageSent");
        };
        let dlv_bad_idx = delivery_ids4[0].clone();
        let c4 = store
            .claim_next_delivery(
                "test-w",
                1,
                now + 3100,
                Some(callyard_store::DeliveryLane::Peer),
            )
            .expect("claim4")
            .expect("c4");
        assert_eq!(c4.delivery_id, dlv_bad_idx);
        assert!(
            store
                .commit_attempting(
                    &dlv_bad_idx,
                    "test-w",
                    1,
                    c4.expected_attachment_gen,
                    "atm-live-fail-4",
                    &"d".repeat(64),
                    now + 3100,
                )
                .expect("commit4")
        );
        store
            .record_attempt_retryable(
                &dlv_bad_idx,
                "atm-live-fail-4",
                "agy live credentials unavailable",
                now + 3160,
                now + 3100,
            )
            .expect("retryable4");
        let (tag_bi, json_bi) = handle_agy_hook_with_client(
            "pre-invocation",
            &pi_json,
            None,
            Instant::now() + Duration::from_secs(2),
            &hook_client,
        );
        assert_eq!(tag_bi, "pre_invocation_fallback_injected");
        let inj_bi = json_bi["injectSteps"][0]["systemMessage"]["systemMessage"]
            .as_str()
            .expect("inj_bi");
        // Write BOTH bad fixtures: missing `step_index`, AND valid `step_index` without fallback prefix!
        let bare_env_bi = inj_bi.split_once('\n').map_or(inj_bi, |(_, rest)| rest);
        let mut fh_bi = OpenOptions::new()
            .append(true)
            .open(&tr_path)
            .expect("open bi");
        writeln!(
            fh_bi,
            "{}",
            serde_json::json!({
                "type": "SYSTEM_MESSAGE",
                "source": "SYSTEM_SDK",
                "content": format!("<SYSTEM_MESSAGE>\n{inj_bi}\n</SYSTEM_MESSAGE>")
            })
        )
        .expect("bad missing idx");
        writeln!(
            fh_bi,
            "{}",
            serde_json::json!({
                "step_index": 9,
                "type": "SYSTEM_MESSAGE",
                "source": "SYSTEM_SDK",
                "content": format!("<SYSTEM_MESSAGE>\n{bare_env_bi}\n</SYSTEM_MESSAGE>")
            })
        )
        .expect("bad missing prefix");
        drop(fh_bi);
        let _ = handle_agy_hook_with_client(
            "stop",
            &stop_json,
            None,
            Instant::now() + Duration::from_secs(2),
            &hook_client,
        );
        let d_bi = store.get_delivery(&dlv_bad_idx).expect("gbi").expect("ebi");
        assert_eq!(
            d_bi.status,
            DeliveryStatus::Attempting,
            "missing step_index / missing fallback prefix SYSTEM_SDK steps must NEVER settle via generic Stop observation (`Astra R5-H1`)"
        );

        // 7. `Astra R5-H2` / `Opus L4`: DeadlineExceeded during Stop fallback scan MUST preserve
        //    pending fallback markers so the next hook confirms cleanly!
        // Settle the earlier unconfirmed `dlv_bad_idx` delivery so `dlv_dl` is next in line.
        store
            .settle_stale_agy_fallback_deliveries(now + 8000)
            .expect("settle prev");
        let RpcResult::MessageSent {
            delivery_ids: delivery_ids5,
            ..
        } = srv
            .broker()
            .handle_request(
                op_peer,
                &RpcRequest::new(
                    None,
                    CallerClaim::default(),
                    RpcMethod::Send {
                        msg_type: MessageType::Fyi,
                        recipients: vec!["@agy-r3".to_string()],
                        body: "fallback deadline preservation check".to_string(),
                    },
                ),
            )
            .into_result()
            .expect("send5")
        else {
            panic!("expected MessageSent");
        };
        let dlv_dl = delivery_ids5[0].clone();
        let c5 = store
            .claim_next_delivery(
                "test-w",
                1,
                now + 8100,
                Some(callyard_store::DeliveryLane::Peer),
            )
            .expect("claim5")
            .expect("c5");
        assert_eq!(c5.delivery_id, dlv_dl);
        assert!(
            store
                .commit_attempting(
                    &dlv_dl,
                    "test-w",
                    1,
                    c5.expected_attachment_gen,
                    "atm-live-fail-5",
                    &"e".repeat(64),
                    now + 8100,
                )
                .expect("commit5")
        );
        store
            .record_attempt_retryable(
                &dlv_dl,
                "atm-live-fail-5",
                "agy live credentials unavailable",
                now + 8160,
                now + 8100,
            )
            .expect("retryable5");
        let (tag_dl, json_dl) = handle_agy_hook_with_client(
            "pre-invocation",
            &pi_json,
            None,
            Instant::now() + Duration::from_secs(2),
            &hook_client,
        );
        assert_eq!(tag_dl, "pre_invocation_fallback_injected");
        let inj_dl = json_dl["injectSteps"][0]["systemMessage"]["systemMessage"]
            .as_str()
            .expect("inj_dl");
        let mut fh_dl = OpenOptions::new()
            .append(true)
            .open(&tr_path)
            .expect("open dl");
        writeln!(
            fh_dl,
            "{}",
            serde_json::json!({
                "step_index": 12,
                "type": "SYSTEM_MESSAGE",
                "source": "SYSTEM_SDK",
                "content": format!("<SYSTEM_MESSAGE>\n{inj_dl}\n</SYSTEM_MESSAGE>")
            })
        )
        .expect("write dl");
        drop(fh_dl);
        // Call `Stop` with an ALREADY-EXPIRED deadline -> scan returns DeadlineExceeded and MUST
        // preserve `pending_fallback_delivery_id`!
        let expired_dl = Instant::now()
            .checked_sub(Duration::from_millis(1))
            .unwrap_or_else(Instant::now);
        let _ = handle_agy_hook_with_client("stop", &stop_json, None, expired_dl, &hook_client);
        let st_after_dl = load_agy_local_state(&agy_state_file_path(&hook_client, cid));
        assert_eq!(
            st_after_dl.pending_fallback_delivery_id.as_deref(),
            Some(dlv_dl.as_str()),
            "DeadlineExceeded during fallback scan must preserve pending markers (`Astra R5-H2`, `Opus L4`)"
        );
        // Next hook with fresh deadline confirms `dlv_dl` -> `Accepted`!
        let _ = handle_agy_hook_with_client(
            "stop",
            &stop_json,
            None,
            Instant::now() + Duration::from_secs(2),
            &hook_client,
        );
        let d_dl_final = store.get_delivery(&dlv_dl).expect("gdl").expect("edl");
        assert_eq!(d_dl_final.status, DeliveryStatus::Accepted);

        // 7. `Opus R6-L5`: Normal guidance injected while broker is healthy, then broker fails
        //    at `Stop` -> next `PreInvocation` after broker recovery reconciles `AckGuidance`
        //    WITHOUT injecting a duplicate banner!
        let mut fh_r6 = OpenOptions::new()
            .append(true)
            .open(&tr_path)
            .expect("open r6");
        writeln!(fh_r6, r#"{{"step_index":20,"type":"CHECKPOINT"}}"#).expect("write cp r6");
        drop(fh_r6);
        let (tag_r6_inj, json_r6_inj) = handle_agy_hook_with_client(
            "pre-invocation",
            &pi_json,
            None,
            Instant::now() + Duration::from_secs(2),
            &hook_client,
        );
        assert_eq!(tag_r6_inj, "pre_invocation_guidance_injected");
        assert!(
            json_r6_inj["injectSteps"][0]["systemMessage"]["systemMessage"]
                .as_str()
                .is_some_and(|s| s.contains("Callyard standing guidance"))
        );
        // Simulate broker outage at `Stop` -> `AckGuidance` fails and graduates to `locally_guided_pending_ack`!
        let _ = handle_agy_hook_with_client(
            "stop",
            &stop_json,
            None,
            Instant::now() + Duration::from_secs(2),
            &offline_client,
        );
        let st_r6 = load_agy_local_state(&agy_state_file_path(&hook_client, cid));
        assert!(
            st_r6.locally_guided_pending_ack,
            "failed Stop ack must graduate to locally_guided_pending_ack (`Opus R6-L5`)"
        );
        // Next `PreInvocation` after broker recovers reconciles ack with ZERO duplicate banner!
        let (tag_r6_rec, json_r6_rec) = handle_agy_hook_with_client(
            "pre-invocation",
            &pi_json,
            None,
            Instant::now() + Duration::from_secs(2),
            &hook_client,
        );
        assert_eq!(
            tag_r6_rec, "pre_invocation_noop",
            "reconciling failed Stop ack must NOT inject a duplicate guidance banner: {json_r6_rec}"
        );
        assert!(json_r6_rec.get("injectSteps").is_none());
        let (restore_after_r6, _, _) = store.check_guidance(&conv_id).expect("chk r6");
        assert!(!restore_after_r6);

        // Verify `agy` terminal sandbox enabled via `~/.gemini/config/config.json` (`userSettings.enableTerminalSandbox: true`)
        // triggers outside-sandbox UDS relay even without `--sandbox` on the `agy` CLI command line.
        let agy_cfg_path = tmp.path().join("agy-config.json");
        fs::write(
            &agy_cfg_path,
            r#"{"userSettings":{"enableTerminalSandbox":true}}"#,
        )
        .expect("write agy config");
        let (sb_cfg, perm_cfg) = derive_sandbox_and_permission_from_inputs_with_agy(
            "agy",
            Some("agy --conversation=abc"),
            tmp.path(),
            "default",
            None,
            None,
            None,
            Some(&agy_cfg_path),
        );
        assert_eq!(sb_cfg, "sandbox");
        assert_eq!(perm_cfg, "default");
        let (sb_nosb, _) = derive_sandbox_and_permission_from_inputs_with_agy(
            "agy",
            Some("agy --sandbox=false --conversation=abc"),
            tmp.path(),
            "default",
            None,
            None,
            None,
            Some(&agy_cfg_path),
        );
        assert_eq!(sb_nosb, "default");

        // Go-flag variants (`--dangerously-skip-permissions=true`, `-dangerously-skip-permissions`, `-sandbox`)
        // must never overstate isolation (`Astra H3`).
        let (sb_skip_eq, perm_skip_eq) = derive_sandbox_and_permission_from_inputs_with_agy(
            "agy",
            Some("agy --dangerously-skip-permissions=true --conversation=abc"),
            tmp.path(),
            "default",
            None,
            None,
            None,
            Some(&agy_cfg_path),
        );
        assert_eq!(sb_skip_eq, "sandbox");
        assert_eq!(perm_skip_eq, "dangerously-skip-permissions");

        let (sb_single_dash, perm_single_dash) = derive_sandbox_and_permission_from_inputs_with_agy(
            "agy",
            Some("agy -sandbox -dangerously-skip-permissions"),
            tmp.path(),
            "default",
            None,
            None,
            None,
            None,
        );
        assert_eq!(sb_single_dash, "sandbox");
        assert_eq!(perm_single_dash, "dangerously-skip-permissions");

        // Corrupt or oversized config fails conservative (`unknown`, `Astra M4`).
        let corrupt_cfg = tmp.path().join("agy-corrupt.json");
        fs::write(&corrupt_cfg, "{corrupt").expect("write corrupt");
        let (sb_corrupt, _) = derive_sandbox_and_permission_from_inputs_with_agy(
            "agy",
            Some("agy --conversation=abc"),
            tmp.path(),
            "default",
            None,
            None,
            None,
            Some(&corrupt_cfg),
        );
        assert_eq!(sb_corrupt, "unknown");

        // SessionStart with `enableTerminalSandbox: true` persists `sandbox_mode = "sandbox"` (`Astra L1`).
        let sb_cid = "agy-sandbox-session-1";
        let ss_sb = serde_json::json!({
            "conversationId": sb_cid,
            "rootConversationId": sb_cid,
            "cwd": tmp.path().to_string_lossy(),
            "modelName": "gemini-pro",
        })
        .to_string();
        let (tag_ss_sb, _) = handle_agy_hook_with_client_and_config(
            "session-start",
            &ss_sb,
            None,
            Some(&agy_cfg_path),
            Instant::now() + Duration::from_secs(2),
            &hook_client,
        );
        assert_eq!(tag_ss_sb, "session_start");
        let att_sb = store
            .get_active_attachment_by_native("agy", sb_cid)
            .expect("lookup sb att")
            .expect("sb att persisted");
        assert_eq!(att_sb.sandbox_mode, "sandbox");
        assert_eq!(att_sb.permission_mode, "default");

        let relay_ptu = serde_json::json!({
            "conversationId": cid,
            "rootConversationId": cid,
            "cwd": tmp.path().to_string_lossy(),
            "toolCall": {
                "id": "tc-root-sandbox-relay",
                "name": "run_command",
                "args": { "CommandLine": "cyrd list" }
            }
        })
        .to_string();
        let (tag_relay, json_relay) = handle_agy_hook_with_client_and_config(
            "pre-tool-use",
            &relay_ptu,
            None,
            Some(&agy_cfg_path),
            Instant::now() + Duration::from_secs(2),
            &hook_client,
        );
        assert_eq!(
            tag_relay, "relayed",
            "agy enableTerminalSandbox=true must relay over hook.sock: {json_relay}"
        );
        assert!(
            json_relay["overwrite"]["CommandLine"]
                .as_str()
                .is_some_and(|c| c.starts_with("printf '%s\\n'")),
            "relayed CommandLine must print response cleanly inside sandbox: {json_relay}"
        );

        srv.shutdown();
    }
}
