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
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use callyard_daemon::{current_ppid, find_harness_ancestor_pid, process_cmdline};
use callyard_harnesses::HOOK_BUDGET_MS;
use callyard_harnesses::claude::{
    ClaudeHookInput, ClaudePreToolDecision, classify_claude_pre_tool_use, claude_deny_output,
    claude_fail_closed_command_output, claude_inject_ticket_output,
    extract_incoming_envelope_sha256,
};
use callyard_harnesses::codex::{
    CodexHookInput, CodexPreToolDecision, classify_codex_pre_tool_use, codex_deny_output,
    codex_relay_output,
};
use callyard_protocol::{
    CallerClaim, ErrorCode, RpcMethod, RpcRequest, RpcResult, canonical_request_digest,
};
use uuid::Uuid;

use crate::client::{BrokerClient, ClientError};

/// Maximum stdin payload read by a hook invocation (256 KiB cap prevents unbounded reads, `M10`).
const MAX_HOOK_STDIN_BYTES: u64 = 256 * 1024;

/// Entrypoint for `callyard hook <harness> <event>`.
///
/// Strictly bounded to [`HOOK_BUDGET_MS`] (150 ms) wall-clock duration. On timeout or stalled
/// daemon, returns cleanly so the harness is never hung while protected operations fail closed.
pub fn run_hook(harness: &str, event: &str, stdout: &mut impl Write) -> ExitCode {
    let started = Instant::now();
    let deadline = started + Duration::from_millis(HOOK_BUDGET_MS);

    let mut raw_stdin = String::new();
    let _ = io::stdin()
        .take(MAX_HOOK_STDIN_BYTES)
        .read_to_string(&mut raw_stdin);

    let (outcome_tag, out_json) = match harness.to_ascii_lowercase().as_str() {
        "claude" => handle_claude_hook(event, &raw_stdin, deadline),
        "codex" => handle_codex_hook(event, &raw_stdin, deadline),
        _ => ("unknown_harness", serde_json::json!({})),
    };

    let text = serde_json::to_string(&out_json).unwrap_or_else(|_| "{}".to_string());
    let _ = writeln!(stdout, "{text}");
    let _ = stdout.flush();

    maybe_log_hook_timing(harness, event, outcome_tag, started.elapsed());
    ExitCode::SUCCESS
}

/// Optional opt-in timing trace (`CALLYARD_HOOK_TIMING_LOG=<path>`) used by live verification
/// probes to measure genuine joined `PreToolUse` ticket-mint and relay hook wall-clock latency (`Medium 3`).
fn maybe_log_hook_timing(harness: &str, event: &str, outcome: &str, elapsed: Duration) {
    let Ok(log_path) = env::var("CALLYARD_HOOK_TIMING_LOG") else {
        return;
    };
    if log_path.trim().is_empty() {
        return;
    }
    let elapsed_ms = (elapsed.as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
    let line = serde_json::json!({
        "harness": harness,
        "event": event,
        "outcome": outcome,
        "elapsed_ms": elapsed_ms,
    });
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
    let input: ClaudeHookInput = serde_json::from_str(raw_stdin).unwrap_or_default();
    let Some(sid) = input.session_id.as_deref().filter(|s| !s.trim().is_empty()) else {
        return ("no_sid", serde_json::json!({}));
    };

    match event.to_ascii_lowercase().as_str() {
        "session-start" => {
            if input.is_subagent() {
                return ("subagent_ignored", serde_json::json!({}));
            }
            let _ = register_on_hook_sock(
                "claude",
                sid,
                input.cwd.as_deref().unwrap_or("."),
                input.permission_mode.as_deref().unwrap_or("default"),
                None,
                serde_json::json!({}),
                deadline,
            );
            ("session_start", serde_json::json!({}))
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
                let client = BrokerClient::for_hook_from_env();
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
                let _ = client.call_within_deadline(&req, deadline);
                return ("prompt_observed", serde_json::json!({}));
            }
            ("prompt_ignored", serde_json::json!({}))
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

/// Derives real harness sandbox & permission modes strictly from actual process CLI arguments
/// and layered harness configuration files (`Medium 2`) — NEVER trusting synthetic env overrides
/// like `CALLYARD_SANDBOX_MODE`, and NEVER overstating isolation when CLI `-c`/`--profile` or
/// project/local Claude settings can weaken the sandbox!
fn derive_real_sandbox_and_permission(
    harness: &str,
    root_pid: u32,
    cwd: &str,
    hook_permission_mode: &str,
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

    derive_sandbox_and_permission_from_inputs(
        harness,
        cmdline.as_deref(),
        Path::new(cwd),
        hook_permission_mode,
        claude_user_settings.as_deref(),
        codex_config.as_deref(),
        codex_sandbox_env.as_deref(),
    )
}

#[allow(clippy::too_many_lines)]
fn derive_sandbox_and_permission_from_inputs(
    harness: &str,
    cmdline: Option<&str>,
    cwd: &Path,
    hook_permission_mode: &str,
    claude_user_settings: Option<&Path>,
    codex_config: Option<&Path>,
    codex_sandbox_env: Option<&str>,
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

            // Layer project-level `<cwd>/.codex/config.toml` if present (never overstating isolation
            // when a trusted project config weakens `sandbox_mode` or switches `profile`!).
            let project_codex_cfg = cwd.join(".codex/config.toml");
            if project_codex_cfg.exists() {
                let Some(proj) = read_codex_config_sandbox_info(&project_codex_cfg) else {
                    return ("unknown".to_string(), hook_permission_mode.to_string());
                };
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

            let effective_profile = cli_profile.or(cfg_info.default_profile);
            if let Some(prof) = effective_profile {
                let sb = cfg_info
                    .profile_sandbox_modes
                    .get(&prof)
                    .cloned()
                    .unwrap_or_else(|| "unknown".to_string());
                return (sb, hook_permission_mode.to_string());
            }

            let sandbox = cfg_info
                .top_level_sandbox_mode
                .unwrap_or_else(|| "unknown".to_string());
            (sandbox, hook_permission_mode.to_string())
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

fn read_claude_sandbox_enabled_checked(settings_path: &Path) -> Result<Option<bool>, ()> {
    let raw = fs::read_to_string(settings_path).map_err(|_| ())?;
    parse_claude_sandbox_enabled_str(&raw)
}

#[derive(Default)]
struct CodexConfigSandboxInfo {
    top_level_sandbox_mode: Option<String>,
    default_profile: Option<String>,
    profile_sandbox_modes: std::collections::HashMap<String, String>,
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
                }
            }
        }
    }
    Some(info)
}

fn register_on_hook_sock(
    harness: &str,
    native_session_id: &str,
    cwd: &str,
    permission_mode: &str,
    model: Option<&str>,
    endpoint_meta: serde_json::Value,
    deadline: Instant,
) -> Result<(), String> {
    let root_pid = find_harness_ancestor_pid(current_ppid(), harness).unwrap_or_else(current_ppid);
    let (sandbox_mode, derived_perm) =
        derive_real_sandbox_and_permission(harness, root_pid, cwd, permission_mode);

    let client = BrokerClient::for_hook_from_env();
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
            endpoint_meta,
            agent_id: None,
        },
    );
    client
        .call_within_deadline(&req, deadline)
        .map(|_| ())
        .map_err(|e| e.to_string())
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
}
