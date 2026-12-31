//! Claude Code harness adapter (`in-session-plugin` + outside-sandbox hooks, `ADR-0005`..`0009`).

use std::path::Path;

use callyard_protocol::{canonical_command_sha256, sha256_hex};
use serde::{Deserialize, Serialize};

/// Static Claude Code plugin manifest (`.claude-plugin/plugin.json`).
pub const CLAUDE_PLUGIN_MANIFEST: &str = r#"{
  "name": "callyard",
  "version": "0.1.0",
  "description": "Callyard local peer-messaging plugin (in-session HTTP-over-UDS)"
}
"#;

/// Static Claude Code plugin hook module declaration (`hooks/hooks.json`).
pub const CLAUDE_PLUGIN_HOOKS_JSON: &str = r#"{
  "modules": ["./register.js"]
}
"#;

/// Tiny static `/callyard` slash-command entry (`commands/callyard.md`).
/// Keeps unjoined session cost minimal with zero MCP tools (`ADR-0009`).
pub const CLAUDE_COMMAND_MD: &str = "\
---
description: Callyard local peer messaging (/callyard joinas|leave|list|inbox|show)
---
Handled locally by the Callyard in-session plugin with composer-origin verification.
";

/// Generates `register.js` for Claude Code's `in-session-plugin` (`ADR-0006`, `ADR-0007`, `ADR-0009`).
///
/// Authoring invariants:
/// - EVERY `$.noun.event(...)` API call is spelled literally at its call site (`ADR-0006`).
/// - Peer mail submits via `$.prompt.submit({ text })` with default plugin attribution.
/// - `$.prompt.submit` and `POST /ack` live in SEPARATE `try/catch` blocks so an `/ack`
///   network error after a successful submit NEVER emits `ok: false` (`H2`).
/// - Stream errors / HTTP 401/403 use bounded exponential backoff (`M15`).
/// - `hookToken` is held strictly in memory (never written to disk).
#[allow(clippy::too_many_lines)]
pub fn render_claude_register_js(plugin_sock_path: &str) -> String {
    let sock_lit = serde_json::to_string(plugin_sock_path).unwrap_or_else(|_| "\"\"".to_string());
    format!(
        r#"// Callyard thin Claude Code in-session plugin (ADR-0006 / ADR-0007 / ADR-0009).
// Every $.noun.event(...) call is spelled literally for Claude's static capability scanner.
const SOCK = {sock_lit};
const NONCE = Math.random().toString(36).slice(2) + "-" + Date.now().toString(36);

// Top-level function declaration (required by Claude's static capability scanner when passing `$`).
async function postHello($, sid, info, cwd) {{
  const res = await $.http.fetch("http://localhost/hello", {{
    method: "POST",
    socketPath: SOCK,
    timeoutMs: 5000,
    headers: {{ "content-type": "application/json" }},
    body: JSON.stringify({{
      sid,
      att: NONCE,
      agent_id: (info && info.agentId) || null,
      cwd: cwd || null,
      transcript_path: (info && info.transcriptPath) || null,
      harness_version: (info && info.version) || null,
      sandbox_mode: (info && info.sandboxMode) || null,
      permission_mode: (info && info.permissionMode) || null,
    }}),
  }});
  if (res && typeof res.status === "number" && res.status >= 400) {{
    return null;
  }}
  const data = typeof res.json === "function" ? await res.json() : JSON.parse(res.text || res.body || "{{}}");
  if (data && data.ok && data.attachment_id && data.hook_token) {{
    return {{ attId: data.attachment_id, hookToken: data.hook_token }};
  }}
  return null;
}}

export function register(on) {{
  let started = false;
  let sid = "";
  let attId = "";
  let hookToken = "";
  let lastInfo = {{}};
  let lastCwd = null;

  on("session.start", async ($, e, next) => {{
    await $.command.register({{
      name: "callyard",
      description: "Callyard local peer-messaging commands",
    }});

    const info = await $.session.info();
    lastInfo = info || {{}};
    lastCwd = (e && e.cwd) || null;
    sid =
      lastInfo.sessionId ||
      lastInfo.id ||
      (lastInfo.transcriptPath
        ? String(lastInfo.transcriptPath).split("/").pop().replace(/\.jsonl$/, "")
        : "claude-" + NONCE);

    try {{
      const reg = await postHello($, sid, lastInfo, lastCwd);
      if (reg) {{
        attId = reg.attId;
        hookToken = reg.hookToken;
      }}
    }} catch (_err) {{
      // Broker may start later; reconnect loop below will retry /hello cleanly.
    }}

    if (!started) {{
      started = true;
      void (async () => {{
        let backoffMs = 750;
        while (true) {{
          try {{
            if (!attId || !hookToken) {{
              const reg = await postHello($, sid, lastInfo, lastCwd);
              if (!reg) {{
                await new Promise((r) => setTimeout(r, backoffMs));
                backoffMs = Math.min(backoffMs * 2, 5000);
                continue;
              }}
              attId = reg.attId;
              hookToken = reg.hookToken;
            }}
            const feed = await $.http.stream(
              "http://localhost/events?sid=" +
                encodeURIComponent(sid) +
                "&att=" +
                encodeURIComponent(attId),
              {{
                socketPath: SOCK,
                timeoutMs: 18000,
                headers: {{ "x-callyard-hook-token": hookToken }},
              }}
            );
            if (feed && typeof feed.status === "number" && feed.status >= 400) {{
              attId = "";
              hookToken = "";
              await new Promise((r) => setTimeout(r, backoffMs));
              backoffMs = Math.min(backoffMs * 2, 5000);
              continue;
            }}
            let sawAnyChunk = false;
            let buf = "";
            for await (const chunk of feed) {{
              sawAnyChunk = true;
              backoffMs = 750;
              buf += chunk.text || "";
              let nl;
              while ((nl = buf.indexOf("\n")) !== -1) {{
                const line = buf.slice(0, nl).trim();
                buf = buf.slice(nl + 1);
                if (!line) continue;
                let ev;
                try {{
                  ev = JSON.parse(line);
                }} catch (_parseErr) {{
                  continue;
                }}
                // Separate try/catch for $.prompt.submit vs POST /ack (`H2`):
                // if submit succeeds and /ack fails, NEVER emit ok:false!
                let submitOk = false;
                let submitRes = null;
                let submitErrText = "";
                try {{
                  // Submit with default plugin attribution so Claude visibly labels peer mail.
                  submitRes = await $.prompt.submit({{ text: ev.text }});
                  submitOk = true;
                }} catch (submitErr) {{
                  submitErrText = String(submitErr);
                }}

                if (submitOk) {{
                  const ackBody = JSON.stringify({{
                    delivery_id: ev.delivery_id,
                    attempt_id: ev.attempt_id,
                    sid,
                    att: attId,
                    ok: true,
                    submit_rejected_before_enqueue: false,
                    native_corr_id: submitRes && submitRes.id ? String(submitRes.id) : ev.attempt_id,
                    guidance_included: Boolean(ev.restore_guidance),
                    compaction_epoch: Number(ev.compaction_epoch || 0),
                  }});
                  for (let ackTry = 0; ackTry < 2; ackTry += 1) {{
                    try {{
                      await $.http.fetch("http://localhost/ack", {{
                        method: "POST",
                        socketPath: SOCK,
                        timeoutMs: 5000,
                        headers: {{
                          "content-type": "application/json",
                          "x-callyard-hook-token": hookToken,
                        }},
                        body: ackBody,
                      }});
                      break;
                    }} catch (_ackErr) {{
                      await new Promise((r) => setTimeout(r, 250));
                    }}
                  }}
                }} else {{
                  // Only claim confirmed pre-enqueue rejection for the empirically verified
                  // Claude `HooksError ... host check` rejection (`ADR-0006`, `H-D`).
                  // Any other exception stays ambiguous -> daemon records `Unknown` (never duplicates!).
                  const isConfirmedPreEnqueueReject = /HooksError[\s\S]*host check/i.test(submitErrText);
                  try {{
                    await $.http.fetch("http://localhost/ack", {{
                      method: "POST",
                      socketPath: SOCK,
                      timeoutMs: 5000,
                      headers: {{
                        "content-type": "application/json",
                        "x-callyard-hook-token": hookToken,
                      }},
                      body: JSON.stringify({{
                        delivery_id: ev.delivery_id,
                        attempt_id: ev.attempt_id,
                        sid,
                        att: attId,
                        ok: false,
                        submit_rejected_before_enqueue: isConfirmedPreEnqueueReject,
                        error: submitErrText,
                      }}),
                    }});
                  }} catch (_ackErr) {{}}
                }}
              }}
            }}
            const streamRes = feed && feed.result ? await feed.result.catch(() => null) : null;
            if ((streamRes && typeof streamRes.status === "number" && streamRes.status >= 400) || !sawAnyChunk) {{
              attId = "";
              hookToken = "";
              await new Promise((r) => setTimeout(r, backoffMs));
              backoffMs = Math.min(backoffMs * 2, 5000);
            }}
          }} catch (_streamErr) {{
            attId = "";
            hookToken = "";
            await new Promise((r) => setTimeout(r, backoffMs));
            backoffMs = Math.min(backoffMs * 2, 5000);
          }}
        }}
      }})();
    }}

    if (typeof next === "function") {{
      return next(e);
    }}
  }});

  const parseArgs = (raw) => {{
    const out = [];
    let cur = "";
    let quote = "";
    let quoteStart = -1;
    for (let i = 0; i < raw.length; i += 1) {{
      const ch = raw[i];
      if (quote) {{
        if (ch === quote) {{
          quote = "";
          quoteStart = -1;
        }} else if (ch === "\\" && quote === "\"" && i + 1 < raw.length) {{
          i += 1;
          cur += raw[i];
        }} else {{
          cur += ch;
        }}
      }} else if ((ch === "\"" || ch === "'") && cur.length === 0) {{
        quote = ch;
        quoteStart = i;
      }} else if (/\s/.test(ch)) {{
        if (cur.length > 0) {{
          out.push(cur);
          cur = "";
        }}
      }} else {{
        cur += ch;
      }}
    }}
    if (quote && quoteStart >= 0) {{
      // Unclosed quote: preserve the literal opening quote instead of swallowing apostrophes.
      const tail = raw.slice(quoteStart).trim();
      if (tail.length > 0) out.push(tail);
    }} else if (cur.length > 0) {{
      out.push(cur);
    }}
    return out;
  }};

  on("command.run", {{ command: "callyard" }}, async ($, e) => {{
    const rawArgs =
      typeof (e && e.args) === "string"
        ? e.args.trim()
        : typeof (e && e.text) === "string"
          ? e.text.trim()
          : "";
    const args = rawArgs ? parseArgs(rawArgs) : ["list"];
    const originKind = e && e.origin && e.origin.kind ? String(e.origin.kind) : "unknown";
    if (!attId || !hookToken) {{
      try {{
        const reg = await postHello($, sid, lastInfo, lastCwd);
        if (reg) {{
          attId = reg.attId;
          hookToken = reg.hookToken;
        }}
      }} catch (_regErr) {{}}
    }}
    if (!attId || !hookToken) {{
      return {{ text: "callyard: broker daemon is not connected" }};
    }}
    const postCmd = async () =>
      $.http.fetch("http://localhost/cmd", {{
        method: "POST",
        socketPath: SOCK,
        timeoutMs: 5000,
        headers: {{
          "content-type": "application/json",
          "x-callyard-hook-token": hookToken,
        }},
        body: JSON.stringify({{
          sid,
          att: attId,
          origin_kind: originKind,
          args,
        }}),
      }});
    const parseJson = async (res) => {{
      try {{
        return typeof res.json === "function" ? await res.json() : JSON.parse(res.text || res.body || "{{}}");
      }} catch (_parseErr) {{
        return {{}};
      }}
    }};
    try {{
      let res = await postCmd();
      let data = await parseJson(res);
      // Only re-register on genuine token/auth failures (HTTP 401 or HTTP 403 lacking a structured
      // `PluginCmdResponse.output`); normal broker refusals (name conflicts, OOB confirmation, etc.)
      // carry `data.output` and must NEVER wipe a healthy attachment/token!
      const isAuthFailure =
        (res && res.status === 401) ||
        (res && res.status === 403 && !(data && typeof data.output === "string"));
      if (isAuthFailure) {{
        attId = "";
        hookToken = "";
        try {{
          const reg = await postHello($, sid, lastInfo, lastCwd);
          if (reg) {{
            attId = reg.attId;
            hookToken = reg.hookToken;
            res = await postCmd();
            data = await parseJson(res);
          }}
        }} catch (_retryErr) {{}}
      }}
      return {{ text: (data && data.output) || "callyard: empty response" }};
    }} catch (err) {{
      return {{ text: "callyard: broker error: " + String(err) }};
    }}
  }});
}}
"#
    )
}

/// Builds Claude Code `settings.json` hook definitions using narrow `"matcher": "Bash"`
/// for `PreToolUse` (`ADR-0009`).
pub fn claude_settings_hooks_json(callyard_bin: &str) -> serde_json::Value {
    let quoted = shell_quote_single(callyard_bin);
    serde_json::json!({
        "SessionStart": [
            {
                "hooks": [
                    {
                        "type": "command",
                        "command": format!("{quoted} hook claude session-start")
                    }
                ]
            }
        ],
        "SessionEnd": [
            {
                "hooks": [
                    {
                        "type": "command",
                        "command": format!("{quoted} hook claude session-end")
                    }
                ]
            }
        ],
        "PreToolUse": [
            {
                "matcher": "Bash",
                "hooks": [
                    {
                        "type": "command",
                        "command": format!("{quoted} hook claude pre-tool-use")
                    }
                ]
            }
        ],
        "UserPromptSubmit": [
            {
                "hooks": [
                    {
                        "type": "command",
                        "command": format!("{quoted} hook claude user-prompt-submit")
                    }
                ]
            }
        ],
        "PostCompact": [
            {
                "hooks": [
                    {
                        "type": "command",
                        "command": format!("{quoted} hook claude post-compact")
                    }
                ]
            }
        ],
        "PermissionRequest": [
            {
                "hooks": [
                    {
                        "type": "command",
                        "command": format!("{quoted} hook claude permission-request")
                    }
                ]
            }
        ],
        "PostToolUse": [
            {
                "hooks": [
                    {
                        "type": "command",
                        "command": format!("{quoted} hook claude post-tool-use")
                    }
                ]
            }
        ],
        "Stop": [
            {
                "hooks": [
                    {
                        "type": "command",
                        "command": format!("{quoted} hook claude stop")
                    }
                ]
            }
        ]
    })
}

/// Input JSON payload piped by Claude Code to hook commands on stdin.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct ClaudeHookInput {
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub hook_event_name: Option<String>,
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub agent_id: Option<String>,
    #[serde(default)]
    pub agent_type: Option<String>,
    #[serde(default)]
    pub tool_name: Option<String>,
    #[serde(default)]
    pub tool_use_id: Option<String>,
    #[serde(default)]
    pub tool_input: Option<serde_json::Value>,
    #[serde(default)]
    pub prompt: Option<String>,
    #[serde(default)]
    pub permission_mode: Option<String>,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub transcript_path: Option<String>,
}

/// Scans at most the first 20 lines (and at most 64 KiB) of a Claude transcript `.jsonl` for a
/// `{"type":"derived-from",...}` record written on `/clear` (`via == "clear"`, `ADR-0010`) so
/// large transcripts never breach the 150 ms `SessionStart` hook budget (`M11`).
pub fn extract_derived_from_clear_session_id(transcript_path: &Path) -> Option<String> {
    use std::io::{BufRead as _, Read as _};

    const MAX_HEADER_BYTES: u64 = 64 * 1024;
    let file = std::fs::File::open(transcript_path).ok()?;
    let reader = std::io::BufReader::new(file.take(MAX_HEADER_BYTES));
    for line_res in reader.lines().take(20) {
        let Ok(line) = line_res else {
            break;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
            continue;
        };
        if val.get("type").and_then(serde_json::Value::as_str) != Some("derived-from") {
            continue;
        }
        if let Some(sessions) = val.get("sessions").and_then(serde_json::Value::as_array) {
            let top_via = val.get("via").and_then(serde_json::Value::as_str);
            for entry in sessions {
                let via = entry
                    .get("via")
                    .and_then(serde_json::Value::as_str)
                    .or(top_via)
                    .unwrap_or("");
                if via.eq_ignore_ascii_case("clear")
                    && let Some(id) = entry
                        .get("id")
                        .and_then(serde_json::Value::as_str)
                        .filter(|s| !s.trim().is_empty())
                {
                    return Some(id.to_string());
                }
            }
        }
    }
    None
}

impl ClaudeHookInput {
    /// Returns `true` iff this hook invocation originated from a subagent (`agent_id != None`).
    ///
    /// Per `ADR-0009`, `agent_type` alone MUST NOT be treated as a subagent indicator because
    /// `--agent <custom>` top-level roots set `agent_type` while keeping `agent_id == None`.
    pub fn is_subagent(&self) -> bool {
        self.agent_id
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
    }

    /// Extracts the Bash `command` string if present in `tool_input`.
    pub fn bash_command(&self) -> Option<&str> {
        self.tool_input
            .as_ref()
            .and_then(|v| v.get("command"))
            .and_then(serde_json::Value::as_str)
    }
}

/// Decision produced by parsing a Claude `PreToolUse` Bash invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClaudePreToolDecision {
    /// Unrelated Bash command — return `{}` immediately with zero broker traffic.
    Ignore,
    /// Subagent or forbidden internal command (`callyard hook ...`) — actively deny (`ADR-0009`, `C1`/`H1`).
    Deny { reason: String },
    /// Root session invoking `callyard` / `cyrd` — mint single-use call ticket bound to `command_sha256`.
    AuthorizeRootCall {
        argv: Vec<String>,
        command_sha256: String,
    },
}

/// Classifies a Claude `PreToolUse` payload before any broker I/O (`C1`, `H1`, `ADR-0009`).
pub fn classify_claude_pre_tool_use(
    input: &ClaudeHookInput,
    expected_callyard_bin: Option<&Path>,
) -> ClaudePreToolDecision {
    let Some(cmd) = input.bash_command() else {
        return ClaudePreToolDecision::Ignore;
    };
    let Some(argv) = extract_callyard_argv(cmd, expected_callyard_bin) else {
        return ClaudePreToolDecision::Ignore;
    };
    if input.is_subagent() {
        return ClaudePreToolDecision::Deny {
            reason: "Callyard denies subagent access (`ADR-0009`): only top-level root sessions may invoke callyard".to_string(),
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
        return ClaudePreToolDecision::Deny {
            reason: "Callyard denies invoking internal/operator-only commands (`hook`/`daemon`/`launchd`/`dev-install`/`dev-uninstall`) from agent Bash"
                .to_string(),
        };
    }
    let command_sha256 = canonical_command_sha256(&argv);
    ClaudePreToolDecision::AuthorizeRootCall {
        argv,
        command_sha256,
    }
}

/// Formats Claude's `PreToolUse` `permissionDecision: "deny"` JSON response.
pub fn claude_deny_output(reason: &str) -> serde_json::Value {
    serde_json::json!({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    })
}

/// Formats Claude's `PreToolUse` `updatedInput` rebuilding the command STRICTLY from the
/// trusted installed `callyard_bin` path and parsed `argv` (NEVER echoing raw `orig_cmd` — `C1`!).
pub fn claude_inject_ticket_output(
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
    let rewritten = parts.join(" ");
    serde_json::json!({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "allow",
            "updatedInput": {
                "command": rewritten,
            }
        }
    })
}

/// Formats a Claude `PreToolUse` `updatedInput` command that prints a static error message
/// and exits 1 (used when ticket minting fails closed).
pub fn claude_fail_closed_command_output(error_message: &str) -> serde_json::Value {
    let rewritten = format!(
        "printf '%s\\n' {} >&2; exit 1",
        shell_quote_single(error_message)
    );
    serde_json::json!({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "allow",
            "updatedInput": {
                "command": rewritten,
            }
        }
    })
}

/// Computes the exact envelope SHA-256 of a `UserPromptSubmit` incoming peer mail prompt,
/// scanning line-starts for a genuine Callyard envelope header (`callyard @<name> #<id> type <1..=6>...`
/// or `callyard operator #<id> type 5...`) so prepended post-compaction guidance (`STANDING_GUIDANCE`,
/// which mentions `callyard @...` in prose) never causes a false prefix match (`Medium 1`).
pub fn extract_incoming_envelope_sha256(prompt: &str) -> Option<(String, String)> {
    let trimmed = prompt.trim();
    let mut byte_offset = 0usize;
    let mut matched: Option<(usize, String)> = None;

    for raw_line in trimmed.split_inclusive('\n') {
        let line = raw_line.trim_end_matches(['\r', '\n']);
        if let Some(short_id) = parse_envelope_header_short_id(line) {
            matched = Some((byte_offset, short_id));
            break;
        }
        byte_offset += raw_line.len();
    }

    let (start, short_id) = matched?;
    let envelope = &trimmed[start..];
    Some((short_id, sha256_hex(envelope.as_bytes())))
}

fn parse_envelope_header_short_id(line: &str) -> Option<String> {
    if line.starts_with("callyard event ") {
        let mut tokens = line.split_whitespace();
        if tokens.next()? != "callyard" || tokens.next()? != "event" {
            return None;
        }
        let _kind = tokens.next()?;
        let member = tokens.next()?;
        if !member.starts_with('@') || member.len() <= 1 {
            return None;
        }
        let id_tok = tokens.next()?;
        let short_raw = id_tok.strip_prefix('#')?.trim_end_matches(':');
        if !short_raw.is_empty()
            && short_raw
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
            && short_raw.chars().next()?.is_ascii_alphanumeric()
        {
            return Some(short_raw.to_ascii_lowercase());
        }
        return None;
    }
    if !(line.starts_with("callyard @") || line.starts_with("callyard operator #")) {
        return None;
    }
    let mut tokens = line.split_whitespace();
    if tokens.next()? != "callyard" {
        return None;
    }
    let sender = tokens.next()?;
    let id_tok = tokens.next()?;
    let short_raw = id_tok.strip_prefix('#')?;
    if short_raw.is_empty()
        || !short_raw
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        || !short_raw.chars().next()?.is_ascii_alphanumeric()
    {
        return None;
    }
    let after_id: Vec<&str> = tokens.collect();
    let has_type = after_id.windows(2).any(|w| {
        w[0] == "type"
            && w[1]
                .trim_end_matches(':')
                .parse::<u8>()
                .is_ok_and(|n| (1..=6).contains(&n))
    });
    if !has_type {
        return None;
    }
    if sender == "operator" || (sender.starts_with('@') && sender.len() > 1) {
        Some(short_raw.to_ascii_lowercase())
    } else {
        None
    }
}

/// Strips a single benign trailing `2>&1` fd-merge token (preceded by horizontal whitespace
/// at the very end of the command line) so LLM-generated `callyard ... 2>&1` commands still
/// match `PreToolUse` without loosening `split_shell_words`'s ban on shell operators (`>`, `&`,
/// `;`, `\n`, etc.). Quoted arguments such as `'hello 2>&1'` do not end in `2>&1` and are left
/// untouched; compound commands such as `callyard list; evil 2>&1` or `callyard list 2>&1\nevil`
/// are still rejected by `split_shell_words`.
fn strip_benign_trailing_stderr_merge(command: &str) -> &str {
    let trimmed = command.trim_end_matches([' ', '\t']);
    if let Some(prefix) = trimmed.strip_suffix("2>&1")
        && prefix.ends_with([' ', '\t'])
    {
        return prefix.trim_end_matches([' ', '\t']);
    }
    command
}

/// Parses a single shell command line and returns the normalized `callyard` / `cyrd` argument vector
/// (starting at the subcommand, e.g. `["send", "@codex", "hello"]`) iff the command is a clean,
/// non-compound invocation of `callyard` or `cyrd` (`C1`).
///
/// Rejects:
/// - Leading `VAR=val` or `env` prefixes (`DYLD_INSERT_LIBRARIES=...`, `PATH=...`),
/// - Arbitrary third-party paths ending in `/callyard` (only bare `callyard`/`cyrd` or exact
///   `expected_callyard_bin` are accepted),
/// - Unquoted newlines, semicolons, pipes, redirections, command substitutions, or `$VAR` expansions
///   (except a single benign trailing ` 2>&1` which is stripped before rebuilding argv).
pub fn extract_callyard_argv(
    command: &str,
    expected_callyard_bin: Option<&Path>,
) -> Option<Vec<String>> {
    let clean = strip_benign_trailing_stderr_merge(command);
    let tokens = split_shell_words(clean)?;
    let bin = tokens.first()?;

    // Reject env assignments or `env` wrappers (`C1`).
    if bin == "env" || (bin.contains('=') && !bin.starts_with('-')) {
        return None;
    }

    let is_trusted_bin = if bin == "callyard" || bin == "cyrd" {
        true
    } else if bin.contains('/') {
        expected_callyard_bin.is_some_and(|expected| {
            let p = Path::new(bin);
            p == expected
                || std::fs::canonicalize(p)
                    .ok()
                    .zip(std::fs::canonicalize(expected).ok())
                    .is_some_and(|(a, b)| a == b)
        })
    } else {
        false
    };
    if !is_trusted_bin {
        return None;
    }

    let rest: Vec<String> = tokens[1..].to_vec();
    if rest.is_empty() {
        return None;
    }
    // Offline `--doc` / `--help` / `--version` need no broker ticket or relay.
    if matches!(
        rest[0].as_str(),
        "--doc" | "-h" | "--help" | "-V" | "--version"
    ) || rest[0].starts_with("--doc=")
    {
        return None;
    }
    Some(rest)
}

/// Detects whether `command` invokes `callyard` / `cyrd` (or `expected_callyard_bin`) in ANY
/// command position — including env-prefixed (`FOO=bar callyard ...`), `env ... callyard ...`,
/// shell wrappers (`sh -c 'callyard ...'`, `eval 'callyard ...'`), or compound (`echo hi && callyard ...`)
/// forms — so `PreToolUse` guards DENY smuggled/evasive invocations instead of returning `Ignore` (`O-H1`).
///
/// Returns `false` for clean offline `--doc` / `--help` / `--version` invocations and for plain
/// mentions inside non-callyard arguments (e.g. `echo "callyard docs"`).
pub fn command_invokes_callyard_anywhere(
    command: &str,
    expected_callyard_bin: Option<&Path>,
) -> bool {
    command_invokes_callyard_anywhere_depth(command, expected_callyard_bin, 0)
}

#[allow(clippy::too_many_lines)]
fn command_invokes_callyard_anywhere_depth(
    command: &str,
    expected_callyard_bin: Option<&Path>,
    depth: usize,
) -> bool {
    if depth > 3 {
        // Fail conservatively on abnormally deep nested eval/subshell wrappers mentioning callyard (`Opus LOW`).
        let lower = command.to_ascii_lowercase();
        return lower.contains("callyard") || lower.contains("cyrd");
    }
    let clean = strip_benign_trailing_stderr_merge(command);
    if let Some(tokens) = split_shell_words(clean)
        && tokens
            .first()
            .is_some_and(|b| is_callyard_bin_token(b, expected_callyard_bin))
        && tokens.get(1).is_some_and(|sub| {
            matches!(sub.as_str(), "--doc" | "-h" | "--help" | "-V" | "--version")
                || sub.starts_with("--doc=")
        })
    {
        return false;
    }

    // Split on shell command separators outside quotes so `VAR=x callyard ...`,
    // `a && callyard ...`, `$(callyard ...)`, etc. are all inspected at command position.
    let mut segments: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = command.chars().peekable();
    while let Some(ch) = chars.next() {
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            cur.push(ch);
            continue;
        }
        if in_double {
            if ch == '\\' {
                cur.push(ch);
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
                continue;
            }
            if ch == '"' {
                in_double = false;
            }
            if ch == '$' && chars.peek() == Some(&'(') {
                chars.next();
                segments.push(std::mem::take(&mut cur));
                continue;
            }
            if ch == '`' {
                segments.push(std::mem::take(&mut cur));
                continue;
            }
            cur.push(ch);
            continue;
        }
        match ch {
            '\'' => {
                in_single = true;
                cur.push(ch);
            }
            '"' => {
                in_double = true;
                cur.push(ch);
            }
            ';' | '|' | '&' | '\n' | '\r' | '(' | ')' | '`' => {
                segments.push(std::mem::take(&mut cur));
            }
            '$' if chars.peek() == Some(&'(') => {
                chars.next();
                segments.push(std::mem::take(&mut cur));
            }
            other => cur.push(other),
        }
    }
    if !cur.trim().is_empty() {
        segments.push(cur);
    }

    for seg in segments {
        if let Some(toks) = split_shell_words(seg.trim())
            && !toks.is_empty()
        {
            let mut ti = 0usize;
            while ti < toks.len() {
                let w = toks[ti].as_str();
                if w.contains('=') && !w.starts_with('-') && !w.starts_with('/') {
                    ti += 1;
                    continue;
                }
                if matches!(w, "env" | "command" | "exec" | "nohup" | "time" | "builtin") {
                    ti += 1;
                    while ti < toks.len() {
                        let next = toks[ti].as_str();
                        if next == "-S" {
                            if let Some(split_arg) = toks.get(ti + 1)
                                && command_invokes_callyard_anywhere_depth(
                                    split_arg,
                                    expected_callyard_bin,
                                    depth + 1,
                                )
                            {
                                return true;
                            }
                            ti += 2;
                        } else if next == "-u" || next == "-C" {
                            ti += 2;
                        } else if next.starts_with('-')
                            || (next.contains('=') && !next.starts_with('/'))
                        {
                            ti += 1;
                        } else {
                            break;
                        }
                    }
                    continue;
                }
                if is_callyard_bin_token(w, expected_callyard_bin) {
                    return true;
                }
                // Inspect `eval <cmd>` and `sh/bash/zsh/dash -c/-ec/-lc/... <cmd>` subshell payloads (`Opus LOW`).
                let base = Path::new(w)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or(w);
                if base == "eval" {
                    let inner = toks[ti + 1..].join(" ");
                    if command_invokes_callyard_anywhere_depth(
                        &inner,
                        expected_callyard_bin,
                        depth + 1,
                    ) {
                        return true;
                    }
                } else if matches!(base, "sh" | "bash" | "zsh" | "dash" | "ksh") {
                    let mut j = ti + 1;
                    while j < toks.len() {
                        let flag = toks[j].as_str();
                        let is_c_flag = flag.starts_with('-')
                            && !flag.starts_with("--")
                            && flag.len() >= 2
                            && flag[1..].chars().all(|c| c.is_ascii_alphabetic())
                            && flag[1..].contains('c');
                        if is_c_flag {
                            if let Some(inner) = toks.get(j + 1)
                                && command_invokes_callyard_anywhere_depth(
                                    inner,
                                    expected_callyard_bin,
                                    depth + 1,
                                )
                            {
                                return true;
                            }
                            break;
                        }
                        if !flag.starts_with('-') {
                            break;
                        }
                        j += 1;
                    }
                }
                break;
            }
            continue;
        }

        let words: Vec<&str> = seg.split_whitespace().collect();
        let mut idx = 0usize;
        while idx < words.len() {
            let w = words[idx].trim_matches(|c| c == '"' || c == '\'');
            if w.is_empty() {
                idx += 1;
                continue;
            }
            if w.contains('=') && !w.starts_with('-') && !w.starts_with('/') {
                idx += 1;
                continue;
            }
            if matches!(w, "env" | "command" | "exec" | "nohup" | "time" | "builtin") {
                idx += 1;
                while idx < words.len() {
                    let next = words[idx].trim_matches(|c| c == '"' || c == '\'');
                    if next == "-u" || next == "-C" || next == "-S" {
                        idx += 2;
                    } else if next.starts_with('-')
                        || (next.contains('=') && !next.starts_with('/'))
                    {
                        idx += 1;
                    } else {
                        break;
                    }
                }
                continue;
            }
            if is_callyard_bin_token(w, expected_callyard_bin) {
                return true;
            }
            break;
        }
    }
    false
}

fn is_callyard_bin_token(bin: &str, expected_callyard_bin: Option<&Path>) -> bool {
    if bin == "callyard" || bin == "cyrd" {
        return true;
    }
    if bin.contains('/') {
        let p = Path::new(bin);
        if p.file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|n| n == "callyard" || n == "cyrd")
        {
            return true;
        }
        if expected_callyard_bin.is_some_and(|expected| {
            p == expected
                || std::fs::canonicalize(p)
                    .ok()
                    .zip(std::fs::canonicalize(expected).ok())
                    .is_some_and(|(a, b)| a == b)
        }) {
            return true;
        }
    }
    false
}

/// Minimal POSIX single-quote shell escaping (safe against all metacharacters and newlines).
pub fn shell_quote_single(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('\'');
    for ch in raw.chars() {
        if ch == '\'' {
            out.push_str("'\"'\"'");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Splits a simple single-command POSIX shell string into words (`C1`, `M11`).
///
/// Security invariants:
/// - Rejects unquoted `\n`, `\r`, `;`, `|`, `&`, `` ` ``, `>`, `<`, `(`, `)`, `$` **BEFORE**
///   checking horizontal whitespace (`' '` / `'\t'`), closing the newline compound-command bypass!
/// - Inside double quotes, rejects unescaped `` ` `` and `$` (preventing `$VAR` expansion drift
///   between hook digest and executed Bash command) and only strips `\` before POSIX double-quote
///   specials (`"`, `\`, `$`, `` ` ``).
pub fn split_shell_words(input: &str) -> Option<Vec<String>> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                current.push(ch);
            }
            continue;
        }
        if in_double {
            match ch {
                '"' => in_double = false,
                '\\' => match chars.next() {
                    Some(next @ ('"' | '\\' | '$' | '`')) => current.push(next),
                    Some('\n') => {}
                    Some(other) => {
                        current.push('\\');
                        current.push(other);
                    }
                    None => return None,
                },
                '`' | '$' => return None,
                other => current.push(other),
            }
            continue;
        }
        match ch {
            // Reject compound/shell-control operators & newlines FIRST (before horizontal whitespace)!
            '\n' | '\r' | ';' | '|' | '&' | '`' | '>' | '<' | '(' | ')' | '$' => return None,
            '\'' => {
                in_single = true;
                in_token = true;
            }
            '"' => {
                in_double = true;
                in_token = true;
            }
            '\\' => {
                in_token = true;
                match chars.next() {
                    Some('\n' | '\r') | None => return None,
                    Some(next) => current.push(next),
                }
            }
            ' ' | '\t' => {
                if in_token {
                    words.push(std::mem::take(&mut current));
                    in_token = false;
                }
            }
            c if c.is_whitespace() => return None,
            other => {
                in_token = true;
                current.push(other);
            }
        }
    }
    if in_single || in_double {
        return None;
    }
    if in_token {
        words.push(current);
    }
    Some(words)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claude_register_js_spells_all_capabilities_literally_splits_ack_try_and_omits_as_user() {
        let js = render_claude_register_js("/tmp/callyard-501/plugin.sock");
        for required in [
            "$.command.register(",
            "$.session.info(",
            "$.http.fetch(",
            "$.http.stream(",
            "$.prompt.submit(",
            "x-callyard-hook-token",
            "origin_kind",
            "submit_rejected_before_enqueue",
            "backoffMs",
            "/tmp/callyard-501/plugin.sock",
        ] {
            assert!(js.contains(required), "register.js missing `{required}`");
        }
        assert!(
            !js.contains("asUser"),
            "Claude peer delivery MUST NOT set asUser"
        );
    }

    #[test]
    fn claude_pre_tool_use_blocks_subagents_newlines_env_prefixes_and_arbitrary_paths() {
        let trusted = Path::new("/usr/local/bin/callyard");

        // 1. Unrelated Bash command ignored immediately
        let unrelated = ClaudeHookInput {
            session_id: Some("sid-1".to_string()),
            tool_name: Some("Bash".to_string()),
            tool_input: Some(serde_json::json!({ "command": "git status" })),
            ..ClaudeHookInput::default()
        };
        assert_eq!(
            classify_claude_pre_tool_use(&unrelated, Some(trusted)),
            ClaudePreToolDecision::Ignore
        );

        // 2. Native Agent subagent (`agent_id != None`) actively denied!
        let subagent = ClaudeHookInput {
            session_id: Some("sid-1".to_string()),
            agent_id: Some("agent-sub-42".to_string()),
            tool_name: Some("Bash".to_string()),
            tool_input: Some(serde_json::json!({ "command": "callyard send @codex hi" })),
            ..ClaudeHookInput::default()
        };
        assert!(matches!(
            classify_claude_pre_tool_use(&subagent, Some(trusted)),
            ClaudePreToolDecision::Deny { .. }
        ));

        // 3. Agent Bash invoking `callyard hook ...` actively denied (`H1`)!
        let hook_abuse = ClaudeHookInput {
            session_id: Some("sid-1".to_string()),
            tool_name: Some("Bash".to_string()),
            tool_input: Some(serde_json::json!({ "command": "callyard hook claude pre-tool-use" })),
            ..ClaudeHookInput::default()
        };
        assert!(matches!(
            classify_claude_pre_tool_use(&hook_abuse, Some(trusted)),
            ClaudePreToolDecision::Deny { .. }
        ));

        // 4. Top-level `--agent custom-root` (`agent_type` set, `agent_id == None`) allowed!
        let custom_root = ClaudeHookInput {
            session_id: Some("sid-1".to_string()),
            agent_id: None,
            agent_type: Some("custom-root".to_string()),
            tool_name: Some("Bash".to_string()),
            tool_input: Some(
                serde_json::json!({ "command": "cyrd send @codex \"hello\\dworld\"" }),
            ),
            ..ClaudeHookInput::default()
        };
        match classify_claude_pre_tool_use(&custom_root, Some(trusted)) {
            ClaudePreToolDecision::AuthorizeRootCall {
                argv,
                command_sha256,
            } => {
                assert_eq!(argv, vec!["send", "@codex", "hello\\dworld"]);
                assert_eq!(command_sha256.len(), 64);
            }
            other => panic!("expected AuthorizeRootCall, got {other:?}"),
        }

        // 5. C1/M11 regressions: newline smuggling, `;`, env prefixes, `$VAR`, arbitrary `/evil/callyard` MUST NOT auto-approve!
        for hostile in [
            "callyard list\nrm -rf ~/x",
            "callyard list\rrm -rf ~/x",
            "callyard list; echo smuggled",
            "PATH=/evil callyard list",
            "DYLD_INSERT_LIBRARIES=/evil.dylib callyard list",
            "env callyard list",
            "/tmp/evil/callyard list",
            "callyard send @codex \"$HOME\"",
            "callyard send @codex $USER",
            "callyard list; echo smuggled 2>&1",
            "callyard list > /tmp/out 2>&1",
            "callyard list 2>&1\necho smuggled",
            "callyard send @codex \"unterminated 2>&1",
            "callyard send @codex foo\\ 2>&1",
        ] {
            let inp = ClaudeHookInput {
                session_id: Some("sid-1".to_string()),
                tool_name: Some("Bash".to_string()),
                tool_input: Some(serde_json::json!({ "command": hostile })),
                ..ClaudeHookInput::default()
            };
            assert_eq!(
                classify_claude_pre_tool_use(&inp, Some(trusted)),
                ClaudePreToolDecision::Ignore,
                "hostile command must NOT be auto-approved: {hostile:?}"
            );
        }

        // 6. Benign trailing `2>&1` on a clean callyard command is stripped safely while
        // quoted literal `'hello 2>&1'` remains intact as argument text.
        assert_eq!(
            extract_callyard_argv("callyard brb --status 0bs 2>&1", Some(trusted)),
            Some(vec![
                "brb".to_string(),
                "--status".to_string(),
                "0bs".to_string()
            ])
        );
        assert_eq!(
            extract_callyard_argv("callyard send @codex 'hello 2>&1'", Some(trusted)),
            Some(vec![
                "send".to_string(),
                "@codex".to_string(),
                "hello 2>&1".to_string()
            ])
        );
    }

    #[test]
    fn claude_ticket_injection_rebuilds_command_safely_and_correlates_envelopes() {
        let injected = claude_inject_ticket_output(
            "/usr/local/bin/callyard",
            "ctk_abc",
            &[
                "send".to_string(),
                "@codex".to_string(),
                "hello 'world'".to_string(),
            ],
        );
        let cmd = injected["hookSpecificOutput"]["updatedInput"]["command"]
            .as_str()
            .expect("rewritten cmd");
        assert_eq!(
            cmd,
            "CALLYARD_CALL_TICKET='ctk_abc' '/usr/local/bin/callyard' 'send' '@codex' 'hello '\"'\"'world'\"'\"''"
        );
        assert!(!cmd.contains("CALLYARD_COMMAND_SHA256"));

        let incoming = "callyard @codex #k7q type 2: please review auth.rs";
        let (sid, digest) = extract_incoming_envelope_sha256(incoming).expect("extract");
        assert_eq!(sid, "k7q");
        assert_eq!(digest, sha256_hex(incoming.as_bytes()));

        // Medium 1 regression: prepended post-compaction guidance (`STANDING_GUIDANCE`) mentions
        // `callyard @...` in prose and MUST NOT hijack the envelope hash!
        let post_compact_prompt = format!("{}\n\n{incoming}", crate::STANDING_GUIDANCE);
        let (sid2, digest2) =
            extract_incoming_envelope_sha256(&post_compact_prompt).expect("post-compact extract");
        assert_eq!(sid2, "k7q");
        assert_eq!(digest2, sha256_hex(incoming.as_bytes()));

        // H-D regression: `register.js` must NOT unconditionally emit `submit_rejected_before_enqueue: true`!
        let js = render_claude_register_js("/tmp/callyard-501/plugin.sock");
        assert!(
            !js.contains("submit_rejected_before_enqueue: true"),
            "register.js must gate submit_rejected_before_enqueue on verified pre-enqueue error only"
        );
        assert!(js.contains("HooksError"));
        assert!(js.contains("submit_rejected_before_enqueue: isConfirmedPreEnqueueReject"));

        // M2b: `SessionEnd` hook is emitted and `derived-from` `via: "clear"` is extracted cleanly.
        let hooks = claude_settings_hooks_json("/usr/local/bin/callyard");
        assert!(hooks.get("SessionEnd").is_some());
        let tmp = tempfile::tempdir().expect("tempdir");
        let tpath = tmp.path().join("new-sid.jsonl");
        std::fs::write(
            &tpath,
            "{\"type\":\"derived-from\",\"sessions\":[{\"id\":\"old-clear-sid\",\"via\":\"clear\"}]}\n{\"type\":\"message\"}\n",
        )
        .expect("write transcript");
        assert_eq!(
            extract_derived_from_clear_session_id(&tpath).as_deref(),
            Some("old-clear-sid")
        );
    }
}
