//! `pi` (`1.10.x` / `1.11.x`) harness adapter contracts, root discrimination, `/new` predecessor
//! lineage, and hook/tool correlation (`ADR-0008`, `ADR-0009`, `ADR-0010`, `M5-02`).

use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

use callyard_protocol::canonical_command_sha256;
use serde::{Deserialize, Serialize};

use crate::claude::{extract_callyard_argv, extract_incoming_envelope_sha256};

/// Session registration context emitted by `adapters/pi-extension` on `session_start`.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PiSessionContext {
    pub session_id: String,
    #[serde(default)]
    pub session_file: Option<String>,
    #[serde(default)]
    pub previous_session_file: Option<String>,
    #[serde(default)]
    pub header_parent_session: Option<String>,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub has_ui: bool,
    #[serde(default)]
    pub reason: Option<String>,
}

/// Positive interactive-root verification for `pi` (`ADR-0009` L43, `Astra H7`, `Astra R5-L1`):
/// strictly requires `hasUI === true`, literal `mode === "tui"` (no case/whitespace normalization),
/// a non-empty `sessionFile`, and non-empty `sessionId`, actively rejecting `"rpc"`, `"TUI"`,
/// `" tui "`, `"print"`, `"json"`, `"interactive"`, absent mode, or `--no-session` child workers.
pub fn pi_is_interactive_root(ctx: &PiSessionContext) -> bool {
    let mode_ok = ctx.mode.as_deref() == Some("tui");
    ctx.has_ui
        && mode_ok
        && ctx
            .session_file
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
        && !ctx.session_id.trim().is_empty()
}

/// Evaluates whether a `pi` `session_start` event represents a genuine `/new` clear predecessor
/// eligible for operator `--reclaim` offer (`ADR-0010`).
///
/// Strict exclusions (`ADR-0010`):
/// - Rejects `reason != "new"` (including `reason == "resume"` from `/cy-switch-first` switch-backs
///   and `--session` resumes).
/// - Rejects forks (`header.parentSession != null`).
/// - Rejects non-root workers (`!pi_is_interactive_root`).
pub fn pi_extract_clear_predecessor_sid(ctx: &PiSessionContext) -> Option<String> {
    if !pi_is_interactive_root(ctx) {
        return None;
    }
    if ctx.reason.as_deref() != Some("new") {
        return None;
    }
    if ctx
        .header_parent_session
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
    {
        return None;
    }
    let prev_file = ctx
        .previous_session_file
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    extract_session_id_from_jsonl_path(Path::new(prev_file))
}

/// Extracts the session UUID from a `pi` or `omp` `.jsonl` session file:
/// reads the first 2 JSONL lines for `"type":"session"` -> `"id"`, falling back to the
/// `<timestamp>_<uuid>.jsonl` filename convention when the file is unavailable.
pub fn extract_session_id_from_jsonl_path(path: &Path) -> Option<String> {
    if let Ok(file) = File::open(path) {
        let reader = BufReader::new(file);
        for line_res in reader.lines().take(2) {
            let Ok(line) = line_res else {
                break;
            };
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(line.trim())
                && val.get("type").and_then(serde_json::Value::as_str) == Some("session")
                && let Some(id) = val
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            {
                return Some(id.to_string());
            }
        }
    }
    let stem = path.file_stem()?.to_str()?;
    let candidate = stem.rsplit_once('_').map_or(stem, |(_, id)| id).trim();
    (!candidate.is_empty()).then(|| candidate.to_string())
}

/// Decision produced by classifying a `pi` `tool_call` event (`toolName === "bash"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PiToolCallDecision {
    Ignore,
    Deny {
        reason: String,
    },
    AuthorizeRootCall {
        argv: Vec<String>,
        command_sha256: String,
    },
}

/// Classifies a `pi` `tool_call` event before executing a `bash` command (`ADR-0008`, `ADR-0009`).
pub fn classify_pi_tool_call(
    ctx: &PiSessionContext,
    tool_name: &str,
    command: &str,
    expected_callyard_bin: Option<&Path>,
) -> PiToolCallDecision {
    if !tool_name.eq_ignore_ascii_case("bash") {
        return PiToolCallDecision::Ignore;
    }
    let Some(argv) = extract_callyard_argv(command, expected_callyard_bin) else {
        return PiToolCallDecision::Ignore;
    };
    if !pi_is_interactive_root(ctx) {
        return PiToolCallDecision::Deny {
            reason: "Callyard denies non-interactive/child pi workers (`ADR-0009`): only interactive TUI roots with a sessionFile may invoke callyard"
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
        return PiToolCallDecision::Deny {
            reason: "Callyard denies invoking internal/operator-only commands from agent bash"
                .to_string(),
        };
    }
    let command_sha256 = canonical_command_sha256(&argv);
    PiToolCallDecision::AuthorizeRootCall {
        argv,
        command_sha256,
    }
}

/// Correlates a `pi` `message_start` event strictly for native `callyard-mail` custom messages,
/// rejecting user-authored look-alikes (`role !== "custom"`, `ADR-0009`).
pub fn extract_pi_incoming_mail_envelope(
    role: &str,
    custom_type: Option<&str>,
    content: &str,
) -> Option<(String, String)> {
    if !role.eq_ignore_ascii_case("custom") || custom_type != Some("callyard-mail") {
        return None;
    }
    extract_incoming_envelope_sha256(content)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn pi_root_discrimination_and_worker_blocking() {
        let root = PiSessionContext {
            session_id: "01a29a06-4f51-74a8-9e5c-5e156ae0ed18".to_string(),
            session_file: Some(
                "/tmp/pi-sess/2026-12-21_01a29a06-4f51-74a8-9e5c-5e156ae0ed18.jsonl".to_string(),
            ),
            mode: Some("tui".to_string()),
            has_ui: true,
            reason: Some("startup".to_string()),
            ..PiSessionContext::default()
        };
        assert!(pi_is_interactive_root(&root));
        assert!(matches!(
            classify_pi_tool_call(&root, "bash", "callyard send @codex hi", None),
            PiToolCallDecision::AuthorizeRootCall { .. }
        ));

        // Non-interactive `-p --no-session` child worker MUST be denied on join & send!
        let worker = PiSessionContext {
            session_id: "worker-1".to_string(),
            session_file: None,
            mode: Some("print".to_string()),
            has_ui: false,
            ..PiSessionContext::default()
        };
        assert!(!pi_is_interactive_root(&worker));
        // `ADR-0009` / `Astra H7` / `Astra R5-L1`: ONLY literal `hasUI === true && mode === "tui"`
        // qualifies as interactive root — reject `"TUI"`, `" tui "`, `"rpc"`, `"interactive"`,
        // `"json"`, `"print"`, empty, and absent modes!
        for bad_mode in [
            None,
            Some(""),
            Some("TUI"),
            Some(" tui "),
            Some("rpc"),
            Some("interactive"),
            Some("json"),
            Some("print"),
        ] {
            let mut non_tui = root.clone();
            non_tui.mode = bad_mode.map(ToString::to_string);
            assert!(
                !pi_is_interactive_root(&non_tui),
                "mode={bad_mode:?} must be rejected by strict ADR-0009 pi root check"
            );
        }
        assert!(matches!(
            classify_pi_tool_call(&worker, "bash", "callyard joinas w -- 'bad'", None),
            PiToolCallDecision::Deny { .. }
        ));
        assert!(matches!(
            classify_pi_tool_call(&worker, "bash", "callyard send @codex hi", None),
            PiToolCallDecision::Deny { .. }
        ));
        // Unrelated tools / commands ignored.
        assert_eq!(
            classify_pi_tool_call(&worker, "read", "callyard list", None),
            PiToolCallDecision::Ignore
        );
    }

    #[test]
    fn pi_clear_predecessor_lineage_and_fork_switch_exclusions() {
        let td = tempdir().expect("tempdir");
        let old_file = td.path().join("2026-12-21T19-13-54Z_old-sid-1111.jsonl");
        std::fs::write(
            &old_file,
            serde_json::json!({"type": "session", "id": "old-sid-from-header"}).to_string() + "\n",
        )
        .expect("write old session");

        let new_ctx = PiSessionContext {
            session_id: "new-sid-2222".to_string(),
            session_file: Some(td.path().join("new.jsonl").to_string_lossy().into_owned()),
            previous_session_file: Some(old_file.to_string_lossy().into_owned()),
            header_parent_session: None,
            mode: Some("tui".to_string()),
            has_ui: true,
            reason: Some("new".to_string()),
        };
        assert_eq!(
            pi_extract_clear_predecessor_sid(&new_ctx),
            Some("old-sid-from-header".to_string())
        );

        // Switch-back (`reason == "resume"`) MUST NOT offer reclaim!
        let mut resume_ctx = new_ctx.clone();
        resume_ctx.reason = Some("resume".to_string());
        assert_eq!(pi_extract_clear_predecessor_sid(&resume_ctx), None);

        // Fork (`header_parent_session != None`) MUST NOT offer reclaim!
        let mut fork_ctx = new_ctx;
        fork_ctx.header_parent_session = Some(old_file.to_string_lossy().into_owned());
        assert_eq!(pi_extract_clear_predecessor_sid(&fork_ctx), None);
    }

    #[test]
    fn pi_incoming_mail_correlation_rejects_user_lookalike() {
        let env = "callyard @claude #p4q type 2 (request): hello";
        let (sid, sha) =
            extract_pi_incoming_mail_envelope("custom", Some("callyard-mail"), env).expect("match");
        assert_eq!(sid, "p4q");
        assert_eq!(sha.len(), 64);

        assert_eq!(
            extract_pi_incoming_mail_envelope("user", None, env),
            None,
            "user-authored look-alike must never correlate as incoming peer mail"
        );
    }
}
