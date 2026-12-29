//! `omp` (`19.8.x`) harness adapter contracts, in-process `task` subagent guard, `session_switch`
//! `/new` predecessor lineage, and hook/tool correlation (`ADR-0008`, `ADR-0009`, `ADR-0010`, `M5-03`).

use std::path::Path;

use callyard_protocol::canonical_command_sha256;
use serde::{Deserialize, Serialize};

use crate::claude::{extract_callyard_argv, extract_incoming_envelope_sha256};
use crate::pi::extract_session_id_from_jsonl_path;

/// Session registration / switch context emitted by `adapters/omp-extension`.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OmpSessionContext {
    pub session_id: String,
    #[serde(default)]
    pub session_file: Option<String>,
    #[serde(default)]
    pub previous_session_file: Option<String>,
    #[serde(default)]
    pub header_parent_session: Option<String>,
    /// Critical `ADR-0009` discriminator: native in-process `task` subagents run inside the
    /// SAME OS PID as the root and ALWAYS stamp `header.forkTrigger === "task"`.
    #[serde(default)]
    pub fork_trigger: Option<String>,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub has_ui: bool,
    #[serde(default)]
    pub event_name: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
}

/// Positive root vs. in-process `task` subagent check for `omp` (`ADR-0009`):
/// requires `hasUI === true`, `forkTrigger != "task"`, `mode != "print"`, and a non-empty `sessionFile`.
pub fn omp_is_interactive_root(ctx: &OmpSessionContext) -> bool {
    if !ctx.has_ui || ctx.session_id.trim().is_empty() {
        return false;
    }
    if ctx
        .fork_trigger
        .as_deref()
        .is_some_and(|ft| ft.eq_ignore_ascii_case("task"))
    {
        return false;
    }
    if ctx
        .mode
        .as_deref()
        .is_some_and(|m| m.eq_ignore_ascii_case("print"))
    {
        return false;
    }
    ctx.session_file
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
}

/// Evaluates whether an `omp` `session_switch` event carries a genuine `/new` clear predecessor
/// eligible for operator `--reclaim` offer (`ADR-0010`).
///
/// Per `ADR-0010`, `omp` fires `session_switch(reason="new")` (NOT `session_start`), and forks
/// (`header.parentSession != null`) or `task` subagents (`forkTrigger == "task"`) are excluded.
pub fn omp_extract_clear_predecessor_sid(ctx: &OmpSessionContext) -> Option<String> {
    if !omp_is_interactive_root(ctx) {
        return None;
    }
    if ctx.event_name.as_deref() != Some("session_switch") || ctx.reason.as_deref() != Some("new") {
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

/// Decision produced by classifying an `omp` `tool_call` event (`toolName === "bash"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OmpToolCallDecision {
    Ignore,
    Deny {
        reason: String,
    },
    AuthorizeRootCall {
        argv: Vec<String>,
        command_sha256: String,
    },
}

/// Classifies an `omp` `tool_call` event, actively blocking in-process `task` subagents (`ADR-0009`).
pub fn classify_omp_tool_call(
    ctx: &OmpSessionContext,
    tool_name: &str,
    command: &str,
    expected_callyard_bin: Option<&Path>,
) -> OmpToolCallDecision {
    if !tool_name.eq_ignore_ascii_case("bash") {
        return OmpToolCallDecision::Ignore;
    }
    let Some(argv) = extract_callyard_argv(command, expected_callyard_bin) else {
        return OmpToolCallDecision::Ignore;
    };
    if !omp_is_interactive_root(ctx) {
        return OmpToolCallDecision::Deny {
            reason: "Callyard denies omp task subagents and non-interactive sessions (`ADR-0009`): only interactive roots (`hasUI && forkTrigger != \"task\"`) may invoke callyard"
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
        return OmpToolCallDecision::Deny {
            reason: "Callyard denies invoking internal/operator-only commands from agent bash"
                .to_string(),
        };
    }
    let command_sha256 = canonical_command_sha256(&argv);
    OmpToolCallDecision::AuthorizeRootCall {
        argv,
        command_sha256,
    }
}

/// Correlates an `omp` `message_start` event strictly for native `callyard-mail` custom messages,
/// rejecting user-authored look-alikes (`ADR-0009`).
pub fn extract_omp_incoming_mail_envelope(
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
    fn omp_blocks_in_process_task_subagents_despite_shared_pid() {
        let root = OmpSessionContext {
            session_id: "omp-root-1".to_string(),
            session_file: Some("/tmp/omp/2026-12-21_omp-root-1.jsonl".to_string()),
            fork_trigger: None,
            mode: Some("tui".to_string()),
            has_ui: true,
            ..OmpSessionContext::default()
        };
        assert!(omp_is_interactive_root(&root));
        assert!(matches!(
            classify_omp_tool_call(&root, "bash", "callyard send @pi hello", None),
            OmpToolCallDecision::AuthorizeRootCall { .. }
        ));

        // In-process `task` subagent (`forkTrigger == "task"` OR `has_ui == false`) MUST be denied!
        let task_child = OmpSessionContext {
            session_id: "omp-child-2".to_string(),
            session_file: Some("/tmp/omp/2026-12-21_omp-child-2.jsonl".to_string()),
            header_parent_session: Some("/tmp/omp/2026-12-21_omp-root-1.jsonl".to_string()),
            fork_trigger: Some("task".to_string()),
            mode: Some("print".to_string()),
            has_ui: false,
            ..OmpSessionContext::default()
        };
        assert!(!omp_is_interactive_root(&task_child));
        assert!(matches!(
            classify_omp_tool_call(&task_child, "bash", "callyard joinas child -- 'nope'", None),
            OmpToolCallDecision::Deny { .. }
        ));
        assert!(matches!(
            classify_omp_tool_call(&task_child, "bash", "callyard send @pi spoof", None),
            OmpToolCallDecision::Deny { .. }
        ));

        // Even if `has_ui` were erroneously true, `forkTrigger == "task"` still fails closed!
        let mut spoofed_ui = task_child;
        spoofed_ui.has_ui = true;
        spoofed_ui.mode = Some("tui".to_string());
        assert!(!omp_is_interactive_root(&spoofed_ui));
    }

    #[test]
    fn omp_session_switch_new_lineage_and_exclusions() {
        let td = tempdir().expect("tempdir");
        let old_file = td.path().join("2026-12-21T19-14-13Z_omp-old-99.jsonl");
        std::fs::write(
            &old_file,
            serde_json::json!({"type": "session", "id": "omp-old-99"}).to_string() + "\n",
        )
        .expect("write old");

        let sw = OmpSessionContext {
            session_id: "omp-new-100".to_string(),
            session_file: Some(td.path().join("new.jsonl").to_string_lossy().into_owned()),
            previous_session_file: Some(old_file.to_string_lossy().into_owned()),
            header_parent_session: None,
            fork_trigger: None,
            mode: Some("tui".to_string()),
            has_ui: true,
            event_name: Some("session_switch".to_string()),
            reason: Some("new".to_string()),
        };
        assert_eq!(
            omp_extract_clear_predecessor_sid(&sw),
            Some("omp-old-99".to_string())
        );

        // `session_start` does NOT trigger omp reclaim (omp uses `session_switch` per ADR-0010).
        let mut start_ev = sw.clone();
        start_ev.event_name = Some("session_start".to_string());
        assert_eq!(omp_extract_clear_predecessor_sid(&start_ev), None);

        // Resume / fork must NOT trigger reclaim.
        let mut resume_ev = sw.clone();
        resume_ev.reason = Some("resume".to_string());
        assert_eq!(omp_extract_clear_predecessor_sid(&resume_ev), None);

        let mut fork_ev = sw;
        fork_ev.header_parent_session = Some(old_file.to_string_lossy().into_owned());
        assert_eq!(omp_extract_clear_predecessor_sid(&fork_ev), None);
    }

    #[test]
    fn omp_incoming_mail_correlation_rejects_user_lookalike() {
        let env = "callyard @pi #m7r type 1: update";
        assert!(extract_omp_incoming_mail_envelope("custom", Some("callyard-mail"), env).is_some());
        assert_eq!(extract_omp_incoming_mail_envelope("user", None, env), None);
    }
}
