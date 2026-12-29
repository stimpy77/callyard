//! `OpenCode` (`2.6.x`) harness adapter contracts, fail-closed `parentID` subagent guard,
//! deterministic native-dedup synthetic IDs, strict compaction completion predicate, and
//! `(id, sessionID, messageID)` tool correlation (`ADR-0008`, `ADR-0009`, `ADR-0010`, `M5-04`).

use std::path::Path;

use callyard_protocol::{canonical_command_sha256, sha256_hex};
use serde::{Deserialize, Serialize};

use crate::claude::{extract_callyard_argv, extract_incoming_envelope_sha256};

/// Fork metadata attached to an `OpenCode` forked session (`ADR-0010`).
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct OpenCodeForkInfo {
    #[serde(rename = "sessionID", default)]
    pub session_id: Option<String>,
}

/// Subset of `OpenCode` `Session.Info` returned by `ctx.session.get(sid)` (`ADR-0009`, `ADR-0010`).
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct OpenCodeSessionInfo {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(rename = "parentID", default)]
    pub parent_id: Option<String>,
    #[serde(default)]
    pub fork: Option<OpenCodeForkInfo>,
}

/// Fail-closed root verification for `OpenCode` (`ADR-0009`):
/// returns `true` ONLY when `info` is `Some`, `info.id == Some(expected_sid)`, AND
/// `info.parent_id` is absent/empty! Malformed `{}` responses, mismatched IDs, `None`, or
/// non-empty `parentID` ALL fail closed (`false`).
pub fn opencode_is_verified_root(expected_sid: &str, info: Option<&OpenCodeSessionInfo>) -> bool {
    let trimmed_sid = expected_sid.trim();
    if trimmed_sid.is_empty() {
        return false;
    }
    let Some(info) = info else {
        return false;
    };
    let Some(info_id) = info.id.as_deref().map(str::trim) else {
        return false;
    };
    if info_id != trimmed_sid {
        return false;
    }
    info.parent_id
        .as_deref()
        .is_none_or(|p| p.trim().is_empty())
}

/// Returns `true` when this `OpenCode` session was created via fork (`fork.sessionID != null`),
/// which MUST start unjoined and NEVER receive a reclaim offer (`ADR-0010`).
pub fn opencode_is_fork(info: Option<&OpenCodeSessionInfo>) -> bool {
    info.and_then(|i| i.fork.as_ref())
        .and_then(|f| f.session_id.as_deref())
        .is_some_and(|s| !s.trim().is_empty())
}

/// Strict `OpenCode` compaction completion predicate (`ADR-0009`, `R2-H4`):
/// requires `status == "completed"`, non-empty `summary`, positive integer `compaction_created_ts`,
/// AND a subsequent idle status (`idle_outcome == "succeeded"`) with `idle_ts >= compaction_created_ts > 0`.
pub fn is_opencode_compaction_complete(
    status: Option<&str>,
    summary: Option<&str>,
    compaction_created_ts: Option<i64>,
    idle_outcome: Option<&str>,
    idle_ts: Option<i64>,
) -> bool {
    let status_ok = status.is_some_and(|s| s == "completed");
    let summary_ok = summary.is_some_and(|s| !s.trim().is_empty());
    let Some(cmp_ts) = compaction_created_ts.filter(|&t| t > 0) else {
        return false;
    };
    let idle_ok = idle_outcome.is_some_and(|s| s == "succeeded");
    let Some(i_ts) = idle_ts.filter(|&t| t >= cmp_ts) else {
        return false;
    };
    status_ok && summary_ok && idle_ok && i_ts >= cmp_ts
}

/// Generates a deterministic, native-dedup-safe `OpenCode` synthetic message ID (`msg_01cy...`)
/// bound strictly to `delivery_id` so `OpenCode`'s verified native server deduplication (`M1b-04`)
/// collapses any duplicate `ctx.session.synthetic` submission into a single row and turn!
pub fn deterministic_opencode_synthetic_id(delivery_id: &str) -> String {
    let digest = sha256_hex(delivery_id.as_bytes());
    format!("msg_01cy{}", &digest[..20])
}

/// Decision produced by classifying an `OpenCode` `ctx.tool.hook("execute.before")` event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenCodeToolDecision {
    Ignore,
    Deny {
        reason: String,
    },
    AuthorizeRootCall {
        argv: Vec<String>,
        command_sha256: String,
        correlation_key: String,
    },
}

/// Classifies an `OpenCode` `execute.before` event on the `shell` tool, enforcing fail-closed
/// `parentID == null` root verification (`ADR-0009`).
pub fn classify_opencode_tool_before(
    expected_sid: &str,
    session_info: Option<&OpenCodeSessionInfo>,
    tool_name: &str,
    command: &str,
    call_id: &str,
    message_id: &str,
    expected_callyard_bin: Option<&Path>,
) -> OpenCodeToolDecision {
    if !tool_name.eq_ignore_ascii_case("shell") && !tool_name.eq_ignore_ascii_case("bash") {
        return OpenCodeToolDecision::Ignore;
    }
    let Some(argv) = extract_callyard_argv(command, expected_callyard_bin) else {
        return OpenCodeToolDecision::Ignore;
    };
    if !opencode_is_verified_root(expected_sid, session_info) {
        return OpenCodeToolDecision::Deny {
            reason: "Callyard denies OpenCode subagents and unverified sessions (`ADR-0009`): fail-closed session lookup requires info.id === sid && parentID == null"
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
        return OpenCodeToolDecision::Deny {
            reason: "Callyard denies invoking internal/operator-only commands from OpenCode shell"
                .to_string(),
        };
    }
    let command_sha256 = canonical_command_sha256(&argv);
    let correlation_key = format!("{call_id}:{expected_sid}:{message_id}");
    OpenCodeToolDecision::AuthorizeRootCall {
        argv,
        command_sha256,
        correlation_key,
    }
}

/// Correlates an `OpenCode` `ctx.session.hook("context")` message strictly when `msg_type == "synthetic"`
/// (rejecting `"user"` look-alikes, `ADR-0009`).
pub fn extract_opencode_incoming_mail_envelope(
    msg_type: &str,
    text: &str,
) -> Option<(String, String)> {
    if !msg_type.eq_ignore_ascii_case("synthetic") {
        return None;
    }
    extract_incoming_envelope_sha256(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opencode_fail_closed_parent_lookup_negative_controls() {
        let root_info = OpenCodeSessionInfo {
            id: Some("ses_root_1".to_string()),
            parent_id: None,
            fork: None,
        };
        assert!(opencode_is_verified_root("ses_root_1", Some(&root_info)));
        assert!(!opencode_is_fork(Some(&root_info)));

        // 4 live negative controls from ADR-0009:
        // 1. None (lookup failed / rejected promise)
        assert!(!opencode_is_verified_root("ses_root_1", None));
        // 2. Malformed `{}` (missing id)
        assert!(!opencode_is_verified_root(
            "ses_root_1",
            Some(&OpenCodeSessionInfo::default())
        ));
        // 3. Mismatched `info.id !== sid`
        let mismatch = OpenCodeSessionInfo {
            id: Some("ses_other".to_string()),
            parent_id: None,
            fork: None,
        };
        assert!(!opencode_is_verified_root("ses_root_1", Some(&mismatch)));
        // 4. Child subagent with `parentID != null`
        let child = OpenCodeSessionInfo {
            id: Some("ses_child_2".to_string()),
            parent_id: Some("ses_root_1".to_string()),
            fork: None,
        };
        assert!(!opencode_is_verified_root("ses_child_2", Some(&child)));

        // Fork is distinct from subagent (`parentID == null`, `fork.sessionID != null`)
        let forked = OpenCodeSessionInfo {
            id: Some("ses_fork_3".to_string()),
            parent_id: None,
            fork: Some(OpenCodeForkInfo {
                session_id: Some("ses_root_1".to_string()),
            }),
        };
        assert!(opencode_is_verified_root("ses_fork_3", Some(&forked)));
        assert!(opencode_is_fork(Some(&forked)));

        // Tool before actively denies child/lookup-failed callyard calls and correlates root calls!
        assert!(matches!(
            classify_opencode_tool_before(
                "ses_child_2",
                Some(&child),
                "shell",
                "callyard joinas sub -- 'bad'",
                "call-1",
                "msg-1",
                None
            ),
            OpenCodeToolDecision::Deny { .. }
        ));
        assert!(matches!(
            classify_opencode_tool_before(
                "ses_root_1",
                None,
                "shell",
                "callyard send @claude hi",
                "call-2",
                "msg-2",
                None
            ),
            OpenCodeToolDecision::Deny { .. }
        ));
        match classify_opencode_tool_before(
            "ses_root_1",
            Some(&root_info),
            "shell",
            "callyard send @claude hi",
            "call-3",
            "msg-3",
            None,
        ) {
            OpenCodeToolDecision::AuthorizeRootCall {
                correlation_key, ..
            } => assert_eq!(correlation_key, "call-3:ses_root_1:msg-3"),
            other => panic!("expected AuthorizeRootCall, got {other:?}"),
        }
    }

    #[test]
    fn opencode_strict_compaction_predicate_and_synthetic_dedup_id() {
        assert!(is_opencode_compaction_complete(
            Some("completed"),
            Some("Compacted conversation summary"),
            Some(1_797_880_000),
            Some("succeeded"),
            Some(1_797_880_005),
        ));
        // Reject zero/negative timestamp, empty summary, wrong status, or idle before compaction!
        assert!(!is_opencode_compaction_complete(
            Some("completed"),
            Some("   "),
            Some(1_797_880_000),
            Some("succeeded"),
            Some(1_797_880_005),
        ));
        assert!(!is_opencode_compaction_complete(
            Some("completed"),
            Some("summary"),
            Some(0),
            Some("succeeded"),
            Some(10),
        ));
        assert!(!is_opencode_compaction_complete(
            Some("completed"),
            Some("summary"),
            Some(100),
            Some("succeeded"),
            Some(99),
        ));

        let id1 = deterministic_opencode_synthetic_id("dlv-abc-123");
        let id2 = deterministic_opencode_synthetic_id("dlv-abc-123");
        let id3 = deterministic_opencode_synthetic_id("dlv-abc-456");
        assert_eq!(id1, id2);
        assert_ne!(id1, id3);
        assert!(id1.starts_with("msg_01cy"));

        // Incoming mail correlation accepts synthetic, rejects user look-alike!
        let env = "callyard @codex #o8r type 2 (request): review";
        assert!(extract_opencode_incoming_mail_envelope("synthetic", env).is_some());
        assert_eq!(extract_opencode_incoming_mail_envelope("user", env), None);
    }
}
