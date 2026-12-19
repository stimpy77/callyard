//! Embedded `--doc` catalog compiled directly into the `callyard` binary.
//!
//! Works offline, inside sandboxed agent shells, and even when the daemon is stopped.

/// A compiled-in documentation topic for `callyard --doc [topic]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DocTopic {
    pub key: &'static str,
    pub summary: &'static str,
    pub body: &'static str,
}

const OVERVIEW: &str = include_str!("../docs/overview.md");
const TYPE_1: &str = include_str!("../docs/type-1.md");
const TYPE_2: &str = include_str!("../docs/type-2.md");
const TYPE_3: &str = include_str!("../docs/type-3.md");
const TYPE_4: &str = include_str!("../docs/type-4.md");
const TYPE_5: &str = include_str!("../docs/type-5.md");
const TYPE_6: &str = include_str!("../docs/type-6.md");
const SECURITY: &str = include_str!("../docs/security.md");

const TOPICS: &[DocTopic] = &[
    DocTopic {
        key: "overview",
        summary: "Callyard protocol overview and topic index",
        body: OVERVIEW,
    },
    DocTopic {
        key: "type:1",
        summary: "Type 1 (FYI) handling rules",
        body: TYPE_1,
    },
    DocTopic {
        key: "type:2",
        summary: "Type 2 (Request) handling and reply syntax",
        body: TYPE_2,
    },
    DocTopic {
        key: "type:3",
        summary: "Type 3 (Reply) threading rules",
        body: TYPE_3,
    },
    DocTopic {
        key: "type:4",
        summary: "Type 4 (Alert) human notification rules",
        body: TYPE_4,
    },
    DocTopic {
        key: "type:5",
        summary: "Type 5 (Operator notice / brb) handling rules",
        body: TYPE_5,
    },
    DocTopic {
        key: "type:6",
        summary: "Type 6 (Registry event) handling rules",
        body: TYPE_6,
    },
    DocTopic {
        key: "security",
        summary: "Operator authority and permission boundaries",
        body: SECURITY,
    },
];

/// Returns all built-in `--doc` topics.
pub const fn list_doc_topics() -> &'static [DocTopic] {
    TOPICS
}

/// Resolves a `--doc` topic name (case-insensitive, supporting aliases like `brb`, `events`, `alerts`).
pub fn render_doc(topic: Option<&str>) -> Option<&'static str> {
    let raw = topic.map(str::trim).filter(|s| !s.is_empty());
    let Some(key) = raw else {
        return Some(OVERVIEW);
    };

    let normalized = key.to_ascii_lowercase();
    let canonical = match normalized.as_str() {
        "overview" | "index" | "help" => "overview",
        "type:1" | "1" | "fyi" => "type:1",
        "type:2" | "2" | "request" => "type:2",
        "type:3" | "3" | "reply" => "type:3",
        "type:4" | "4" | "alert" | "alerts" => "type:4",
        "type:5" | "5" | "operator" | "brb" | "prepare-restart" => "type:5",
        "type:6" | "6" | "event" | "events" | "join" => "type:6",
        "security" | "auth" | "authority" => "security",
        _ => return None,
    };

    TOPICS
        .iter()
        .find(|entry| entry.key == canonical)
        .map(|entry| entry.body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_overview_and_all_message_types() {
        assert!(render_doc(None).expect("overview").contains("Callyard"));
        for code in 1..=6 {
            let topic = format!("type:{code}");
            let body = render_doc(Some(&topic)).expect("type doc exists");
            assert!(body.contains(&format!("Type {code}")));
        }
        assert!(
            render_doc(Some("brb"))
                .expect("brb alias")
                .contains("ready")
        );
        assert!(render_doc(Some("unknown-topic")).is_none());
    }

    #[test]
    fn embedded_docs_never_show_unquoted_hash_in_cli_commands() {
        for topic in list_doc_topics() {
            assert!(
                !topic.body.contains("callyard reply #"),
                "topic `{}` contains unquoted `#` in `callyard reply` command",
                topic.key
            );
            assert!(
                !topic.body.contains("callyard show #"),
                "topic `{}` contains unquoted `#` in `callyard show` command",
                topic.key
            );
        }
    }
}
