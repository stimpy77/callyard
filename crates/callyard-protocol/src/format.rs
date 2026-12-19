//! Token-frugal message rendering and terminal control-character sanitization.

use std::fmt::Write;

use crate::types::MessageType;

/// Default inline body size limit before truncating with a `callyard show <id>` hint.
pub const DEFAULT_INLINE_BODY_LIMIT: usize = 2048;

/// Strips ANSI CSI/OSC escape sequences and C0/C1 control characters (preserving `\n` and `\t`).
///
/// Prevents terminal injection or header spoofing from peer message bodies or descriptions.
pub fn sanitize_inline_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                // CSI sequence: ESC [ ... final byte 0x40..=0x7E
                Some('[') => {
                    chars.next();
                    for next in chars.by_ref() {
                        if ('@'..='~').contains(&next) {
                            break;
                        }
                    }
                }
                // OSC sequence: ESC ] ... BEL or ESC \
                Some(']') => {
                    chars.next();
                    while let Some(next) = chars.next() {
                        if next == '\x07' {
                            break;
                        }
                        if next == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                // Two-byte ESC sequence
                Some(_) => {
                    chars.next();
                }
                None => {}
            }
            continue;
        }

        if ch == '\n' || ch == '\t' || !ch.is_control() {
            out.push(ch);
        }
    }

    out
}

/// Truncates a sanitized body to `max_bytes` UTF-8 boundary and appends a `callyard show <id>` hint.
pub fn truncate_body_preview(body: &str, short_id: &str, max_bytes: usize) -> String {
    let clean = sanitize_inline_text(body);
    let trimmed_id = short_id.trim_start_matches('#');
    if clean.len() <= max_bytes {
        return clean;
    }

    let mut cut = max_bytes.min(clean.len());
    while cut > 0 && !clean.is_char_boundary(cut) {
        cut -= 1;
    }
    let prefix = clean[..cut].trim_end();
    format!("{prefix}… (truncated; run `callyard show {trimmed_id}`)")
}

/// Renders an incoming peer message line per `docs/SPEC.md`:
/// `callyard @security-watcher #k7q type 2: Found flaw in frontend.js`
pub fn format_incoming_message(
    sender: &str,
    short_id: &str,
    msg_type: MessageType,
    parent_short_id: Option<&str>,
    other_recipients: &[String],
    body: &str,
    max_bytes: usize,
) -> String {
    let id = short_id.trim_start_matches('#');
    let preview = truncate_body_preview(body, id, max_bytes);

    let mut header = format!("callyard @{sender} #{id} {msg_type}");
    if let Some(parent) = parent_short_id {
        let p = parent.trim_start_matches('#');
        let _ = write!(header, " re:#{p}");
    }
    if !other_recipients.is_empty() {
        let cc: Vec<String> = other_recipients
            .iter()
            .map(|r| {
                if r.starts_with('@') {
                    r.clone()
                } else {
                    format!("@{r}")
                }
            })
            .collect();
        let _ = write!(header, " (also to: {})", cc.join(" "));
    }
    format!("{header}: {preview}")
}

/// Renders a registry `join` event per `docs/SPEC.md`:
/// `callyard event join @spelunker #e4f: here to spelunk`
pub fn format_join_event(member_name: &str, event_short_id: &str, description: &str) -> String {
    let id = event_short_id.trim_start_matches('#');
    let clean_desc = sanitize_inline_text(description).replace('\n', " ");
    format!("callyard event join @{member_name} #{id}: {clean_desc}")
}

/// Renders a human operator notice (type 5) per `docs/SPEC.md`:
/// `callyard operator #r2m type 5: Shutting down/rebooting ...`
pub fn format_operator_notice(short_id: &str, body: &str) -> String {
    let id = short_id.trim_start_matches('#');
    let clean = sanitize_inline_text(body);
    format!("callyard operator #{id} {}: {clean}", MessageType::Operator)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_spec_examples_verbatim() {
        let msg = format_incoming_message(
            "security-watcher",
            "k7q",
            MessageType::Request,
            None,
            &[],
            "Found flaw in frontend.js",
            DEFAULT_INLINE_BODY_LIMIT,
        );
        assert_eq!(
            msg,
            "callyard @security-watcher #k7q type 2: Found flaw in frontend.js"
        );

        let evt = format_join_event("spelunker", "#e4f", "here to spelunk");
        assert_eq!(evt, "callyard event join @spelunker #e4f: here to spelunk");

        let op = format_operator_notice(
            "r2m",
            "Shutting down/rebooting (OS update)! Please save your work.",
        );
        assert_eq!(
            op,
            "callyard operator #r2m type 5: Shutting down/rebooting (OS update)! Please save your work."
        );
    }

    #[test]
    fn sanitizes_ansi_and_control_bytes() {
        let malicious = "\x1b[31mred\x1b[0m \x1b]0;title\x07ok\x00\x08\nnext";
        assert_eq!(sanitize_inline_text(malicious), "red ok\nnext");
    }

    #[test]
    fn truncates_long_bodies_on_utf8_boundary() {
        let body = "é".repeat(30); // 60 bytes
        let rendered = truncate_body_preview(&body, "k7q", 11);
        assert!(rendered.contains("callyard show k7q"));
        assert!(rendered.starts_with(&"é".repeat(5)));
    }
}
