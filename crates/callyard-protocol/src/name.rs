//! Member name validation, short-ID normalization, recipient parsing, and wildcard search matching.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum length of a Callyard member or machine name slug.
pub const MAX_NAME_LEN: usize = 32;

/// Maximum length of a short message, event, or `brb` run ID (without display `#`).
pub const MAX_SHORT_ID_LEN: usize = 16;

/// Reserved broadcast target that can never be registered as a member or group name.
pub const RESERVED_BROADCAST_NAME: &str = "all";

/// Reserved operator principal name (`ADR-0012` §6 — cannot be registered as a member or group).
pub const RESERVED_OPERATOR_NAME: &str = "operator";

/// Reserved system prefix (`ADR-0012` §6 — cannot be registered as a member or group).
pub const RESERVED_SYSTEM_NAME: &str = "callyard";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum NameError {
    #[error("name cannot be empty")]
    Empty,
    #[error("name `{0}` exceeds maximum length of {MAX_NAME_LEN} characters")]
    TooLong(String),
    #[error("name `all` is reserved for broadcasts and cannot be a member name")]
    ReservedAll,
    #[error(
        "name `{0}` is reserved for Callyard system/operator identity and cannot be registered"
    )]
    ReservedSystem(String),
    #[error(
        "invalid name `{0}`: must start with ASCII lowercase letter or digit and contain only `a-z`, `0-9`, `-`, or `_`"
    )]
    InvalidSyntax(String),
    #[error("invalid recipient token `{0}`: expected `@name`, `@name@machine`, or `@all`")]
    InvalidRecipient(String),
    #[error(
        "invalid short ID `{0}`: expected 2..={MAX_SHORT_ID_LEN} chars starting with an ASCII letter or digit (e.g. `k7q` or quoted `#k7q`)"
    )]
    InvalidShortId(String),
}

/// Normalizes a CLI/wire short ID, accepting both bare `k7q` (preferred per `ADR-0003`)
/// and quoted `#k7q` (for ergonomics when copied from displayed headers).
///
/// IDs must start with an ASCII alphanumeric character so bare IDs can never collide
/// with CLI flags like `-x`.
pub fn parse_short_id(raw: &str) -> Result<String, NameError> {
    let trimmed = raw.trim();
    let stripped = trimmed.strip_prefix('#').unwrap_or(trimmed);
    let bytes = stripped.as_bytes();
    let Some(&first) = bytes.first() else {
        return Err(NameError::InvalidShortId(raw.to_string()));
    };
    if !first.is_ascii_alphanumeric()
        || bytes.len() < 2
        || bytes.len() > MAX_SHORT_ID_LEN
        || !bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(NameError::InvalidShortId(raw.to_string()));
    }
    Ok(stripped.to_ascii_lowercase())
}

/// Validates a member name slug (`[a-z0-9][a-z0-9_-]{0,31}` and not `all`/`operator`/`callyard`).
pub fn validate_member_name(raw: &str) -> Result<String, NameError> {
    if raw.is_empty() {
        return Err(NameError::Empty);
    }
    if raw.eq_ignore_ascii_case(RESERVED_BROADCAST_NAME) {
        return Err(NameError::ReservedAll);
    }
    if raw.eq_ignore_ascii_case(RESERVED_OPERATOR_NAME)
        || raw.eq_ignore_ascii_case(RESERVED_SYSTEM_NAME)
    {
        return Err(NameError::ReservedSystem(raw.to_ascii_lowercase()));
    }
    if raw.len() > MAX_NAME_LEN {
        return Err(NameError::TooLong(raw.to_string()));
    }
    validate_slug(raw)?;
    Ok(raw.to_string())
}

/// Validates a hierarchical group name slug (shares the unified `@target` namespace with member names).
pub fn validate_group_name(raw: &str) -> Result<String, NameError> {
    validate_member_name(raw)
}

fn validate_slug(raw: &str) -> Result<(), NameError> {
    let bytes = raw.as_bytes();
    let Some(&first) = bytes.first() else {
        return Err(NameError::Empty);
    };
    if !first.is_ascii_lowercase() && !first.is_ascii_digit() {
        return Err(NameError::InvalidSyntax(raw.to_string()));
    }
    if bytes
        .iter()
        .any(|&b| !b.is_ascii_lowercase() && !b.is_ascii_digit() && b != b'-' && b != b'_')
    {
        return Err(NameError::InvalidSyntax(raw.to_string()));
    }
    Ok(())
}

/// Parsed recipient address from `callyard send` or `callyard reply`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RecipientTarget {
    /// `@all` — every active/offline member except sender and `gone` members.
    All,
    /// `@name` (local) or `@name@machine` (federated M7 target).
    Member {
        name: String,
        machine: Option<String>,
    },
}

/// Parses `@all`, `@name`, or `@name@machine`.
pub fn parse_recipient_token(token: &str) -> Result<RecipientTarget, NameError> {
    let Some(rest) = token.strip_prefix('@') else {
        return Err(NameError::InvalidRecipient(token.to_string()));
    };
    if rest.is_empty() {
        return Err(NameError::InvalidRecipient(token.to_string()));
    }
    if rest.eq_ignore_ascii_case(RESERVED_BROADCAST_NAME) {
        return Ok(RecipientTarget::All);
    }

    if let Some((member, machine)) = rest.split_once('@') {
        if machine.contains('@') || machine.is_empty() || machine.len() > MAX_NAME_LEN {
            return Err(NameError::InvalidRecipient(token.to_string()));
        }
        let name = validate_member_name(member)?;
        validate_slug(machine).map_err(|_| NameError::InvalidRecipient(token.to_string()))?;
        Ok(RecipientTarget::Member {
            name,
            machine: Some(machine.to_string()),
        })
    } else {
        let name = validate_member_name(rest)?;
        Ok(RecipientTarget::Member {
            name,
            machine: None,
        })
    }
}

/// Case-insensitive wildcard matcher supporting `*` (any sequence) and `?` (single char).
///
/// If `pattern` contains no `*` or `?`, behaves as a case-insensitive substring match
/// so `callyard find auth` matches both `auth-service` and descriptions mentioning `auth`.
pub fn wildcard_matches(pattern: &str, text: &str) -> bool {
    let pat_lower: Vec<char> = pattern.to_lowercase().chars().collect();
    let txt_lower: Vec<char> = text.to_lowercase().chars().collect();

    if !pat_lower.contains(&'*') && !pat_lower.contains(&'?') {
        return text.to_lowercase().contains(&pattern.to_lowercase());
    }

    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;

    while ti < txt_lower.len() {
        // Handle `*` BEFORE literal character equality so `*` in `pattern` still acts as
        // a wildcard even when `text` contains literal `*` characters (e.g. Markdown).
        if pi < pat_lower.len() && pat_lower[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if pi < pat_lower.len() && (pat_lower[pi] == '?' || pat_lower[pi] == txt_lower[ti]) {
            pi += 1;
            ti += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }

    while pi < pat_lower.len() && pat_lower[pi] == '*' {
        pi += 1;
    }

    pi == pat_lower.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_id_accepts_bare_and_optional_single_hash_requiring_alnum_start() {
        assert_eq!(parse_short_id("k7q"), Ok("k7q".to_string()));
        assert_eq!(parse_short_id("#k7q"), Ok("k7q".to_string()));
        assert_eq!(parse_short_id("#K7Q"), Ok("k7q".to_string()));
        assert_eq!(parse_short_id("r2m"), Ok("r2m".to_string()));
        assert_eq!(parse_short_id("a-1"), Ok("a-1".to_string()));
        assert!(parse_short_id("-x").is_err());
        assert!(parse_short_id("#-x").is_err());
        assert!(parse_short_id("_x").is_err());
        assert!(parse_short_id("##k7q").is_err());
        assert!(parse_short_id("#").is_err());
        assert!(parse_short_id("").is_err());
        assert!(parse_short_id("k").is_err());
        assert!(parse_short_id("k7q bad").is_err());
    }

    #[test]
    fn member_name_validation_rules() {
        assert_eq!(
            validate_member_name("security-watcher"),
            Ok("security-watcher".to_string())
        );
        assert_eq!(validate_member_name("a1_b2"), Ok("a1_b2".to_string()));
        assert_eq!(validate_member_name(""), Err(NameError::Empty));
        assert_eq!(validate_member_name("all"), Err(NameError::ReservedAll));
        assert_eq!(validate_member_name("ALL"), Err(NameError::ReservedAll));
        assert_eq!(
            validate_member_name("operator"),
            Err(NameError::ReservedSystem("operator".to_string()))
        );
        assert_eq!(
            validate_member_name("Operator"),
            Err(NameError::ReservedSystem("operator".to_string()))
        );
        assert_eq!(
            validate_member_name("callyard"),
            Err(NameError::ReservedSystem("callyard".to_string()))
        );
        assert_eq!(validate_group_name("backend"), Ok("backend".to_string()));
        assert!(validate_group_name("operator").is_err());
        assert!(matches!(
            validate_member_name("Security"),
            Err(NameError::InvalidSyntax(_))
        ));
        assert!(matches!(
            validate_member_name("-leading"),
            Err(NameError::InvalidSyntax(_))
        ));
        assert!(matches!(
            validate_member_name(&"a".repeat(MAX_NAME_LEN + 1)),
            Err(NameError::TooLong(_))
        ));
    }

    #[test]
    fn recipient_parsing_local_remote_and_all() {
        assert_eq!(parse_recipient_token("@all"), Ok(RecipientTarget::All));
        assert_eq!(parse_recipient_token("@ALL"), Ok(RecipientTarget::All));
        assert_eq!(
            parse_recipient_token("@frontend-dev"),
            Ok(RecipientTarget::Member {
                name: "frontend-dev".to_string(),
                machine: None,
            })
        );
        assert_eq!(
            parse_recipient_token("@coder@mercury"),
            Ok(RecipientTarget::Member {
                name: "coder".to_string(),
                machine: Some("mercury".to_string()),
            })
        );
        assert!(parse_recipient_token("frontend-dev").is_err());
        assert!(parse_recipient_token("@all@mercury").is_err());
        assert!(parse_recipient_token("@a@b@c").is_err());
    }

    fn reference_glob_matches(pat: &[char], txt: &[char]) -> bool {
        match (pat.first(), txt.first()) {
            (None, None) => true,
            (Some('*'), _) => {
                reference_glob_matches(&pat[1..], txt)
                    || (!txt.is_empty() && reference_glob_matches(pat, &txt[1..]))
            }
            (Some('?'), Some(_)) => reference_glob_matches(&pat[1..], &txt[1..]),
            (Some(p), Some(t)) if p == t => reference_glob_matches(&pat[1..], &txt[1..]),
            _ => false,
        }
    }

    #[test]
    fn wildcard_and_substring_matching_including_literal_stars() {
        assert!(wildcard_matches("auth", "reviews auth changes"));
        assert!(wildcard_matches("sec*watcher", "security-watcher"));
        assert!(wildcard_matches("dev-?", "dev-1"));
        assert!(!wildcard_matches("dev-?", "dev-12"));
        assert!(wildcard_matches("*AUTH*", "Reviews auth changes"));

        // Regressions when text itself contains literal `*` (e.g. Markdown)
        assert!(wildcard_matches("*", "*notes"));
        assert!(wildcard_matches("*auth*", "**auth**"));
        assert!(wildcard_matches("foo*", "foo*bar"));

        // Exhaustive small-input check against simple recursive reference matcher
        let alphabet = ['a', 'b', '*', '?'];
        let mut patterns = vec![String::new()];
        for len in 1..=3 {
            let mut next = Vec::new();
            for p in &patterns {
                if p.len() == len - 1 {
                    for &c in &alphabet {
                        let mut s = p.clone();
                        s.push(c);
                        next.push(s);
                    }
                }
            }
            patterns.extend(next);
        }
        let texts = ["", "a", "*", "**", "*a", "a*b", "ab*", "**a**", "?*"];
        for pat in &patterns {
            if !pat.contains('*') && !pat.contains('?') {
                continue;
            }
            let pc: Vec<char> = pat.chars().collect();
            for txt in texts {
                let tc: Vec<char> = txt.chars().collect();
                assert_eq!(
                    wildcard_matches(pat, txt),
                    reference_glob_matches(&pc, &tc),
                    "mismatch for pat={pat:?} txt={txt:?}"
                );
            }
        }
    }
}
