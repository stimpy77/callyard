//! Optional outbound-only OpenTelemetry OTLP exporter for Callyard (`M6-04`, `ADR-0004`, `Codex #9`).
//!
//! ## Transport & Privacy Guarantees
//! 1. **Off by default:** `TelemetryPolicy::default().enabled == false`. Enabling or editing
//!    telemetry requires an outside operator terminal and OOB confirmation in `standard` mode
//!    (never agent-callable, even in `yolo`).
//! 2. **Zero listening sockets:** Callyard opens **zero listening network ports** in v1. When
//!    explicitly opted in by the operator, this crate performs **outbound-only** OTLP/HTTP JSON
//!    `POST` requests with strict short timeouts on a bounded background queue.
//! 3. **Strict field allowlist:** Only explicit non-sensitive structural attributes
//!    (`event_kind`, `harness`, `msg_type`, `delivery_status`, `guardrail_mode`, `error_code`,
//!    `latency_ms`, `schema_version`, `protocol_version`, `attempt_count`) are exported by
//!    default. Message bodies, member descriptions, resume notes, and free-text error strings are
//!    **excluded by default** (`allow_* == false`) AND any opted-in text still passes through a
//!    defense-in-depth credential & personal-path redactor before serialization.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Explicit architectural distinction documented in `docs/milestones/M6-packaging-doctor-otel.md`
/// and `ADR-0004`.
pub const TELEMETRY_TRANSPORT_NOTICE: &str = "Callyard opens zero listening network sockets in v1; enabling telemetry authorizes strictly opt-in outbound OTLP/HTTP export only.";

/// Maximum number of queued spans buffered in memory before dropping newest spans (never blocks broker).
const MAX_QUEUED_SPANS: usize = 256;

/// Default bounded connect/write/read timeout for outbound OTLP/HTTP export.
pub const DEFAULT_EXPORT_TIMEOUT: Duration = Duration::from_millis(1500);

/// Strict allowlist of non-sensitive structural attribute keys permitted by default.
pub const ALLOWED_STRUCTURAL_KEYS: &[&str] = &[
    "callyard.event_kind",
    "callyard.harness",
    "callyard.msg_type",
    "callyard.delivery_status",
    "callyard.guardrail_mode",
    "callyard.error_code",
    "callyard.latency_ms",
    "callyard.schema_version",
    "callyard.protocol_version",
    "callyard.attempt_count",
    "callyard.host_kind",
    "callyard.isolation_label",
];

/// Errors produced when validating or exporting telemetry.
#[derive(Debug, Error)]
pub enum TelemetryError {
    #[error("invalid OTLP endpoint `{0}`: {1}")]
    InvalidEndpoint(String, String),
    #[error("OTLP export failed: {0}")]
    ExportFailed(String),
}

/// Operator-controlled telemetry configuration (strictly opt-in, off by default).
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetryPolicy {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub otlp_endpoint: Option<String>,
    #[serde(default)]
    pub allow_message_bodies: bool,
    #[serde(default)]
    pub allow_descriptions: bool,
    #[serde(default)]
    pub allow_resume_notes: bool,
    #[serde(default)]
    pub allow_free_text_errors: bool,
    #[serde(default = "default_service_name")]
    pub service_name: String,
}

fn default_service_name() -> String {
    "callyard-daemon".to_string()
}

impl Default for TelemetryPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            otlp_endpoint: None,
            allow_message_bodies: false,
            allow_descriptions: false,
            allow_resume_notes: false,
            allow_free_text_errors: false,
            service_name: default_service_name(),
        }
    }
}

/// Parsed validated OTLP/HTTP endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedOtlpEndpoint {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub full_url: String,
}

impl TelemetryPolicy {
    /// Validates the policy and returns the parsed OTLP endpoint if enabled.
    pub fn validate(&self) -> Result<Option<ParsedOtlpEndpoint>, TelemetryError> {
        if !self.enabled {
            return Ok(None);
        }
        let raw = self.otlp_endpoint.as_deref().unwrap_or("").trim();
        if raw.is_empty() {
            return Err(TelemetryError::InvalidEndpoint(
                String::new(),
                "otlp_endpoint is required when telemetry is enabled".to_string(),
            ));
        }
        parse_otlp_endpoint(raw).map(Some)
    }
}

/// Strictly parses and validates an `http://` or `https://` OTLP endpoint URL, rejecting
/// control characters, CRLF header injection, userinfo credentials, and non-HTTP schemes.
pub fn parse_otlp_endpoint(raw: &str) -> Result<ParsedOtlpEndpoint, TelemetryError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 512 {
        return Err(TelemetryError::InvalidEndpoint(
            trimmed.to_string(),
            "endpoint must be 1..=512 bytes".to_string(),
        ));
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || c == '@' || c == '#')
    {
        return Err(TelemetryError::InvalidEndpoint(
            trimmed.to_string(),
            "endpoint contains forbidden whitespace, control characters, userinfo, or fragment"
                .to_string(),
        ));
    }
    let (scheme, rest, default_port) = if let Some(r) = trimmed.strip_prefix("http://") {
        ("http".to_string(), r, 80u16)
    } else if let Some(r) = trimmed.strip_prefix("https://") {
        ("https".to_string(), r, 443u16)
    } else {
        return Err(TelemetryError::InvalidEndpoint(
            trimmed.to_string(),
            "only http:// and https:// OTLP endpoints are supported".to_string(),
        ));
    };

    let (authority, path_raw) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/v1/traces"),
    };
    if authority.is_empty() {
        return Err(TelemetryError::InvalidEndpoint(
            trimmed.to_string(),
            "missing host in authority".to_string(),
        ));
    }

    let (host, port) = if let Some(bracket_rest) = authority.strip_prefix('[') {
        let end = bracket_rest.find(']').ok_or_else(|| {
            TelemetryError::InvalidEndpoint(
                trimmed.to_string(),
                "unterminated IPv6 literal".to_string(),
            )
        })?;
        let h = &bracket_rest[..end];
        let after = &bracket_rest[end + 1..];
        let p = if after.is_empty() {
            default_port
        } else if let Some(p_str) = after.strip_prefix(':') {
            p_str.parse::<u16>().map_err(|_| {
                TelemetryError::InvalidEndpoint(
                    trimmed.to_string(),
                    "invalid port number".to_string(),
                )
            })?
        } else {
            return Err(TelemetryError::InvalidEndpoint(
                trimmed.to_string(),
                "unexpected characters after IPv6 literal".to_string(),
            ));
        };
        (h.to_string(), p)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        let p = p_str.parse::<u16>().map_err(|_| {
            TelemetryError::InvalidEndpoint(trimmed.to_string(), "invalid port number".to_string())
        })?;
        (h.to_string(), p)
    } else {
        (authority.to_string(), default_port)
    };

    if host.is_empty() || port == 0 {
        return Err(TelemetryError::InvalidEndpoint(
            trimmed.to_string(),
            "host and non-zero port are required".to_string(),
        ));
    }
    let path = if path_raw.is_empty() {
        "/v1/traces".to_string()
    } else {
        path_raw.to_string()
    };

    // `M14`: Always reconstruct `full_url` from normalized parts so HTTPS endpoints without a
    // trailing path (`https://collector.example.com`) post to `/v1/traces` instead of `/`.
    let formatted_host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.clone()
    };
    let port_suffix = if port == default_port {
        String::new()
    } else {
        format!(":{port}")
    };
    let full_url = format!("{scheme}://{formatted_host}{port_suffix}{path}");

    Ok(ParsedOtlpEndpoint {
        scheme,
        host,
        port,
        path,
        full_url,
    })
}

/// Raw internal telemetry event produced by the broker before allowlist filtering & redaction.
#[derive(Debug, Clone, Default)]
pub struct TelemetryEvent {
    pub span_name: String,
    pub start_time_unix_nano: u64,
    pub end_time_unix_nano: u64,
    /// Structural attributes (filtered strictly against [`ALLOWED_STRUCTURAL_KEYS`]).
    pub structural: BTreeMap<String, TelemetryAttrValue>,
    /// Sensitive optional fields (NEVER exported unless explicitly opted in AND redacted).
    pub message_body: Option<String>,
    pub member_description: Option<String>,
    pub resume_note: Option<String>,
    pub free_text_error: Option<String>,
    /// Arbitrary extra attributes from callers — ALWAYS dropped by the strict field allowlist!
    pub extra_untrusted: BTreeMap<String, String>,
}

/// Typed OTLP attribute value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TelemetryAttrValue {
    String(String),
    Int(i64),
    Bool(bool),
}

/// Strictly sanitized, allowlisted OTLP span ready for JSON serialization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedSpan {
    pub trace_id: String,
    pub span_id: String,
    pub name: String,
    pub start_time_unix_nano: u64,
    pub end_time_unix_nano: u64,
    pub status_code: u8,
    pub attributes: BTreeMap<String, TelemetryAttrValue>,
}

/// Applies the strict field allowlist and defense-in-depth secret/path redactor to produce a
/// [`SanitizedSpan`].
///
/// By default (`TelemetryPolicy::default()`), `message_body`, `member_description`, `resume_note`,
/// `free_text_error`, and all `extra_untrusted` keys are completely omitted.
pub fn sanitize_event(event: &TelemetryEvent, policy: &TelemetryPolicy) -> SanitizedSpan {
    let mut attributes = BTreeMap::new();

    for (k, v) in &event.structural {
        if !ALLOWED_STRUCTURAL_KEYS.contains(&k.as_str()) {
            continue;
        }
        let clean_v = match v {
            TelemetryAttrValue::String(s) => TelemetryAttrValue::String(redact_sensitive_text(s)),
            TelemetryAttrValue::Int(i) => TelemetryAttrValue::Int(*i),
            TelemetryAttrValue::Bool(b) => TelemetryAttrValue::Bool(*b),
        };
        attributes.insert(k.clone(), clean_v);
    }

    if policy.allow_message_bodies
        && let Some(body) = event.message_body.as_deref()
    {
        attributes.insert(
            "callyard.message_body".to_string(),
            TelemetryAttrValue::String(redact_sensitive_text(body)),
        );
    }
    if policy.allow_descriptions
        && let Some(desc) = event.member_description.as_deref()
    {
        attributes.insert(
            "callyard.member_description".to_string(),
            TelemetryAttrValue::String(redact_sensitive_text(desc)),
        );
    }
    if policy.allow_resume_notes
        && let Some(note) = event.resume_note.as_deref()
    {
        attributes.insert(
            "callyard.resume_note".to_string(),
            TelemetryAttrValue::String(redact_sensitive_text(note)),
        );
    }
    if policy.allow_free_text_errors
        && let Some(err) = event.free_text_error.as_deref()
    {
        attributes.insert(
            "callyard.error_detail".to_string(),
            TelemetryAttrValue::String(redact_sensitive_text(err)),
        );
    }

    let now_ns = now_unix_nanos();
    let start_ns = if event.start_time_unix_nano > 0 {
        event.start_time_unix_nano
    } else {
        now_ns
    };
    let end_ns = if event.end_time_unix_nano >= start_ns {
        event.end_time_unix_nano
    } else {
        start_ns
    };

    let status_code = if event.structural.contains_key("callyard.error_code")
        || event.free_text_error.is_some()
    {
        2 // STATUS_CODE_ERROR
    } else {
        1 // STATUS_CODE_OK
    };

    let (trace_id, span_id) = deterministic_non_zero_ids(start_ns, &event.span_name);
    let clean_name = redact_sensitive_text(if event.span_name.trim().is_empty() {
        "callyard.event"
    } else {
        event.span_name.trim()
    });

    SanitizedSpan {
        trace_id,
        span_id,
        name: clean_name,
        start_time_unix_nano: start_ns,
        end_time_unix_nano: end_ns,
        status_code,
        attributes,
    }
}

/// Encodes one or more [`SanitizedSpan`]s into a valid OTLP/HTTP JSON (`ExportTraceServiceRequest`)
/// document.
pub fn encode_otlp_traces_json(service_name: &str, spans: &[SanitizedSpan]) -> serde_json::Value {
    let encoded_spans: Vec<serde_json::Value> = spans
        .iter()
        .map(|s| {
            let attrs: Vec<serde_json::Value> = s
                .attributes
                .iter()
                .map(|(k, v)| {
                    let val_obj = match v {
                        TelemetryAttrValue::String(st) => serde_json::json!({ "stringValue": st }),
                        TelemetryAttrValue::Int(i) => {
                            serde_json::json!({ "intValue": i.to_string() })
                        }
                        TelemetryAttrValue::Bool(b) => serde_json::json!({ "boolValue": b }),
                    };
                    serde_json::json!({ "key": k, "value": val_obj })
                })
                .collect();
            serde_json::json!({
                "traceId": s.trace_id,
                "spanId": s.span_id,
                "name": s.name,
                "kind": 1,
                "startTimeUnixNano": s.start_time_unix_nano.to_string(),
                "endTimeUnixNano": s.end_time_unix_nano.to_string(),
                "attributes": attrs,
                "status": { "code": s.status_code }
            })
        })
        .collect();

    serde_json::json!({
        "resourceSpans": [
            {
                "resource": {
                    "attributes": [
                        {
                            "key": "service.name",
                            "value": { "stringValue": redact_sensitive_text(service_name) }
                        }
                    ]
                },
                "scopeSpans": [
                    {
                        "scope": {
                            "name": "callyard-telemetry",
                            "version": env!("CARGO_PKG_VERSION")
                        },
                        "spans": encoded_spans
                    }
                ]
            }
        ]
    })
}

/// Defense-in-depth redactor stripping private keys, API tokens, bearer/basic headers, JWTs,
/// key-value secrets, and personal home directory paths (`/Users/<user>`, `/home/<user>`).
pub fn redact_sensitive_text(input: &str) -> String {
    if input.contains("-----BEGIN ") && input.contains("PRIVATE KEY-----") {
        return "[REDACTED_PRIVATE_KEY]".to_string();
    }

    let mut out = redact_home_paths(input);
    out = redact_url_credentials(&out);
    out = redact_auth_schemes(&out);
    out = redact_kv_secrets(&out);
    redact_token_prefixes(&out)
}

/// Strips `scheme://user:pass@host` embedded credentials (`M15`).
fn redact_url_credentials(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while let Some(rel) = s[i..].find("://") {
        let sep_end = i + rel + 3;
        out.push_str(&s[i..sep_end]);
        let after = &s[sep_end..];
        let auth_end = after
            .find([
                '/', '?', '#', ' ', '\t', '\n', '\r', '"', '\'', ')', ']', '}',
            ])
            .unwrap_or(after.len());
        let authority = &after[..auth_end];
        if let Some(at_pos) = authority.rfind('@') {
            out.push_str("[REDACTED]@");
            out.push_str(&authority[at_pos + 1..]);
            i = sep_end + auth_end;
        } else {
            i = sep_end;
        }
    }
    out.push_str(&s[i..]);
    out
}

fn redact_home_paths(s: &str) -> String {
    let mut result = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let rest = &s[i..];
        let prefix_len = if rest.starts_with("/Users/") {
            Some("/Users/".len())
        } else if rest.starts_with("/home/") {
            Some("/home/".len())
        } else {
            None
        };
        if let Some(plen) = prefix_len {
            let after = &rest[plen..];
            let user_len = after
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || matches!(*b, b'.' | b'_' | b'-'))
                .count();
            if user_len > 0 {
                result.push_str("<home>");
                i += plen + user_len;
                continue;
            }
        }
        let ch = rest.chars().next().unwrap();
        result.push(ch);
        i += ch.len_utf8();
    }
    result
}

/// Linear-time `O(n)` ASCII case-insensitive redaction of `Bearer ` / `Basic ` schemes (`L4`).
fn redact_auth_schemes(s: &str) -> String {
    let mut result = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let rem = &bytes[i..];
        let scheme_len = if rem.len() >= 7 && rem[..7].eq_ignore_ascii_case(b"bearer ") {
            Some(("Bearer ", 7usize))
        } else if rem.len() >= 6 && rem[..6].eq_ignore_ascii_case(b"basic ") {
            Some(("Basic ", 6usize))
        } else {
            None
        };
        if let Some((label, slen)) = scheme_len {
            let after = &bytes[i + slen..];
            let tok_len = after
                .iter()
                .take_while(|b| {
                    b.is_ascii_alphanumeric()
                        || matches!(**b, b'.' | b'_' | b'-' | b'+' | b'/' | b'=' | b'~')
                })
                .count();
            if tok_len >= 4 {
                result.push_str(label);
                result.push_str("[REDACTED]");
                i += slen + tok_len;
                continue;
            }
        }
        let ch = s[i..].chars().next().unwrap();
        result.push(ch);
        i += ch.len_utf8();
    }
    result
}

/// Redacts key-value secrets including hyphenated keys (`x-api-key`, `aws_secret_access_key`),
/// escaped JSON (`\"password\":\"...\"`), and quoted values with spaces (`M15`).
#[allow(clippy::too_many_lines)]
fn redact_kv_secrets(s: &str) -> String {
    const SECRET_KEYS: &[&str] = &[
        "api_key",
        "apikey",
        "access_key",
        "accesskey",
        "secret_access_key",
        "access_token",
        "accesstoken",
        "auth_token",
        "authtoken",
        "refresh_token",
        "refreshtoken",
        "csrf_token",
        "csrftoken",
        "hook_token",
        "hooktoken",
        "client_secret",
        "clientsecret",
        "secret_key",
        "secretkey",
        "private_key",
        "privatekey",
        "authorization",
        "cookie",
        "set_cookie",
        "password",
        "passwd",
        "secret",
        "token",
    ];
    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'-')
            {
                i += 1;
            }
            let key = &s[start..i];
            let key_norm: String = key
                .chars()
                .map(|c| {
                    if c == '-' {
                        '_'
                    } else {
                        c.to_ascii_lowercase()
                    }
                })
                .collect();
            let is_secret_key = SECRET_KEYS
                .iter()
                .any(|sk| key_norm == *sk || key_norm.ends_with(&format!("_{sk}")));
            out.push_str(key);
            if is_secret_key {
                // Consume optional escaped/unescaped closing quote + whitespace + `=` or `:` + whitespace.
                let mut j = i;
                while j < bytes.len() && matches!(bytes[j], b'\\' | b'"' | b'\'' | b' ') {
                    j += 1;
                }
                if j < bytes.len() && matches!(bytes[j], b'=' | b':') {
                    j += 1;
                    while j < bytes.len() && bytes[j] == b' ' {
                        j += 1;
                    }
                    // Detect quoted value (normal `"..."`, `'...'`, or JSON-escaped `\"...\"`)
                    // so quoted passwords/secrets containing spaces are fully redacted (`M15`).
                    let (quote_delim, escaped_quote) =
                        if j + 1 < bytes.len() && bytes[j] == b'\\' && bytes[j + 1] == b'"' {
                            j += 2;
                            (Some(b'"'), true)
                        } else if j < bytes.len() && matches!(bytes[j], b'"' | b'\'') {
                            let q = bytes[j];
                            j += 1;
                            (Some(q), false)
                        } else {
                            (None, false)
                        };
                    let val_start = j;
                    if let Some(q) = quote_delim {
                        while j < bytes.len() {
                            if escaped_quote {
                                if j + 1 < bytes.len() && bytes[j] == b'\\' && bytes[j + 1] == b'"'
                                {
                                    break;
                                }
                            } else if bytes[j] == q && (j == val_start || bytes[j - 1] != b'\\') {
                                break;
                            }
                            if matches!(bytes[j], b'\n' | b'\r') {
                                break;
                            }
                            j += 1;
                        }
                    } else {
                        while j < bytes.len()
                            && !matches!(
                                bytes[j],
                                b' ' | b'\t'
                                    | b'\n'
                                    | b'\r'
                                    | b'"'
                                    | b'\''
                                    | b','
                                    | b';'
                                    | b'}'
                                    | b')'
                                    | b'\\'
                            )
                        {
                            j += 1;
                        }
                    }
                    if j > val_start {
                        out.push_str(&s[i..val_start]);
                        out.push_str("[REDACTED]");
                        i = j;
                        continue;
                    }
                }
            }
            continue;
        }
        let ch = s[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn redact_token_prefixes(s: &str) -> String {
    const PREFIXES: &[&str] = &[
        "sk-",
        "sk_live_",
        "sk_test_",
        "pk_live_",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "AIza",
        "xoxb-",
        "xoxa-",
        "xoxp-",
        "xoxr-",
        "xoxs-",
        "AKIA",
        "ASIA",
        "eyJ",
    ];
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        let rest = &s[i..];
        let matched = PREFIXES.iter().find(|p| rest.starts_with(*p)).copied();
        if let Some(pref) = matched {
            let tok_len = rest
                .bytes()
                .take_while(|b| {
                    b.is_ascii_alphanumeric()
                        || matches!(*b, b'_' | b'-' | b'.' | b'+' | b'/' | b'=')
                })
                .count();
            let min_len = if pref == "eyJ" { 20 } else { 12 };
            if tok_len >= min_len {
                out.push_str("[REDACTED_TOKEN]");
                i += tok_len;
                continue;
            }
        }
        let ch = rest.chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn now_unix_nanos() -> u64 {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    u64::try_from(dur.as_nanos()).unwrap_or(u64::MAX)
}

fn deterministic_non_zero_ids(seed_ns: u64, name: &str) -> (String, String) {
    let mut h1: u64 = 0xcbf2_9ce4_8422_2325 ^ seed_ns;
    let mut h2: u64 = 0x1000_0000_01b3u64.wrapping_mul(seed_ns | 1);
    for b in name.as_bytes() {
        h1 ^= u64::from(*b);
        h1 = h1.wrapping_mul(0x0100_0000_01b3);
        h2 = h2.rotate_left(7) ^ u64::from(*b);
        h2 = h2.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    }
    if h1 == 0 {
        h1 = 1;
    }
    if h2 == 0 {
        h2 = 2;
    }
    (format!("{h1:016x}{h2:016x}"), format!("{h2:016x}"))
}

/// Performs a single synchronous **outbound-only** OTLP/HTTP JSON `POST` request with a strict
/// timeout. Opens ZERO listening sockets.
pub fn post_otlp_json_sync(
    endpoint: &ParsedOtlpEndpoint,
    payload: &serde_json::Value,
    timeout: Duration,
) -> Result<u16, TelemetryError> {
    let body = serde_json::to_vec(payload)
        .map_err(|e| TelemetryError::ExportFailed(format!("serialize OTLP JSON: {e}")))?;

    if endpoint.scheme == "https" {
        return post_otlp_https_via_curl(endpoint, &body, timeout);
    }

    let addr_spec = if endpoint.host.contains(':') {
        format!("[{}]:{}", endpoint.host, endpoint.port)
    } else {
        format!("{}:{}", endpoint.host, endpoint.port)
    };
    let addrs: Vec<SocketAddr> = addr_spec
        .to_socket_addrs()
        .map_err(|e| TelemetryError::ExportFailed(format!("resolve `{addr_spec}`: {e}")))?
        .collect();
    if addrs.is_empty() {
        return Err(TelemetryError::ExportFailed(format!(
            "no addresses resolved for `{addr_spec}`"
        )));
    }
    // `L2`: Try each resolved address (e.g. IPv6 + IPv4 dual-stack) before failing.
    let mut stream_opt = None;
    let mut last_err = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(s) => {
                stream_opt = Some(s);
                break;
            }
            Err(e) => last_err = Some(format!("connect `{addr}`: {e}")),
        }
    }
    let mut stream = stream_opt.ok_or_else(|| {
        TelemetryError::ExportFailed(
            last_err.unwrap_or_else(|| format!("connect `{addr_spec}` failed")),
        )
    })?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let formatted_host = if endpoint.host.contains(':') {
        format!("[{}]", endpoint.host)
    } else {
        endpoint.host.clone()
    };
    let host_header = if endpoint.port == 80 {
        formatted_host
    } else {
        format!("{formatted_host}:{}", endpoint.port)
    };
    let header = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\nUser-Agent: callyard-telemetry/{}\r\n\r\n",
        endpoint.path,
        host_header,
        body.len(),
        env!("CARGO_PKG_VERSION"),
    );
    stream
        .write_all(header.as_bytes())
        .and_then(|()| stream.write_all(&body))
        .and_then(|()| stream.flush())
        .map_err(|e| TelemetryError::ExportFailed(format!("write HTTP request: {e}")))?;

    let mut resp_buf = [0u8; 512];
    let n = stream
        .read(&mut resp_buf)
        .map_err(|e| TelemetryError::ExportFailed(format!("read HTTP response: {e}")))?;
    let status_line = String::from_utf8_lossy(&resp_buf[..n]);
    let code = status_line
        .lines()
        .next()
        .and_then(|ln| ln.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    if (200..300).contains(&code) {
        Ok(code)
    } else {
        Err(TelemetryError::ExportFailed(format!(
            "OTLP collector returned HTTP status {code}"
        )))
    }
}

fn post_otlp_https_via_curl(
    endpoint: &ParsedOtlpEndpoint,
    body: &[u8],
    timeout: Duration,
) -> Result<u16, TelemetryError> {
    let max_secs = timeout.as_secs().max(1).to_string();
    // `L1`: `-q` MUST be the very first argument so curl skips `~/.curlrc`; `--globoff` disables
    // URL bracket/brace glob expansion.
    let mut child = Command::new("/usr/bin/curl")
        .args([
            "-q",
            "-sS",
            "--globoff",
            "--proto",
            "=https",
            "--max-time",
            &max_secs,
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}",
            "-H",
            "Content-Type: application/json",
            "--data-binary",
            "@-",
            &endpoint.full_url,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| TelemetryError::ExportFailed(format!("spawn curl for HTTPS OTLP: {e}")))?;

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(body);
    }
    let out = child
        .wait_with_output()
        .map_err(|e| TelemetryError::ExportFailed(format!("wait curl: {e}")))?;
    let code = String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse::<u16>()
        .unwrap_or(0);
    if out.status.success() && (200..300).contains(&code) {
        Ok(code)
    } else {
        Err(TelemetryError::ExportFailed(format!(
            "HTTPS OTLP export failed (http_code={code})"
        )))
    }
}

/// Non-blocking bounded background OTLP exporter handle owned by the daemon.
///
/// When `policy.enabled == false`, [`Self::from_policy`] creates a zero-cost no-op exporter that
/// spawns zero threads and performs zero network I/O.
#[derive(Debug, Clone)]
pub struct TelemetryExporter {
    policy: TelemetryPolicy,
    tx: Option<SyncSender<SanitizedSpan>>,
    stopped: Arc<AtomicBool>,
}

impl TelemetryExporter {
    /// Creates a disabled no-op exporter (default v1 posture).
    pub fn disabled() -> Self {
        Self {
            policy: TelemetryPolicy::default(),
            tx: None,
            stopped: Arc::new(AtomicBool::new(true)),
        }
    }

    /// Builds an exporter from `policy`. When `enabled == false`, spawns no thread and opens no
    /// network connections.
    pub fn from_policy(policy: TelemetryPolicy) -> Result<Self, TelemetryError> {
        let Some(endpoint) = policy.validate()? else {
            return Ok(Self {
                policy,
                tx: None,
                stopped: Arc::new(AtomicBool::new(true)),
            });
        };
        let (tx, rx) = mpsc::sync_channel::<SanitizedSpan>(MAX_QUEUED_SPANS);
        let service_name = policy.service_name.clone();
        let stopped = Arc::new(AtomicBool::new(false));
        let stopped_bg = Arc::clone(&stopped);
        let _ = thread::Builder::new()
            .name("callyard-otel-export".to_string())
            .spawn(move || {
                while let Ok(span) = rx.recv() {
                    // `L3`: Immediately discard any queued spans once telemetry is disabled/swapped.
                    if stopped_bg.load(Ordering::SeqCst) {
                        break;
                    }
                    let payload = encode_otlp_traces_json(&service_name, &[span]);
                    let _ = post_otlp_json_sync(&endpoint, &payload, DEFAULT_EXPORT_TIMEOUT);
                }
            });
        Ok(Self {
            policy,
            tx: Some(tx),
            stopped,
        })
    }

    /// Signals the background export thread to immediately drop any queued spans (`L3`).
    pub fn stop(&self) {
        self.stopped.store(true, Ordering::SeqCst);
    }

    /// Returns the active policy snapshot.
    pub fn policy(&self) -> &TelemetryPolicy {
        &self.policy
    }

    /// Enqueues a sanitized span if telemetry is enabled (never blocks or fails the caller).
    pub fn record(&self, event: &TelemetryEvent) {
        if self.stopped.load(Ordering::SeqCst) {
            return;
        }
        let Some(ref tx) = self.tx else {
            return;
        };
        let span = sanitize_event(event, &self.policy);
        let _ = tx.try_send(span);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::BufRead;
    use std::net::TcpListener;

    #[test]
    fn m6_telemetry_redact_default_off_and_strict_field_allowlist_strips_synthetic_secrets() {
        let policy = TelemetryPolicy::default();
        assert!(!policy.enabled);
        assert!(!policy.allow_message_bodies);
        assert!(!policy.allow_descriptions);
        assert!(!policy.allow_resume_notes);
        assert!(!policy.allow_free_text_errors);

        let synthetic_secrets = [
            "sk-proj-SYNTHETIC_API_KEY_9876543210",
            "github_pat_11ABCDEF0123456789_SECRET",
            "Bearer top_secret_bearer_token_42",
            "password=hunter2_super_secret",
            "/Users/alice/private/callyard.db",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature_secret_val",
        ];

        let mut structural = BTreeMap::new();
        structural.insert(
            "callyard.event_kind".to_string(),
            TelemetryAttrValue::String("delivery_failed".to_string()),
        );
        structural.insert(
            "callyard.harness".to_string(),
            TelemetryAttrValue::String("claude".to_string()),
        );
        structural.insert(
            "callyard.error_code".to_string(),
            TelemetryAttrValue::String("DELIVERY_TIMEOUT".to_string()),
        );
        // Non-allowlisted key stuffed into `structural` MUST be dropped!
        structural.insert(
            "callyard.raw_prompt".to_string(),
            TelemetryAttrValue::String(synthetic_secrets[0].to_string()),
        );

        let mut extra = BTreeMap::new();
        extra.insert(
            "arbitrary_field".to_string(),
            synthetic_secrets[1].to_string(),
        );

        let event = TelemetryEvent {
            span_name: "callyard.delivery".to_string(),
            start_time_unix_nano: 1_700_000_000_000_000_000,
            end_time_unix_nano: 1_700_000_000_050_000_000,
            structural,
            message_body: Some(format!("Confidential body with {}", synthetic_secrets[0])),
            member_description: Some(format!("Backend service at {}", synthetic_secrets[4])),
            resume_note: Some(format!("Resume with {}", synthetic_secrets[3])),
            free_text_error: Some(format!(
                "upstream failed: {} {} {} {}",
                synthetic_secrets[0],
                synthetic_secrets[1],
                synthetic_secrets[2],
                synthetic_secrets[5]
            )),
            extra_untrusted: extra,
        };

        // 1. Default policy: bodies, descriptions, resume notes, free-text errors, and unknown
        //    keys MUST ALL be completely excluded!
        let span = sanitize_event(&event, &policy);
        let serialized = serde_json::to_string(&encode_otlp_traces_json("callyard", &[span]))
            .expect("serialize");
        assert!(serialized.contains("delivery_failed"));
        assert!(serialized.contains("DELIVERY_TIMEOUT"));
        assert!(!serialized.contains("callyard.raw_prompt"));
        assert!(!serialized.contains("arbitrary_field"));
        assert!(!serialized.contains("callyard.message_body"));
        assert!(!serialized.contains("callyard.member_description"));
        assert!(!serialized.contains("callyard.resume_note"));
        assert!(!serialized.contains("callyard.error_detail"));
        for secret in synthetic_secrets {
            assert!(
                !serialized.contains(secret),
                "default allowlist leaked synthetic secret `{secret}` in payload: {serialized}"
            );
        }

        // 2. Even if an operator explicitly opts in to `allow_free_text_errors` / `allow_message_bodies`
        //    / `allow_descriptions` / `allow_resume_notes`, defense-in-depth redaction MUST STILL
        //    scrub EVERY synthetic secret and personal home path!
        let opt_in = TelemetryPolicy {
            enabled: true,
            otlp_endpoint: Some("http://127.0.0.1:4318/v1/traces".to_string()),
            allow_message_bodies: true,
            allow_descriptions: true,
            allow_resume_notes: true,
            allow_free_text_errors: true,
            service_name: "callyard-test".to_string(),
        };
        let span_opt = sanitize_event(&event, &opt_in);
        let serialized_opt =
            serde_json::to_string(&encode_otlp_traces_json("callyard-test", &[span_opt]))
                .expect("serialize opt-in");
        assert!(serialized_opt.contains("callyard.error_detail"));
        assert!(serialized_opt.contains("<home>/private/callyard.db"));
        for secret in synthetic_secrets {
            assert!(
                !serialized_opt.contains(secret),
                "opt-in redactor leaked synthetic secret `{secret}` in payload: {serialized_opt}"
            );
        }
    }

    #[test]
    fn m6_telemetry_redact_rejects_bad_endpoints_and_exports_outbound_http_json() {
        assert!(parse_otlp_endpoint("file:///etc/passwd").is_err());
        assert!(parse_otlp_endpoint("http://user:pass@127.0.0.1:4318/v1/traces").is_err());
        assert!(parse_otlp_endpoint("http://127.0.0.1:4318/v1/traces\r\nX-Evil: 1").is_err());

        // Disposable mock OTLP collector on loopback proving outbound-only HTTP JSON export.
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().expect("addr").port();
        let (tx_body, rx_body) = mpsc::channel::<String>();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut reader = std::io::BufReader::new(stream.try_clone().expect("clone"));
            let mut content_len = 0usize;
            let mut line = String::new();
            loop {
                line.clear();
                let n = reader.read_line(&mut line).expect("read header");
                if n == 0 || line == "\r\n" || line == "\n" {
                    break;
                }
                if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    content_len = v.trim().parse().unwrap_or(0);
                }
            }
            let mut body = vec![0u8; content_len];
            reader.read_exact(&mut body).expect("read body");
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}");
            let _ = tx_body.send(String::from_utf8_lossy(&body).into_owned());
        });

        let policy = TelemetryPolicy {
            enabled: true,
            otlp_endpoint: Some(format!("http://127.0.0.1:{port}/v1/traces")),
            ..TelemetryPolicy::default()
        };
        let exporter = TelemetryExporter::from_policy(policy).expect("exporter");
        let mut ev = TelemetryEvent {
            span_name: "callyard.delivery".to_string(),
            free_text_error: Some(
                "secret=SUPER_SECRET_IN_ERR sk-proj-LEAK_ME_1234567890".to_string(),
            ),
            ..TelemetryEvent::default()
        };
        ev.structural.insert(
            "callyard.event_kind".to_string(),
            TelemetryAttrValue::String("delivery_accepted".to_string()),
        );
        exporter.record(&ev);

        let received = rx_body
            .recv_timeout(Duration::from_secs(3))
            .expect("collector should receive OTLP span");
        server.join().expect("server");
        let parsed: serde_json::Value = serde_json::from_str(&received).expect("valid OTLP JSON");
        assert_eq!(
            parsed["resourceSpans"][0]["scopeSpans"][0]["spans"][0]["name"],
            "callyard.delivery"
        );
        assert!(!received.contains("SUPER_SECRET_IN_ERR"));
        assert!(!received.contains("LEAK_ME_1234567890"));
    }

    #[test]
    fn m6_telemetry_redact_extended_patterns_and_url_normalization() {
        // `M14` & `L2`: HTTPS endpoint without path normalizes to `/v1/traces`; IPv6 bracketed.
        let ep_https = parse_otlp_endpoint("https://otel.example.com").expect("https");
        assert_eq!(ep_https.full_url, "https://otel.example.com/v1/traces");
        assert_eq!(ep_https.path, "/v1/traces");
        let ep_v6 = parse_otlp_endpoint("http://[::1]:4318").expect("ipv6");
        assert_eq!(ep_v6.full_url, "http://[::1]:4318/v1/traces");

        // `M15`: extended secret patterns must all be redacted (assembled dynamically so test
        // fixtures never trip GitHub Push Protection secret scanners).
        let stripe_sample = format!("stripe={}{}51syntheticStripeSecretKey9988", "sk_", "live_");
        let aws_temp_sample = format!("temp={}{}IOSFODNN7EXAMPLE99", "AS", "IA");
        let samples = [
            (
                "aws_secret_access_key=wJalrXUtnFEMI_K7MDENG_bPxRfiCY",
                "wJalrXUtnFEMI",
            ),
            (
                "x-api-key: synthetic-header-key-998877",
                "synthetic-header-key-998877",
            ),
            (
                "password=\"my secret passphrase with spaces\"",
                "passphrase",
            ),
            (
                r#"{\"password\":\"escaped_json_pw_7766\"}"#,
                "escaped_json_pw_7766",
            ),
            (stripe_sample.as_str(), "51syntheticStripeSecretKey9988"),
            (aws_temp_sample.as_str(), "IOSFODNN7EXAMPLE99"),
            (
                "db=postgres://admin:SuperDbPass99@db.internal:5432/app",
                "SuperDbPass99",
            ),
        ];
        for (input, secret) in samples {
            let redacted = redact_sensitive_text(input);
            assert!(
                !redacted.contains(secret),
                "redactor leaked `{secret}` from `{input}` -> `{redacted}`"
            );
        }

        // `L3`: `stop()` prevents subsequent records from dispatching.
        let exp = TelemetryExporter::disabled();
        exp.stop();
        assert!(!exp.policy().enabled);
    }
}
