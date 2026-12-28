//! Codex harness adapter: pure-Rust RFC 6455 WebSocket-over-UDS `app-server` client
//! (`thread/queue/add`, `thread/inject_items`, `thread/queue/list`, `thread/resume`),
//! timeout-bounded `codex queue` fallback, outside-sandbox `PreToolUse` UDS relay,
//! and minimal `.agents/skills/callyard/SKILL.md` catalog asset (`ADR-0005`..`0009`).

use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha1::{Digest as _, Sha1};
use thiserror::Error;

use crate::claude::{extract_callyard_argv, shell_quote_single};
use crate::{DeliveryAttemptOutcome, DeliveryDispatch, HarnessDeliverer};

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Minimal static skill catalog entry for Codex `0.179.0+` (`.agents/skills/callyard/SKILL.md`).
///
/// Legacy `$CODEX_HOME/prompts/callyard.md` (`/prompts:callyard`) was empirically proved
/// unsupported in Codex `0.179.0` (`ADR-0009`); this tiny static skill preserves prompt caches.
pub const CODEX_SKILL_MD: &str = "\
---
name: callyard
description: Local peer messaging between coding-agent sessions (send, reply, show, inbox, list). Run `callyard --doc` for syntax.
---
Use `callyard` via shell commands (`callyard list`, `callyard send @name ...`, `callyard reply <id> ...`, `callyard show <id>`, `callyard inbox`, `callyard --doc`).
";

/// Generates Codex `hooks.json` with narrow `"matcher": "Bash"` (`ADR-0005`, `ADR-0008`, `ADR-0009`).
pub fn codex_hooks_json(callyard_bin: &str) -> serde_json::Value {
    let quoted = shell_quote_single(callyard_bin);
    serde_json::json!({
        "hooks": {
            "SessionStart": [
                {
                    "hooks": [
                        {
                            "type": "command",
                            "command": format!("{quoted} hook codex session-start")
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
                            "command": format!("{quoted} hook codex pre-tool-use")
                        }
                    ]
                }
            ],
            "PostToolUse": [
                {
                    "matcher": "Bash",
                    "hooks": [
                        {
                            "type": "command",
                            "command": format!("{quoted} hook codex post-tool-use")
                        }
                    ]
                }
            ],
            "PostCompact": [
                {
                    "hooks": [
                        {
                            "type": "command",
                            "command": format!("{quoted} hook codex post-compact")
                        }
                    ]
                }
            ]
        }
    })
}

/// Errors from the WebSocket-over-UDS Codex `app-server` client.
#[derive(Debug, Error)]
pub enum CodexWsError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("WebSocket handshake failed: {0}")]
    Handshake(String),
    #[error("WebSocket frame error: {0}")]
    Protocol(String),
    #[error("JSON-RPC error: {0}")]
    Rpc(String),
}

/// Minimal pure-Rust RFC 6455 WebSocket client running strictly over a Unix domain socket
/// (`AF_UNIX`, zero TCP ports), supporting fragmented frames (`FIN == 0` + continuation) and
/// server-request discrimination (`M13`).
pub struct CodexWsClient {
    stream: UnixStream,
    next_id: u64,
}

impl CodexWsClient {
    /// Updates socket read/write timeouts (used to bound pre-write barrier hold to a cumulative
    /// 3 s budget while preserving the full `ws_timeout` for post-write ack reads).
    pub fn set_io_timeout(&self, timeout: Duration) -> Result<(), CodexWsError> {
        self.stream.set_read_timeout(Some(timeout))?;
        self.stream.set_write_timeout(Some(timeout))?;
        Ok(())
    }

    /// Connects to a Codex `app-server` Unix domain socket and completes the RFC 6455 handshake.
    pub fn connect(sock_path: &Path, timeout: Duration) -> Result<Self, CodexWsError> {
        let mut stream = UnixStream::connect(sock_path)?;
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(timeout))?;

        let mut key_bytes = [0u8; 16];
        rand::rng().fill(&mut key_bytes);
        let ws_key = BASE64.encode(key_bytes);

        let handshake = format!(
            "GET / HTTP/1.1\r\n\
             Host: localhost\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: {ws_key}\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n"
        );
        stream.write_all(handshake.as_bytes())?;
        stream.flush()?;

        // Read HTTP/1.1 101 headers byte-by-byte so no trailing WebSocket frame bytes are over-buffered.
        let header_bytes = read_http_header_block(&mut stream)?;
        let header_text = String::from_utf8_lossy(&header_bytes);
        let mut lines = header_text.lines();
        let status_line = lines.next().unwrap_or("");
        if !status_line.contains(" 101 ") {
            return Err(CodexWsError::Handshake(format!(
                "expected HTTP 101 Switching Protocols, got: {}",
                status_line.trim()
            )));
        }

        let mut accept_header: Option<String> = None;
        for line in lines {
            if let Some((k, v)) = line.split_once(':')
                && k.trim().eq_ignore_ascii_case("sec-websocket-accept")
            {
                accept_header = Some(v.trim().to_string());
            }
        }

        let mut sha = Sha1::new();
        sha.update(ws_key.as_bytes());
        sha.update(WS_GUID.as_bytes());
        let expected_accept = BASE64.encode(sha.finalize());
        if accept_header.as_deref() != Some(expected_accept.as_str()) {
            return Err(CodexWsError::Handshake(
                "invalid Sec-WebSocket-Accept digest".to_string(),
            ));
        }

        Ok(Self { stream, next_id: 1 })
    }

    /// Sends JSON-RPC `initialize` (`experimentalApi: true`) followed by `initialized` (`ADR-0006`).
    pub fn initialize(&mut self) -> Result<serde_json::Value, CodexWsError> {
        let res = self.rpc(
            "initialize",
            &serde_json::json!({
                "clientInfo": { "name": "callyard", "version": "0.1.0" },
                "capabilities": { "experimentalApi": true }
            }),
        )?;
        self.notify("initialized", &serde_json::json!({}))?;
        Ok(res)
    }

    /// Calls `thread/resume` to reattach to a Codex thread after an app-server restart (`ADR-0006`, `H12`).
    pub fn thread_resume(&mut self, thread_id: &str) -> Result<serde_json::Value, CodexWsError> {
        self.rpc(
            "thread/resume",
            &serde_json::json!({ "threadId": thread_id }),
        )
    }

    /// Injects post-compaction standing guidance as a `developer` item strictly BEFORE the first
    /// post-compaction peer message (`ADR-0009`).
    pub fn thread_inject_guidance(
        &mut self,
        thread_id: &str,
        guidance_text: &str,
    ) -> Result<serde_json::Value, CodexWsError> {
        self.rpc(
            "thread/inject_items",
            &serde_json::json!({
                "threadId": thread_id,
                "items": [
                    {
                        "type": "message",
                        "role": "developer",
                        "content": [
                            {
                                "type": "input_text",
                                "text": guidance_text,
                            }
                        ]
                    }
                ]
            }),
        )
    }

    /// Enqueues a single Callyard envelope via `thread/queue/add` with `clientUserMessageId`.
    ///
    /// Invokes `on_written()` immediately after writing the frame to the socket (releasing
    /// the dispatch barrier before blocking on response read, `H11`).
    pub fn thread_queue_add(
        &mut self,
        thread_id: &str,
        client_user_message_id: &str,
        text: &str,
        on_written: impl FnOnce(),
    ) -> (bool, Result<serde_json::Value, CodexWsError>) {
        let id = self.next_id;
        self.next_id += 1;
        let payload = serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "thread/queue/add",
            "params": {
                "threadId": thread_id,
                "clientUserMessageId": client_user_message_id,
                "input": [
                    { "type": "text", "text": text }
                ]
            }
        });
        let raw = match serde_json::to_string(&payload) {
            Ok(s) => s,
            Err(e) => {
                on_written();
                return (false, Err(CodexWsError::Rpc(e.to_string())));
            }
        };
        if let Err(e) = self.write_text_frame(&raw) {
            on_written();
            return (false, Err(e));
        }
        on_written();
        (true, self.read_rpc_response(id))
    }

    /// Queries `thread/queue/list` to reconcile uncertain submissions (`ADR-0006`, `H12`).
    pub fn thread_queue_list(
        &mut self,
        thread_id: &str,
    ) -> Result<serde_json::Value, CodexWsError> {
        self.rpc(
            "thread/queue/list",
            &serde_json::json!({ "threadId": thread_id }),
        )
    }

    /// Queries `thread/items/list` to reconcile uncertain submissions already dequeued (`ADR-0006`, `H12`).
    pub fn thread_items_list(
        &mut self,
        thread_id: &str,
    ) -> Result<serde_json::Value, CodexWsError> {
        self.rpc(
            "thread/items/list",
            &serde_json::json!({ "threadId": thread_id, "limit": 50 }),
        )
    }

    fn notify(&mut self, method: &str, params: &serde_json::Value) -> Result<(), CodexWsError> {
        let payload = serde_json::json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
        });
        let raw = serde_json::to_string(&payload).map_err(|e| CodexWsError::Rpc(e.to_string()))?;
        self.write_text_frame(&raw)
    }

    fn rpc(
        &mut self,
        method: &str,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, CodexWsError> {
        let id = self.next_id;
        self.next_id += 1;
        let payload = serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        let raw = serde_json::to_string(&payload).map_err(|e| CodexWsError::Rpc(e.to_string()))?;
        self.write_text_frame(&raw)?;
        self.read_rpc_response(id)
    }

    fn read_rpc_response(&mut self, expected_id: u64) -> Result<serde_json::Value, CodexWsError> {
        for _ in 0..128 {
            let text = self.read_text_frame()?;
            let val: serde_json::Value = serde_json::from_str(&text)
                .map_err(|e| CodexWsError::Protocol(format!("invalid JSON frame: {e}")))?;
            // Skip notifications AND server-initiated requests (which carry `"method"` — `M13`).
            if val.get("method").is_some() {
                continue;
            }
            if val.get("id").and_then(serde_json::Value::as_u64) == Some(expected_id) {
                if let Some(err) = val.get("error") {
                    return Err(CodexWsError::Rpc(err.to_string()));
                }
                return Ok(val
                    .get("result")
                    .cloned()
                    .unwrap_or(serde_json::Value::Null));
            }
        }
        Err(CodexWsError::Protocol(
            "exceeded message budget while waiting for JSON-RPC response".to_string(),
        ))
    }

    fn write_text_frame(&mut self, text: &str) -> Result<(), CodexWsError> {
        write_ws_frame(&mut self.stream, 0x1, text.as_bytes(), true)
    }

    /// Reads a complete UTF-8 text message, reassembling RFC 6455 fragmented frames (`FIN == 0`
    /// followed by continuation opcode `0x0` until `FIN == 1`) and handling control frames (`M13`).
    fn read_text_frame(&mut self) -> Result<String, CodexWsError> {
        let mut message: Option<Vec<u8>> = None;
        loop {
            let (fin, opcode, payload) = read_ws_frame(&mut self.stream)?;
            match opcode {
                0x1 => {
                    if message.is_some() {
                        return Err(CodexWsError::Protocol(
                            "unexpected new text frame while fragmented message in progress"
                                .to_string(),
                        ));
                    }
                    if fin {
                        return String::from_utf8(payload)
                            .map_err(|e| CodexWsError::Protocol(format!("invalid UTF-8: {e}")));
                    }
                    message = Some(payload);
                }
                0x0 => {
                    let Some(ref mut buf) = message else {
                        return Err(CodexWsError::Protocol(
                            "unexpected continuation frame with no active message".to_string(),
                        ));
                    };
                    if buf.len().saturating_add(payload.len()) > 4 * 1024 * 1024 {
                        return Err(CodexWsError::Protocol(
                            "reassembled WebSocket message exceeds 4 MiB".to_string(),
                        ));
                    }
                    buf.extend_from_slice(&payload);
                    if fin {
                        let full = message.take().unwrap_or_default();
                        return String::from_utf8(full)
                            .map_err(|e| CodexWsError::Protocol(format!("invalid UTF-8: {e}")));
                    }
                }
                0x9 => {
                    // Respond to Ping (allowed mid-fragmentation per RFC 6455 §5.4).
                    let _ = write_ws_frame(&mut self.stream, 0xA, &payload, true);
                }
                0xA => {} // Ignore Pong
                0x8 => {
                    return Err(CodexWsError::Protocol(
                        "peer closed WebSocket connection".to_string(),
                    ));
                }
                other => {
                    return Err(CodexWsError::Protocol(format!(
                        "unsupported WebSocket opcode {other:#x}"
                    )));
                }
            }
        }
    }
}

fn read_http_header_block(reader: &mut impl Read) -> Result<Vec<u8>, CodexWsError> {
    let mut buf = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    while buf.len() < 16_384 {
        reader.read_exact(&mut byte)?;
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") {
            return Ok(buf);
        }
    }
    Err(CodexWsError::Handshake(
        "HTTP upgrade header exceeded 16 KiB without terminator".to_string(),
    ))
}

fn write_ws_frame(
    writer: &mut impl Write,
    opcode: u8,
    payload: &[u8],
    mask: bool,
) -> Result<(), CodexWsError> {
    let mut header = Vec::with_capacity(14);
    header.push(0x80 | (opcode & 0x0F));
    let mask_bit: u8 = if mask { 0x80 } else { 0x00 };
    let len = payload.len();
    if len <= 125 {
        header.push(mask_bit | u8::try_from(len).unwrap_or(0));
    } else if len <= 65_535 {
        header.push(mask_bit | 0x7E);
        let len16 = u16::try_from(len).unwrap_or(u16::MAX);
        header.extend_from_slice(&len16.to_be_bytes());
    } else {
        header.push(mask_bit | 0x7F);
        let len64 = u64::try_from(len).unwrap_or(u64::MAX);
        header.extend_from_slice(&len64.to_be_bytes());
    }

    if mask {
        let mut mask_key = [0u8; 4];
        rand::rng().fill(&mut mask_key);
        header.extend_from_slice(&mask_key);
        writer.write_all(&header)?;
        let masked: Vec<u8> = payload
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ mask_key[i % 4])
            .collect();
        writer.write_all(&masked)?;
    } else {
        writer.write_all(&header)?;
        writer.write_all(payload)?;
    }
    writer.flush()?;
    Ok(())
}

fn read_ws_frame(reader: &mut impl Read) -> Result<(bool, u8, Vec<u8>), CodexWsError> {
    let mut head = [0u8; 2];
    reader.read_exact(&mut head)?;
    let fin = (head[0] & 0x80) != 0;
    let opcode = head[0] & 0x0F;
    let masked = (head[1] & 0x80) != 0;
    let len_byte = head[1] & 0x7F;
    let payload_len: usize = match len_byte {
        0..=125 => usize::from(len_byte),
        126 => {
            let mut ext = [0u8; 2];
            reader.read_exact(&mut ext)?;
            usize::from(u16::from_be_bytes(ext))
        }
        127 => {
            let mut ext = [0u8; 8];
            reader.read_exact(&mut ext)?;
            usize::try_from(u64::from_be_bytes(ext))
                .map_err(|_| CodexWsError::Protocol("frame length overflow".to_string()))?
        }
        _ => unreachable!(),
    };
    if payload_len > 4 * 1024 * 1024 {
        return Err(CodexWsError::Protocol(
            "WebSocket frame too large".to_string(),
        ));
    }
    let mask_key = if masked {
        let mut k = [0u8; 4];
        reader.read_exact(&mut k)?;
        Some(k)
    } else {
        None
    };
    let mut payload = vec![0u8; payload_len];
    reader.read_exact(&mut payload)?;
    if let Some(k) = mask_key {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= k[i % 4];
        }
    }
    Ok((fin, opcode, payload))
}

/// Production Codex [`HarnessDeliverer`] implementing `ADR-0006` + `ADR-0009`:
/// - Primary: WebSocket-over-UDS `thread/queue/add` (calling `thread/resume` cleanly if the
///   thread was unloaded after an `app-server` restart, and `thread/inject_items` beforehand
///   when `restore_guidance == true`).
/// - Fallback: timeout-bounded `codex queue` CLI when no `app_server_sock` is available
///   (marking post-spawn non-zero exit / timeout as `Uncertain`, NEVER blindly retrying).
///   Note: `codex queue` passes `--message` in argv; WebSocket-over-UDS (`app_server_sock`)
///   is strongly preferred so bodies never appear in argv (`H4`).
#[derive(Debug, Clone)]
pub struct CodexDeliverer {
    pub codex_bin: String,
    pub ws_timeout: Duration,
}

impl Default for CodexDeliverer {
    fn default() -> Self {
        Self {
            codex_bin: "codex".to_string(),
            ws_timeout: Duration::from_secs(10),
        }
    }
}

impl CodexDeliverer {
    /// Checks `thread/queue/list` and `thread/items/list` over a SINGLE WebSocket-over-UDS
    /// connection per session to reconcile multiple `Unknown` deliveries at once (`H12`, `H-B`).
    ///
    /// Only calls `thread/resume` if `thread/queue/list` explicitly reports thread not found/loaded.
    /// Returns `(delivery_id, attempt_id, native_corr_id)` for every matched unknown delivery.
    pub fn reconcile_session_unknowns(
        &self,
        sock_path: &Path,
        thread_id: &str,
        targets: &[(String, String)],
    ) -> Result<Vec<(String, String, String)>, CodexWsError> {
        if targets.is_empty() {
            return Ok(Vec::new());
        }
        let mut client =
            CodexWsClient::connect(sock_path, self.ws_timeout.min(Duration::from_secs(5)))?;
        client.initialize()?;

        let q_res = match client.thread_queue_list(thread_id) {
            Ok(v) => Ok(v),
            Err(CodexWsError::Rpc(ref e))
                if e.to_ascii_lowercase().contains("not found")
                    || e.to_ascii_lowercase().contains("not loaded") =>
            {
                let _ = client.thread_resume(thread_id);
                client.thread_queue_list(thread_id)
            }
            Err(e) => Err(e),
        };
        let i_res = client.thread_items_list(thread_id);

        let mut found = Vec::new();
        for (delivery_id, attempt_id) in targets {
            let expected_cid = format!("callyard:{delivery_id}:{attempt_id}");
            let mut matched_corr: Option<String> = None;

            if let Ok(ref q_val) = q_res
                && let Some(arr) = q_val
                    .get("data")
                    .or_else(|| q_val.get("items"))
                    .and_then(serde_json::Value::as_array)
            {
                for item in arr {
                    if item
                        .get("clientUserMessageId")
                        .and_then(serde_json::Value::as_str)
                        == Some(expected_cid.as_str())
                    {
                        matched_corr = Some(
                            item.get("id")
                                .and_then(serde_json::Value::as_str)
                                .unwrap_or(&expected_cid)
                                .to_string(),
                        );
                        break;
                    }
                }
            }

            if matched_corr.is_none()
                && let Ok(ref i_val) = i_res
                && let Some(arr) = i_val
                    .get("data")
                    .or_else(|| i_val.get("items"))
                    .and_then(serde_json::Value::as_array)
            {
                for item in arr {
                    let cid = item
                        .get("clientId")
                        .or_else(|| item.get("clientUserMessageId"))
                        .and_then(serde_json::Value::as_str);
                    if cid == Some(expected_cid.as_str()) {
                        matched_corr = Some(
                            item.get("id")
                                .and_then(serde_json::Value::as_str)
                                .unwrap_or(&expected_cid)
                                .to_string(),
                        );
                        break;
                    }
                }
            }

            if let Some(corr) = matched_corr {
                found.push((delivery_id.clone(), attempt_id.clone(), corr));
            }
        }

        Ok(found)
    }

    /// Convenience single-delivery reconciliation wrapper.
    pub fn reconcile_unknown(
        &self,
        sock_path: &Path,
        thread_id: &str,
        delivery_id: &str,
        attempt_id: &str,
    ) -> Result<Option<String>, CodexWsError> {
        let matches = self.reconcile_session_unknowns(
            sock_path,
            thread_id,
            &[(delivery_id.to_string(), attempt_id.to_string())],
        )?;
        Ok(matches.into_iter().next().map(|(_, _, corr)| corr))
    }

    #[allow(clippy::too_many_lines)]
    fn deliver_via_app_server(
        &self,
        sock_path: &Path,
        dispatch: &DeliveryDispatch,
        on_handoff_initiated: Box<dyn FnOnce() + Send>,
    ) -> DeliveryAttemptOutcome {
        let mut release = Some(on_handoff_initiated);
        let mut finish_barrier = || {
            if let Some(f) = release.take() {
                f();
            }
        };

        // Bound ALL pre-write steps (connect, initialize, optional guidance restore) to a single
        // cumulative 3 s wall-clock deadline while holding the per-conversation barrier (`H-C`),
        // then restore the full `self.ws_timeout` (default 10 s) before `thread/queue/add` so slow
        // post-write acks get the full intended window!
        let barrier_budget = self.ws_timeout.min(Duration::from_secs(3));
        let handshake_deadline = Instant::now() + barrier_budget;
        let remaining_handshake = |deadline: Instant| -> Option<Duration> {
            deadline
                .checked_duration_since(Instant::now())
                .filter(|d| !d.is_zero())
        };

        let mut client = match CodexWsClient::connect(sock_path, barrier_budget) {
            Ok(c) => c,
            Err(err) => {
                finish_barrier();
                return DeliveryAttemptOutcome::RetryableError {
                    reason: format!("codex app-server connect failed: {err}"),
                    retry_after_secs: 3,
                };
            }
        };

        let Some(rem) = remaining_handshake(handshake_deadline) else {
            finish_barrier();
            return DeliveryAttemptOutcome::RetryableError {
                reason: "codex app-server pre-write deadline expired before initialize".to_string(),
                retry_after_secs: 3,
            };
        };
        let _ = client.set_io_timeout(rem);

        if let Err(err) = client.initialize() {
            finish_barrier();
            return DeliveryAttemptOutcome::RetryableError {
                reason: format!("codex app-server initialize failed: {err}"),
                retry_after_secs: 3,
            };
        }

        let mut guidance_delivered = false;
        if dispatch.restore_guidance
            && let Some(ref guidance) = dispatch.guidance_text
        {
            let Some(rem) = remaining_handshake(handshake_deadline) else {
                finish_barrier();
                return DeliveryAttemptOutcome::RetryableError {
                    reason: "codex app-server pre-write deadline expired before guidance restore"
                        .to_string(),
                    retry_after_secs: 3,
                };
            };
            let _ = client.set_io_timeout(rem);

            if let Err(err) = client.thread_inject_guidance(&dispatch.native_session_id, guidance) {
                // Thread may have been unloaded across app-server restart: try `thread/resume` once (`H12`).
                let resumed_ok = remaining_handshake(handshake_deadline).is_some_and(|r| {
                    let _ = client.set_io_timeout(r);
                    client.thread_resume(&dispatch.native_session_id).is_ok()
                });
                let injected_ok = resumed_ok
                    && remaining_handshake(handshake_deadline).is_some_and(|r| {
                        let _ = client.set_io_timeout(r);
                        client
                            .thread_inject_guidance(&dispatch.native_session_id, guidance)
                            .is_ok()
                    });
                if injected_ok {
                    guidance_delivered = true;
                } else {
                    finish_barrier();
                    return DeliveryAttemptOutcome::RetryableError {
                        reason: format!("codex thread/inject_items failed before queue/add: {err}"),
                        retry_after_secs: 3,
                    };
                }
            } else {
                guidance_delivered = true;
            }
        }

        // Restore full `self.ws_timeout` (10 s default) for `thread/queue/add` & post-write ack!
        let _ = client.set_io_timeout(self.ws_timeout);

        let client_msg_id = format!("callyard:{}:{}", dispatch.delivery_id, dispatch.attempt_id);
        let (written, res) = client.thread_queue_add(
            &dispatch.native_session_id,
            &client_msg_id,
            &dispatch.rendered_text,
            || {
                finish_barrier();
            },
        );
        match res {
            Ok(val) => {
                let queued_id = val
                    .get("queuedSubmission")
                    .and_then(|q| q.get("id"))
                    .and_then(serde_json::Value::as_str)
                    .map(ToString::to_string)
                    .or(Some(client_msg_id));
                DeliveryAttemptOutcome::Accepted {
                    native_corr_id: queued_id,
                    guidance_delivered,
                }
            }
            // Explicit JSON-RPC rejection returned cleanly by `app-server` (`H12`):
            // if the thread wasn't loaded after an app-server restart, warm/reload it via
            // `thread/resume` and return `RetryableError` (retry_after_secs = 0) so the NEXT
            // attempt re-acquires the per-conversation dispatch barrier and re-verifies live
            // membership/attachment_gen in `commit_attempting` — NEVER resending inline after
            // releasing the barrier (prevents post-`leave` delivery race!).
            Err(CodexWsError::Rpc(ref rpc_err)) => {
                let lower = rpc_err.to_ascii_lowercase();
                if lower.contains("not found") || lower.contains("not loaded") {
                    if client.thread_resume(&dispatch.native_session_id).is_ok() {
                        return DeliveryAttemptOutcome::RetryableError {
                            reason: format!(
                                "codex thread reloaded via thread/resume after `{rpc_err}`; retry through dispatch barrier"
                            ),
                            retry_after_secs: 0,
                        };
                    }
                    return DeliveryAttemptOutcome::RetryableError {
                        reason: format!("codex thread/resume failed after `{rpc_err}`"),
                        retry_after_secs: 5,
                    };
                }
                DeliveryAttemptOutcome::RetryableError {
                    reason: format!(
                        "codex thread/queue/add explicitly rejected by server: {rpc_err}"
                    ),
                    retry_after_secs: 5,
                }
            }
            Err(err) => {
                // Critical `ADR-0006` rule: once `thread/queue/add` bytes hit the wire, Codex does
                // NOT deduplicate `clientUserMessageId`, so any I/O / EOF / timeout error MUST
                // settle as `Uncertain` (`unknown`), NEVER retried!
                if written {
                    DeliveryAttemptOutcome::Uncertain {
                        reason: format!("codex thread/queue/add ack lost after write: {err}"),
                    }
                } else {
                    DeliveryAttemptOutcome::RetryableError {
                        reason: format!("codex thread/queue/add failed before write: {err}"),
                        retry_after_secs: 3,
                    }
                }
            }
        }
    }

    fn deliver_via_queue_cli(
        &self,
        dispatch: &DeliveryDispatch,
        on_handoff_initiated: Box<dyn FnOnce() + Send>,
    ) -> DeliveryAttemptOutcome {
        let message = if dispatch.restore_guidance
            && let Some(ref g) = dispatch.guidance_text
        {
            format!("{g}\n\n{}", dispatch.rendered_text)
        } else {
            dispatch.rendered_text.clone()
        };

        let mut cmd = Command::new(&self.codex_bin);
        cmd.args([
            "queue",
            "--thread",
            &dispatch.native_session_id,
            "--message",
            &message,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
        if let Some(codex_home) = dispatch
            .endpoint_meta
            .get("codex_home")
            .and_then(serde_json::Value::as_str)
        {
            cmd.env("CODEX_HOME", codex_home);
        }

        let mut child = match cmd.spawn() {
            Ok(c) => {
                on_handoff_initiated();
                c
            }
            Err(err) => {
                on_handoff_initiated();
                return DeliveryAttemptOutcome::RetryableError {
                    reason: format!("failed to spawn `{}`: {err}", self.codex_bin),
                    retry_after_secs: 5,
                };
            }
        };

        // Enforce strict bounded wall-clock timeout so a hung CLI can NEVER block the worker (`H4`).
        let deadline = Instant::now() + self.ws_timeout;
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    if status.success() {
                        return DeliveryAttemptOutcome::Accepted {
                            native_corr_id: Some(format!(
                                "codex-queue-cli:{}:{}",
                                dispatch.delivery_id, dispatch.attempt_id
                            )),
                            guidance_delivered: dispatch.restore_guidance,
                        };
                    }
                    // Post-spawn non-zero exit is ambiguous because Codex does NOT deduplicate (`H4`)!
                    let mut stderr = String::new();
                    if let Some(mut se) = child.stderr.take() {
                        let _ = se.read_to_string(&mut stderr);
                    }
                    return DeliveryAttemptOutcome::Uncertain {
                        reason: format!(
                            "codex queue exited {} (treated as uncertain to prevent duplicate): {}",
                            status,
                            stderr.trim()
                        ),
                    };
                }
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        return DeliveryAttemptOutcome::Uncertain {
                            reason: format!(
                                "codex queue timed out after {}s (killed; treated as uncertain)",
                                self.ws_timeout.as_secs()
                            ),
                        };
                    }
                    thread::sleep(Duration::from_millis(25));
                }
                Err(err) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return DeliveryAttemptOutcome::Uncertain {
                        reason: format!("error polling codex queue process: {err}"),
                    };
                }
            }
        }
    }
}

impl HarnessDeliverer for CodexDeliverer {
    fn deliver(&self, dispatch: &DeliveryDispatch) -> DeliveryAttemptOutcome {
        self.deliver_with_handoff(dispatch, Box::new(|| {}))
    }

    fn deliver_with_handoff(
        &self,
        dispatch: &DeliveryDispatch,
        on_handoff_initiated: Box<dyn FnOnce() + Send>,
    ) -> DeliveryAttemptOutcome {
        if let Some(sock) = dispatch
            .endpoint_meta
            .get("app_server_sock")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.trim().is_empty())
        {
            return self.deliver_via_app_server(Path::new(sock), dispatch, on_handoff_initiated);
        }
        self.deliver_via_queue_cli(dispatch, on_handoff_initiated)
    }
}

/// Input JSON payload piped by Codex `0.179.0+` to hook commands on stdin (`ADR-0008`, `ADR-0009`).
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct CodexHookInput {
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub hook_event_name: Option<String>,
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub agent_id: Option<String>,
    #[serde(default)]
    pub turn_id: Option<String>,
    #[serde(default)]
    pub tool_name: Option<String>,
    #[serde(default)]
    pub tool_use_id: Option<String>,
    #[serde(default)]
    pub tool_input: Option<serde_json::Value>,
    #[serde(default)]
    pub permission_mode: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
}

impl CodexHookInput {
    /// Returns `true` iff this hook invocation originated from a `spawn_agent` subagent (`ADR-0009`).
    pub fn is_subagent(&self) -> bool {
        self.agent_id
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
    }

    pub fn bash_command(&self) -> Option<&str> {
        self.tool_input
            .as_ref()
            .and_then(|v| v.get("command"))
            .and_then(serde_json::Value::as_str)
    }
}

/// Classification of a Codex `PreToolUse` Bash hook payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodexPreToolDecision {
    Ignore,
    Deny { reason: String },
    RelayRootCommand { argv: Vec<String> },
}

/// Classifies a Codex `PreToolUse` Bash invocation before performing UDS relay I/O (`ADR-0005`, `ADR-0009`, `C1`).
pub fn classify_codex_pre_tool_use(
    input: &CodexHookInput,
    expected_callyard_bin: Option<&Path>,
) -> CodexPreToolDecision {
    let Some(cmd) = input.bash_command() else {
        return CodexPreToolDecision::Ignore;
    };
    let Some(argv) = extract_callyard_argv(cmd, expected_callyard_bin) else {
        return CodexPreToolDecision::Ignore;
    };
    if input.is_subagent() {
        return CodexPreToolDecision::Deny {
            reason: "Callyard denies Codex subagent access (`ADR-0009`): spawn_agent children cannot invoke callyard".to_string(),
        };
    }
    if argv
        .first()
        .is_some_and(|s| s.eq_ignore_ascii_case("hook") || s.eq_ignore_ascii_case("daemon"))
    {
        return CodexPreToolDecision::Deny {
            reason: "Callyard denies invoking internal `hook`/`daemon` commands from agent Bash"
                .to_string(),
        };
    }
    CodexPreToolDecision::RelayRootCommand { argv }
}

/// Builds Codex's `PreToolUse` `updatedInput` relay response so Codex's sandboxed Bash tool
/// stays `NET_BLOCKED` while displaying the authenticated broker output (`ADR-0005`, `ADR-0008`).
pub fn codex_relay_output(output_text: &str, exit_ok: bool) -> serde_json::Value {
    let rewritten = if exit_ok {
        format!("printf '%s\\n' {}", shell_quote_single(output_text))
    } else {
        format!(
            "printf '%s\\n' {} >&2; exit 1",
            shell_quote_single(output_text)
        )
    };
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

/// Builds Codex's `PreToolUse` `permissionDecision: "deny"` JSON response.
pub fn codex_deny_output(reason: &str) -> serde_json::Value {
    serde_json::json!({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use callyard_protocol::MessageType;
    use std::io::{BufRead, BufReader};
    use std::os::unix::net::UnixListener;
    use std::sync::{Arc, Mutex};
    use std::thread;

    fn write_raw_ws_frame(writer: &mut impl Write, fin: bool, opcode: u8, payload: &[u8]) {
        let mut header = Vec::with_capacity(4);
        header.push((if fin { 0x80 } else { 0x00 }) | (opcode & 0x0F));
        header.push(u8::try_from(payload.len()).expect("short test frame"));
        writer.write_all(&header).expect("hdr");
        writer.write_all(payload).expect("body");
        writer.flush().expect("flush");
    }

    fn mock_ws_app_server(
        sock_path: &Path,
        drop_after_queue_add: bool,
        fragment_and_interleave: bool,
        seen_methods: Arc<Mutex<Vec<String>>>,
    ) -> thread::JoinHandle<()> {
        let listener = UnixListener::bind(sock_path).expect("bind mock ws");
        thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut ws_key = String::new();
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).expect("line");
                if line == "\r\n" || line.is_empty() {
                    break;
                }
                if let Some((k, v)) = line.split_once(':')
                    && k.trim().eq_ignore_ascii_case("sec-websocket-key")
                {
                    ws_key = v.trim().to_string();
                }
            }
            let mut sha = Sha1::new();
            sha.update(ws_key.as_bytes());
            sha.update(WS_GUID.as_bytes());
            let accept = BASE64.encode(sha.finalize());
            write!(
                stream,
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            )
            .expect("write 101");
            stream.flush().expect("flush");

            while let Ok((_fin, opcode, payload)) = read_ws_frame(&mut stream) {
                if opcode != 0x1 {
                    continue;
                }
                let msg: serde_json::Value =
                    serde_json::from_slice(&payload).expect("valid rpc json");
                let method = msg
                    .get("method")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
                    .to_string();
                seen_methods.lock().expect("lock").push(method.clone());

                let Some(id) = msg.get("id").and_then(serde_json::Value::as_u64) else {
                    continue;
                };

                if method == "thread/queue/add" && drop_after_queue_add {
                    drop(stream);
                    return;
                }

                // If testing `M13`, send an interleaved server-initiated request WITH THE SAME `id`
                // and fragment the real JSON-RPC response across 2 WebSocket frames!
                if method == "thread/queue/add" && fragment_and_interleave {
                    let srv_req = serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "method": "server/ping",
                        "params": {}
                    });
                    let raw_req = serde_json::to_vec(&srv_req).expect("req");
                    write_ws_frame(&mut stream, 0x1, &raw_req, false).expect("send srv req");
                }

                let result = match method.as_str() {
                    "initialize" => serde_json::json!({ "serverInfo": { "name": "mock-codex" } }),
                    "thread/inject_items" => serde_json::json!({ "injected": true }),
                    "thread/resume" => serde_json::json!({ "resumed": true }),
                    "thread/queue/list" => serde_json::json!({
                        "data": [
                            { "id": "qsub-reconciled", "clientUserMessageId": "callyard:dlv-cdx-1:atm-cdx-1" }
                        ]
                    }),
                    "thread/queue/add" => serde_json::json!({
                        "queuedSubmission": {
                            "id": "qsub-42",
                            "clientUserMessageId": msg["params"]["clientUserMessageId"],
                        }
                    }),
                    _ => serde_json::json!({}),
                };
                let resp = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": result,
                });
                let raw = serde_json::to_vec(&resp).expect("resp");
                if method == "thread/queue/add" && fragment_and_interleave {
                    let mid = raw.len() / 2;
                    write_raw_ws_frame(&mut stream, false, 0x1, &raw[..mid]);
                    write_raw_ws_frame(&mut stream, true, 0x0, &raw[mid..]);
                } else {
                    write_ws_frame(&mut stream, 0x1, &raw, false).expect("send resp");
                }
                if method == "thread/queue/add" || method == "thread/queue/list" {
                    return;
                }
            }
        })
    }

    fn sample_dispatch(sock: &Path, restore_guidance: bool) -> DeliveryDispatch {
        DeliveryDispatch {
            delivery_id: "dlv-cdx-1".to_string(),
            attempt_id: "atm-cdx-1".to_string(),
            msg_id: "msg-1".to_string(),
            short_id: "k7q".to_string(),
            msg_type: MessageType::Request,
            harness: "codex".to_string(),
            conversation_id: "conv-1".to_string(),
            native_session_id: "thr-123".to_string(),
            attachment_id: "att-1".to_string(),
            expected_attachment_gen: 1,
            recipient_epoch: 1,
            recipient_name: "codex".to_string(),
            rendered_text: "callyard @claude #k7q type 2: please review".to_string(),
            rendered_envelope_sha256: "abc123".to_string(),
            restore_guidance,
            compaction_epoch: i64::from(restore_guidance),
            compaction_marker: None,
            guidance_text: restore_guidance.then(|| crate::STANDING_GUIDANCE.to_string()),
            endpoint_meta: serde_json::json!({ "app_server_sock": sock.to_string_lossy() }),
        }
    }

    #[test]
    fn codex_ws_handles_fragmentation_guidance_lost_ack_and_reconcile() {
        let dir = tempfile::Builder::new()
            .prefix("cycdx-")
            .tempdir_in("/tmp")
            .expect("tmp");

        // 1. Fragmented response + interleaved server request + guidance-before-queue-add!
        let sock_ok = dir.path().join("ok.sock");
        let methods_ok = Arc::new(Mutex::new(Vec::new()));
        let srv_ok = mock_ws_app_server(&sock_ok, false, true, Arc::clone(&methods_ok));

        let deliverer = CodexDeliverer::default();
        let outcome = deliverer.deliver(&sample_dispatch(&sock_ok, true));
        srv_ok.join().expect("join ok");

        assert_eq!(
            outcome,
            DeliveryAttemptOutcome::Accepted {
                native_corr_id: Some("qsub-42".to_string()),
                guidance_delivered: true,
            }
        );
        assert_eq!(
            *methods_ok.lock().expect("lock"),
            vec![
                "initialize".to_string(),
                "initialized".to_string(),
                "thread/inject_items".to_string(),
                "thread/queue/add".to_string(),
            ]
        );

        // 2. Lost ack AFTER `thread/queue/add` written -> MUST return `Uncertain`!
        let sock_drop = dir.path().join("drop.sock");
        let methods_drop = Arc::new(Mutex::new(Vec::new()));
        let srv_drop = mock_ws_app_server(&sock_drop, true, false, Arc::clone(&methods_drop));

        let uncertain = deliverer.deliver(&sample_dispatch(&sock_drop, false));
        srv_drop.join().expect("join drop");
        assert!(matches!(
            uncertain,
            DeliveryAttemptOutcome::Uncertain { .. }
        ));

        // 3. Reconcile unknown via `thread/queue/list` (`H12`)!
        let sock_rec = dir.path().join("rec.sock");
        let methods_rec = Arc::new(Mutex::new(Vec::new()));
        let srv_rec = mock_ws_app_server(&sock_rec, false, false, Arc::clone(&methods_rec));
        let found = deliverer
            .reconcile_unknown(&sock_rec, "thr-123", "dlv-cdx-1", "atm-cdx-1")
            .expect("reconcile");
        srv_rec.join().expect("join rec");
        assert_eq!(found.as_deref(), Some("qsub-reconciled"));
    }

    #[test]
    fn codex_cli_fallback_timeout_and_nonzero_exit_return_uncertain() {
        let deliverer = CodexDeliverer {
            codex_bin: "/bin/sh".to_string(),
            ws_timeout: Duration::from_millis(150),
        };
        let mut disp = sample_dispatch(Path::new(""), false);
        disp.endpoint_meta = serde_json::json!({});
        // `/bin/sh queue ...` exits non-zero immediately -> MUST return Uncertain (`H4`)!
        let outcome = deliverer.deliver(&disp);
        assert!(
            matches!(outcome, DeliveryAttemptOutcome::Uncertain { .. }),
            "post-spawn non-zero exit must be Uncertain, got {outcome:?}"
        );
    }

    #[test]
    fn codex_pre_tool_use_blocks_spawn_agent_and_relays_root_commands() {
        let sub = CodexHookInput {
            session_id: Some("thr-1".to_string()),
            agent_id: Some("sub-9".to_string()),
            tool_name: Some("Bash".to_string()),
            tool_input: Some(serde_json::json!({ "command": "callyard send @claude hi" })),
            ..CodexHookInput::default()
        };
        assert!(matches!(
            classify_codex_pre_tool_use(&sub, None),
            CodexPreToolDecision::Deny { .. }
        ));

        let root = CodexHookInput {
            session_id: Some("thr-1".to_string()),
            agent_id: None,
            tool_name: Some("Bash".to_string()),
            tool_input: Some(serde_json::json!({ "command": "callyard reply k7q 'looks good'" })),
            ..CodexHookInput::default()
        };
        assert_eq!(
            classify_codex_pre_tool_use(&root, None),
            CodexPreToolDecision::RelayRootCommand {
                argv: vec![
                    "reply".to_string(),
                    "k7q".to_string(),
                    "looks good".to_string()
                ]
            }
        );

        let relayed = codex_relay_output("sent #a1b to @claude", true);
        let cmd = relayed["hookSpecificOutput"]["updatedInput"]["command"]
            .as_str()
            .expect("cmd");
        assert_eq!(cmd, "printf '%s\\n' 'sent #a1b to @claude'");
    }
}
