//! Local HTTP/1.1-over-UDS server (`plugin.sock`) for Claude Code's `in-session-plugin`
//! (`ADR-0006`, `ADR-0009`).
//!
//! - Zero TCP listening ports (serves strictly over an `0600` Unix socket in the `0700` runtime dir,
//!   and is NEVER listed in Claude's `sandbox.network.allowUnixSockets` per `C3`).
//! - Authenticates `/hello` against `LOCAL_PEERCRED` + `LOCAL_PEERPID` + verified `claude` binary
//!   (rejecting subagents and refusing unauthorized live-PID takeover per `C2`).
//! - Authenticates EVERY session endpoint (`/events`, `/ack`, `/cmd`, `/guidance-check`,
//!   `/guidance-ack`) strictly against `plugin_cap_hash` + `peer.pid == att.root_pid` + verified
//!   `claude` executable (`C3`).
//! - Fast-fails disconnected attachments in `< 1 ms` (`H3`), marks `wire_sent` on first byte written
//!   (`M5`), never auto-retries non-pre-enqueue errors after `wire_sent` (`H2`), verifies delivery
//!   ownership on `/ack` (`M18`), and resolves late `/ack`s (`Unknown -> Accepted`, `H12`).

use std::collections::{HashMap, VecDeque};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use callyard_harnesses::{DeliveryAttemptOutcome, DeliveryDispatch, HarnessDeliverer};
use callyard_protocol::{
    CONTINUATION_PREFIX, DeliveryStatus, MAX_FRAME_BYTES, PluginAckRequest, PluginCmdRequest,
    PluginCmdResponse, PluginHelloRequest, PluginHelloResponse, PluginOutboundEvent, RpcMethod,
    RpcResult, indent_continuation_lines, parse_short_id, sanitize_inline_text,
};
use callyard_store::RegisterSessionParams;

use crate::broker::Broker;
use crate::sys::{PeerCreds, peer_credentials};

/// Default timeout waiting for Claude plugin `/ack` after enqueuing an event.
pub const DEFAULT_PLUGIN_ACK_TIMEOUT: Duration = Duration::from_secs(20);

/// Atomic lifecycle states for a queued plugin event (`Medium 8`):
/// - `EVENT_PENDING` (0): queued in deque, zero bytes written.
/// - `EVENT_SENDING` (1): claimed by `handle_events_stream` for writing.
/// - `EVENT_CANCELLED` (2): cancelled by worker timeout (never written, or never re-enqueued after `Unknown`).
/// - `EVENT_SENT` (3): written & flushed to socket cleanly.
const EVENT_PENDING: u8 = 0;
const EVENT_SENDING: u8 = 1;
const EVENT_CANCELLED: u8 = 2;
const EVENT_SENT: u8 = 3;

#[derive(Debug, Clone)]
struct QueuedEvent {
    event: PluginOutboundEvent,
    wire_sent: Arc<AtomicBool>,
    state: Arc<AtomicU8>,
}

struct AttachmentQueue {
    queue: Mutex<VecDeque<QueuedEvent>>,
    notify: Condvar,
    connected_streams: AtomicUsize,
}

impl AttachmentQueue {
    fn new() -> Self {
        Self {
            queue: Mutex::new(VecDeque::new()),
            notify: Condvar::new(),
            connected_streams: AtomicUsize::new(0),
        }
    }
}

struct ConnectedStreamGuard {
    queue: Arc<AttachmentQueue>,
}

impl ConnectedStreamGuard {
    fn enter(queue: Arc<AttachmentQueue>) -> Self {
        queue.connected_streams.fetch_add(1, Ordering::SeqCst);
        Self { queue }
    }
}

impl Drop for ConnectedStreamGuard {
    fn drop(&mut self) {
        self.queue.connected_streams.fetch_sub(1, Ordering::SeqCst);
    }
}

type AckWaiter = Arc<(Mutex<Option<PluginAckRequest>>, Condvar)>;

/// Shared in-memory hub bridging `DeliveryWorker` -> Claude `in-session-plugin` HTTP-over-UDS streams.
pub struct PluginHub {
    queues: Mutex<HashMap<String, Arc<AttachmentQueue>>>,
    ack_waiters: Mutex<HashMap<(String, String), AckWaiter>>,
    ack_timeout: Duration,
    shutdown: AtomicBool,
}

impl Default for PluginHub {
    fn default() -> Self {
        Self::new(DEFAULT_PLUGIN_ACK_TIMEOUT)
    }
}

impl PluginHub {
    pub fn new(ack_timeout: Duration) -> Self {
        Self {
            queues: Mutex::new(HashMap::new()),
            ack_waiters: Mutex::new(HashMap::new()),
            ack_timeout,
            shutdown: AtomicBool::new(false),
        }
    }

    /// Wakes all waiting `/events` streams and `/ack` waiters immediately on daemon shutdown.
    pub fn signal_shutdown(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let queues: Vec<_> = self
            .queues
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .cloned()
            .collect();
        for q in queues {
            q.notify.notify_all();
        }
        let waiters: Vec<_> = self
            .ack_waiters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .cloned()
            .collect();
        for w in waiters {
            w.1.notify_all();
        }
    }

    fn queue_for(&self, attachment_id: &str) -> Arc<AttachmentQueue> {
        let mut map = self
            .queues
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.entry(attachment_id.to_string())
            .or_insert_with(|| Arc::new(AttachmentQueue::new()))
            .clone()
    }

    /// Returns the number of live `/events` streams currently connected for `attachment_id`.
    pub fn connected_stream_count(&self, attachment_id: &str) -> usize {
        let map = self
            .queues
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.get(attachment_id)
            .map_or(0, |q| q.connected_streams.load(Ordering::SeqCst))
    }

    /// Delivers a single [`PluginOutboundEvent`] to an authenticated Claude plugin stream
    /// and waits for its attempt-bound `/ack`, invoking `on_handoff_initiated` once native
    /// handoff initiation completes (`H11`).
    #[allow(clippy::too_many_lines)]
    pub fn submit_and_wait_with_handoff(
        &self,
        attachment_id: &str,
        event: &PluginOutboundEvent,
        on_handoff_initiated: Box<dyn FnOnce() + Send>,
    ) -> DeliveryAttemptOutcome {
        let q = self.queue_for(attachment_id);
        // Fast-fail in < 1 ms if no live `/events` stream is connected for this attachment (`H3`),
        // so one disconnected Claude session can never stall the worker for 20 seconds!
        if q.connected_streams.load(Ordering::SeqCst) == 0 {
            on_handoff_initiated();
            return DeliveryAttemptOutcome::RetryableError {
                reason: "claude plugin /events stream not connected".to_string(),
                retry_after_secs: 2,
            };
        }

        let key = (event.delivery_id.clone(), event.attempt_id.clone());
        let waiter: AckWaiter = Arc::new((Mutex::new(None), Condvar::new()));
        {
            let mut waiters = self
                .ack_waiters
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            waiters.insert(key.clone(), Arc::clone(&waiter));
        }

        let wire_sent = Arc::new(AtomicBool::new(false));
        let event_state = Arc::new(AtomicU8::new(EVENT_PENDING));
        {
            let mut deque = q
                .queue
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            deque.push_back(QueuedEvent {
                event: event.clone(),
                wire_sent: Arc::clone(&wire_sent),
                state: Arc::clone(&event_state),
            });
            q.notify.notify_all();
        }
        // Release dispatch barrier now that the event is handed off to the native stream (`H11`).
        on_handoff_initiated();

        let (lock, cv) = &*waiter;
        let deadline = Instant::now() + self.ack_timeout;
        let mut guard = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while guard.is_none() && !self.shutdown.load(Ordering::SeqCst) {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            let slice = remaining.min(Duration::from_millis(250));
            let (g, _) = cv
                .wait_timeout(guard, slice)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard = g;
        }
        // Release `waiter` first so lock ordering matches `record_ack` (`ack_waiters -> waiter`),
        // then remove `&key` from `ack_waiters` BEFORE taking the final ack value. Any `record_ack`
        // that won the race before removal is guaranteed to be seen here; any `record_ack` after
        // removal gets `matched = false` and falls through to the late-`/ack` path (zero lost acks!).
        drop(guard);
        {
            let mut waiters = self
                .ack_waiters
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            waiters.remove(&key);
        }
        let ack = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();

        match ack {
            Some(a) if a.ok => DeliveryAttemptOutcome::Accepted {
                native_corr_id: a.native_corr_id,
                guidance_delivered: a.guidance_included,
            },
            Some(a) => {
                let err = a
                    .error
                    .unwrap_or_else(|| "plugin submit rejected".to_string());
                // Critical `H2` distinction:
                // - ONLY retry if plugin explicitly proved `$.prompt.submit` failed BEFORE enqueue!
                // - Otherwise, if bytes were already flushed on the wire, treat as `Uncertain`!
                if a.submit_rejected_before_enqueue {
                    DeliveryAttemptOutcome::RetryableError {
                        reason: err,
                        retry_after_secs: 5,
                    }
                } else if wire_sent.load(Ordering::SeqCst) {
                    DeliveryAttemptOutcome::Uncertain {
                        reason: format!(
                            "claude plugin reported error without pre-enqueue proof after wire write: {err}"
                        ),
                    }
                } else {
                    DeliveryAttemptOutcome::RetryableError {
                        reason: err,
                        retry_after_secs: 2,
                    }
                }
            }
            None => {
                // Critical `ADR-0004` / `ADR-0006` / `Medium 8` distinction via atomic CAS:
                // - Try transitioning `EVENT_PENDING -> EVENT_CANCELLED`: if this succeeds, we have
                //   a mathematical guarantee that `handle_events_stream` will NEVER write a single byte!
                // - If the stream handler already claimed `EVENT_SENDING`, wait briefly for the write
                //   outcome; if any byte hit the wire (or still sending), settle as `Uncertain`!
                if event_state
                    .compare_exchange(
                        EVENT_PENDING,
                        EVENT_CANCELLED,
                        Ordering::SeqCst,
                        Ordering::SeqCst,
                    )
                    .is_ok()
                {
                    let mut deque = q
                        .queue
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    deque.retain(|item| {
                        !(item.event.delivery_id == event.delivery_id
                            && item.event.attempt_id == event.attempt_id)
                    });
                    DeliveryAttemptOutcome::RetryableError {
                        reason: "claude plugin /events stream disconnected before flush"
                            .to_string(),
                        retry_after_secs: 2,
                    }
                } else {
                    // Stream handler was already `EVENT_SENDING`: wait up to 250ms for `stream.write`
                    // to finish (`EVENT_SENT`) or revert cleanly on 0-byte failure (`EVENT_PENDING`).
                    // Do NOT short-circuit on `wire_sent` (which is set eagerly before `stream.write`).
                    let settle_deadline = Instant::now() + Duration::from_millis(250);
                    while event_state.load(Ordering::SeqCst) == EVENT_SENDING
                        && Instant::now() < settle_deadline
                    {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    if event_state
                        .compare_exchange(
                            EVENT_PENDING,
                            EVENT_CANCELLED,
                            Ordering::SeqCst,
                            Ordering::SeqCst,
                        )
                        .is_ok()
                        && !wire_sent.load(Ordering::SeqCst)
                    {
                        let mut deque = q
                            .queue
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        deque.retain(|item| {
                            !(item.event.delivery_id == event.delivery_id
                                && item.event.attempt_id == event.attempt_id)
                        });
                        DeliveryAttemptOutcome::RetryableError {
                            reason: "claude plugin /events stream failed before first byte"
                                .to_string(),
                            retry_after_secs: 2,
                        }
                    } else {
                        // Prevent a stalled 0-byte write failure from re-enqueueing AFTER we settle
                        // this delivery as `Unknown`!
                        let _ = event_state.compare_exchange(
                            EVENT_SENDING,
                            EVENT_CANCELLED,
                            Ordering::SeqCst,
                            Ordering::SeqCst,
                        );
                        DeliveryAttemptOutcome::Uncertain {
                            reason: "claude plugin ack timed out after event entered wire write"
                                .to_string(),
                        }
                    }
                }
            }
        }
    }

    /// Convenience wrapper without custom handoff callback.
    pub fn submit_and_wait(
        &self,
        attachment_id: &str,
        event: &PluginOutboundEvent,
    ) -> DeliveryAttemptOutcome {
        self.submit_and_wait_with_handoff(attachment_id, event, Box::new(|| {}))
    }

    /// Delivers a `/ack` received over HTTP-over-UDS to the waiting delivery worker.
    ///
    /// Holds `self.ack_waiters` while writing `*guard = Some(ack)` (strict `ack_waiters -> waiter`
    /// lock order matching worker teardown) so an ack can never be lost between waiter lookup and
    /// worker key removal.
    pub fn record_ack(&self, ack: PluginAckRequest) -> bool {
        let key = (ack.delivery_id.clone(), ack.attempt_id.clone());
        let waiters = self
            .ack_waiters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(w) = waiters.get(&key) {
            let (lock, cv) = &**w;
            let mut guard = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *guard = Some(ack);
            cv.notify_all();
            true
        } else {
            false
        }
    }
}

impl HarnessDeliverer for PluginHub {
    fn deliver(&self, dispatch: &DeliveryDispatch) -> DeliveryAttemptOutcome {
        self.deliver_with_handoff(dispatch, Box::new(|| {}))
    }

    fn deliver_with_handoff(
        &self,
        dispatch: &DeliveryDispatch,
        on_handoff_initiated: Box<dyn FnOnce() + Send>,
    ) -> DeliveryAttemptOutcome {
        let text = if dispatch.restore_guidance {
            if let Some(ref g) = dispatch.guidance_text {
                format!("{g}\n\n{}", dispatch.rendered_text)
            } else {
                dispatch.rendered_text.clone()
            }
        } else {
            dispatch.rendered_text.clone()
        };

        let event = PluginOutboundEvent {
            delivery_id: dispatch.delivery_id.clone(),
            attempt_id: dispatch.attempt_id.clone(),
            short_id: dispatch.short_id.clone(),
            text,
            envelope_sha256: dispatch.rendered_envelope_sha256.clone(),
            restore_guidance: dispatch.restore_guidance,
            compaction_epoch: dispatch.compaction_epoch,
        };
        self.submit_and_wait_with_handoff(&dispatch.attachment_id, &event, on_handoff_initiated)
    }
}

/// Handles a single HTTP/1.1 connection accepted on `plugin.sock`.
pub fn handle_plugin_http_connection(
    mut stream: UnixStream,
    broker: &Arc<Broker>,
    hub: &Arc<PluginHub>,
    shutdown: &Arc<AtomicBool>,
) {
    // Explicitly restore blocking mode on accepted socket (macOS inherits listener nonblocking, `M6`).
    let _ = stream.set_nonblocking(false);
    let Ok(peer) = peer_credentials(&stream) else {
        return;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

    let Ok(req) = read_http_request(&mut stream) else {
        let _ = write_json_response(
            &mut stream,
            400,
            "Bad Request",
            &serde_json::json!({"error": "malformed HTTP request"}),
        );
        return;
    };

    let (path, query) = split_path_query(&req.target);
    match (req.method.as_str(), path) {
        ("POST", "/hello") => handle_hello(&mut stream, peer, broker, &req.body),
        ("GET", "/events") => {
            handle_events_stream(stream, peer, broker, hub, &req.headers, &query, shutdown);
        }
        ("POST", "/ack") => handle_ack(&mut stream, peer, broker, hub, &req.headers, &req.body),
        ("POST", "/cmd") => handle_cmd(&mut stream, peer, broker, &req.headers, &req.body),
        ("GET", "/guidance-check") => {
            handle_guidance_check(&mut stream, peer, broker, &req.headers, &query);
        }
        ("POST", "/guidance-ack") => {
            handle_guidance_ack(&mut stream, peer, broker, &req.headers, &req.body);
        }
        _ => {
            let _ = write_json_response(
                &mut stream,
                404,
                "Not Found",
                &serde_json::json!({"error": "unknown endpoint"}),
            );
        }
    }
}

fn handle_hello(stream: &mut UnixStream, peer: PeerCreds, broker: &Arc<Broker>, body: &[u8]) {
    let Ok(hello) = serde_json::from_slice::<PluginHelloRequest>(body) else {
        let _ = write_json_response(
            stream,
            400,
            "Bad Request",
            &serde_json::json!({"error": "invalid /hello JSON body"}),
        );
        return;
    };
    if hello
        .agent_id
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
    {
        let _ = write_json_response(
            stream,
            403,
            "Forbidden",
            &serde_json::json!({"error": "subagents cannot register via /hello (ADR-0009)"}),
        );
        return;
    }
    if hello.sid.trim().is_empty() {
        let _ = write_json_response(
            stream,
            400,
            "Bad Request",
            &serde_json::json!({"error": "sid cannot be empty"}),
        );
        return;
    }

    let reg = broker.register_plugin_session_verified(
        peer,
        &RegisterSessionParams {
            harness: "claude".to_string(),
            profile_ns: "default".to_string(),
            native_session_id: hello.sid,
            root_pid: peer.pid,
            harness_version: hello
                .harness_version
                .unwrap_or_else(|| "unknown".to_string()),
            sandbox_mode: hello.sandbox_mode.unwrap_or_else(|| "default".to_string()),
            permission_mode: hello
                .permission_mode
                .unwrap_or_else(|| "default".to_string()),
            cwd: hello.cwd.unwrap_or_else(|| ".".to_string()),
            git_branch: None,
            model: None,
            endpoint_meta: serde_json::json!({
                "plugin_att": hello.att,
                "transcript_path": hello.transcript_path,
            }),
            start_source: None,
            derived_from_session_id: None,
            now: broker.now_secs(),
        },
    );

    match reg {
        Ok(r) => {
            let resp = PluginHelloResponse {
                ok: true,
                conversation_id: r.conversation_id,
                attachment_id: r.attachment_id,
                attachment_gen: r.attachment_gen,
                hook_token: r.hook_token,
            };
            let _ = write_json_response(stream, 200, "OK", &resp);
        }
        Err(err) => {
            let _ = write_json_response(stream, 403, "Forbidden", &err);
        }
    }
}

#[allow(clippy::too_many_arguments)]
#[allow(clippy::too_many_lines)]
fn handle_events_stream(
    mut stream: UnixStream,
    peer: PeerCreds,
    broker: &Arc<Broker>,
    hub: &Arc<PluginHub>,
    headers: &HashMap<String, String>,
    query: &HashMap<String, String>,
    shutdown: &Arc<AtomicBool>,
) {
    let Some(token) = header_token(headers) else {
        let _ = write_json_response(
            &mut stream,
            401,
            "Unauthorized",
            &serde_json::json!({"error": "missing X-Callyard-Hook-Token"}),
        );
        return;
    };
    let sid = query.get("sid").map_or("", String::as_str);
    let att_id = query.get("att").map_or("", String::as_str);
    let att = match broker.authenticate_plugin_token(peer, sid, att_id, token) {
        Ok(a) => a,
        Err(err) => {
            let _ = write_json_response(&mut stream, 403, "Forbidden", &err);
            return;
        }
    };

    let head = "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n";
    if stream.write_all(head.as_bytes()).is_err() || stream.flush().is_err() {
        return;
    }

    let q = hub.queue_for(&att.attachment_id);
    let _connected_guard = ConnectedStreamGuard::enter(Arc::clone(&q));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    while !shutdown.load(Ordering::SeqCst) {
        let maybe_item = {
            let mut deque = q
                .queue
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if deque.is_empty() {
                let (d, _) = q
                    .notify
                    .wait_timeout(deque, Duration::from_secs(2))
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                deque = d;
            }
            deque.pop_front()
        };

        if let Some(item) = maybe_item {
            // Atomically claim `EVENT_PENDING -> EVENT_SENDING` before writing a single byte (`Medium 8`).
            if item
                .state
                .compare_exchange(
                    EVENT_PENDING,
                    EVENT_SENDING,
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                )
                .is_err()
            {
                // Worker already timed out and cancelled this item before any byte hit the wire.
                continue;
            }
            let Ok(mut line) = serde_json::to_string(&item.event) else {
                item.state.store(EVENT_CANCELLED, Ordering::SeqCst);
                continue;
            };
            line.push('\n');
            // Mark `wire_sent = true` immediately BEFORE invoking `stream.write` so a fast plugin
            // `/ack` rejection can never observe `wire_sent == false` after bytes reach the peer;
            // clear it back to `false` ONLY if the write fails with `written == 0` bytes!
            let bytes = line.as_bytes();
            let mut written = 0usize;
            let mut write_failed = false;
            item.wire_sent.store(true, Ordering::SeqCst);
            while written < bytes.len() {
                match stream.write(&bytes[written..]) {
                    Ok(0) => {
                        write_failed = true;
                        break;
                    }
                    Ok(n) => {
                        written += n;
                    }
                    Err(ref e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(_) => {
                        write_failed = true;
                        break;
                    }
                }
            }
            if !write_failed && stream.flush().is_err() {
                write_failed = true;
            }
            if write_failed {
                if written == 0 {
                    // Zero bytes hit the wire: clear `wire_sent` and revert `EVENT_SENDING -> EVENT_PENDING`
                    // ONLY if the worker has not already timed out and cancelled (`EVENT_CANCELLED`)!
                    item.wire_sent.store(false, Ordering::SeqCst);
                    if item
                        .state
                        .compare_exchange(
                            EVENT_SENDING,
                            EVENT_PENDING,
                            Ordering::SeqCst,
                            Ordering::SeqCst,
                        )
                        .is_ok()
                    {
                        let mut deque = q
                            .queue
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        deque.push_front(item);
                        q.notify.notify_all();
                    }
                }
                return;
            }
            let _ = item.state.compare_exchange(
                EVENT_SENDING,
                EVENT_SENT,
                Ordering::SeqCst,
                Ordering::SeqCst,
            );
        } else {
            // Keepalive newline detects closed peer connections promptly.
            if stream.write_all(b"\n").is_err() || stream.flush().is_err() {
                return;
            }
        }
    }
}

fn handle_ack(
    stream: &mut UnixStream,
    peer: PeerCreds,
    broker: &Arc<Broker>,
    hub: &Arc<PluginHub>,
    headers: &HashMap<String, String>,
    body: &[u8],
) {
    let Some(token) = header_token(headers) else {
        let _ = write_json_response(
            stream,
            401,
            "Unauthorized",
            &serde_json::json!({"error": "missing X-Callyard-Hook-Token"}),
        );
        return;
    };
    let Ok(ack) = serde_json::from_slice::<PluginAckRequest>(body) else {
        let _ = write_json_response(
            stream,
            400,
            "Bad Request",
            &serde_json::json!({"error": "invalid /ack JSON"}),
        );
        return;
    };
    let att = match broker.authenticate_plugin_token(peer, &ack.sid, &ack.att, token) {
        Ok(a) => a,
        Err(err) => {
            let _ = write_json_response(stream, 403, "Forbidden", &err);
            return;
        }
    };

    // Verify the referenced delivery belongs to THIS authenticated attachment's conversation (`M18`).
    let delivery = match broker.store().get_delivery(&ack.delivery_id) {
        Ok(Some(d)) if d.recipient_conv_id == att.conversation_id => d,
        Ok(_) => {
            let _ = write_json_response(
                stream,
                403,
                "Forbidden",
                &serde_json::json!({"error": "delivery does not belong to authenticated attachment"}),
            );
            return;
        }
        Err(err) => {
            let _ = write_json_response(
                stream,
                500,
                "Internal Server Error",
                &serde_json::json!({"error": err.to_string()}),
            );
            return;
        }
    };

    let matched = hub.record_ack(ack.clone());
    let mut resolved_unknown = false;

    // Late `/ack` resolution (`H12`, `Medium 9`): if the worker timed out (either already
    // `Unknown` OR still transitioning `Attempting -> Unknown`), a positive attempt-bound `/ack`
    // transitions cleanly to `Accepted` while preserving `uncertain_attempt_id`!
    if !matched
        && ack.ok
        && matches!(
            delivery.status,
            DeliveryStatus::Unknown | DeliveryStatus::Attempting
        )
        && let Some(ref env_sha) = delivery.rendered_envelope_sha256
    {
        let corr = ack.native_corr_id.as_deref().unwrap_or("claude-late-ack");
        if broker
            .store()
            .observe_delivery_attempt(
                &ack.delivery_id,
                &ack.attempt_id,
                &att.conversation_id,
                delivery.recipient_epoch,
                corr,
                env_sha,
                broker.now_secs(),
            )
            .is_ok()
        {
            resolved_unknown = true;
        }
    }

    let _ = write_json_response(
        stream,
        200,
        "OK",
        &serde_json::json!({
            "ok": true,
            "matched": matched,
            "resolved_unknown": resolved_unknown,
        }),
    );
}

fn handle_cmd(
    stream: &mut UnixStream,
    peer: PeerCreds,
    broker: &Arc<Broker>,
    headers: &HashMap<String, String>,
    body: &[u8],
) {
    let Some(token) = header_token(headers) else {
        let _ = write_json_response(
            stream,
            401,
            "Unauthorized",
            &serde_json::json!({"error": "missing X-Callyard-Hook-Token"}),
        );
        return;
    };
    let Ok(cmd) = serde_json::from_slice::<PluginCmdRequest>(body) else {
        let _ = write_json_response(
            stream,
            400,
            "Bad Request",
            &serde_json::json!({"error": "invalid /cmd JSON"}),
        );
        return;
    };
    let att = match broker.authenticate_plugin_token(peer, &cmd.sid, &cmd.att, token) {
        Ok(a) => a,
        Err(err) => {
            let _ = write_json_response(stream, 403, "Forbidden", &err);
            return;
        }
    };

    let Some(method) = parse_plugin_slash_args(&cmd.args) else {
        let resp = PluginCmdResponse {
            ok: false,
            output: "usage: /callyard joinas [--reclaim] <name> [desc] | leave | rename <name> | describe <desc> | list | find <term> | inbox | show <id> | subscribe <event> | unsubscribe <event> | pause [reason] | resume [--drop-held] [--include-dnd] | brb [reason | --status [id] | --cancel [id]] | focus @member"
                .to_string(),
            error_code: Some(callyard_protocol::ErrorCode::BadRequest),
        };
        let _ = write_json_response(stream, 400, "Bad Request", &resp);
        return;
    };

    // Composer operator elevation ONLY happens via this authenticated `plugin.sock` channel (`C3`).
    let is_composer = cmd.origin_kind == "composer";
    let rpc_resp = broker.handle_plugin_composer_cmd(peer, &att, is_composer, cmd.op_id, &method);
    match rpc_resp.into_result() {
        Ok(res) => {
            let resp = PluginCmdResponse {
                ok: true,
                output: format_plugin_result(&res),
                error_code: None,
            };
            let _ = write_json_response(stream, 200, "OK", &resp);
        }
        Err(err) => {
            let resp = PluginCmdResponse {
                ok: false,
                output: err.message,
                error_code: Some(err.code),
            };
            let _ = write_json_response(stream, 403, "Forbidden", &resp);
        }
    }
}

fn handle_guidance_check(
    stream: &mut UnixStream,
    peer: PeerCreds,
    broker: &Arc<Broker>,
    headers: &HashMap<String, String>,
    query: &HashMap<String, String>,
) {
    let Some(token) = header_token(headers) else {
        let _ = write_json_response(
            stream,
            401,
            "Unauthorized",
            &serde_json::json!({"error": "missing X-Callyard-Hook-Token"}),
        );
        return;
    };
    let sid = query.get("sid").map_or("", String::as_str);
    let att_id = query.get("att").map_or("", String::as_str);
    let att = match broker.authenticate_plugin_token(peer, sid, att_id, token) {
        Ok(a) => a,
        Err(err) => {
            let _ = write_json_response(stream, 403, "Forbidden", &err);
            return;
        }
    };
    match broker.store().check_guidance(&att.conversation_id) {
        Ok((restore, comp, delivered)) => {
            let _ = write_json_response(
                stream,
                200,
                "OK",
                &serde_json::json!({
                    "restore_guidance": restore,
                    "compaction_epoch": comp,
                    "guidance_delivered_epoch": delivered,
                    "guidance_text": restore.then_some(callyard_harnesses::STANDING_GUIDANCE),
                }),
            );
        }
        Err(err) => {
            let _ = write_json_response(
                stream,
                500,
                "Internal Server Error",
                &serde_json::json!({"error": err.to_string()}),
            );
        }
    }
}

fn handle_guidance_ack(
    stream: &mut UnixStream,
    peer: PeerCreds,
    broker: &Arc<Broker>,
    headers: &HashMap<String, String>,
    body: &[u8],
) {
    let Some(token) = header_token(headers) else {
        let _ = write_json_response(
            stream,
            401,
            "Unauthorized",
            &serde_json::json!({"error": "missing X-Callyard-Hook-Token"}),
        );
        return;
    };
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(body) else {
        let _ = write_json_response(
            stream,
            400,
            "Bad Request",
            &serde_json::json!({"error": "invalid JSON"}),
        );
        return;
    };
    let sid = val.get("sid").and_then(|v| v.as_str()).unwrap_or("");
    let att_id = val.get("att").and_then(|v| v.as_str()).unwrap_or("");
    let epoch = val
        .get("epoch")
        .and_then(serde_json::Value::as_i64)
        .unwrap_or(0);
    let att = match broker.authenticate_plugin_token(peer, sid, att_id, token) {
        Ok(a) => a,
        Err(err) => {
            let _ = write_json_response(stream, 403, "Forbidden", &err);
            return;
        }
    };
    match broker.store().ack_guidance(&att.conversation_id, epoch) {
        Ok(delivered) => {
            let _ = write_json_response(
                stream,
                200,
                "OK",
                &serde_json::json!({"ok": true, "guidance_delivered_epoch": delivered}),
            );
        }
        Err(err) => {
            let _ = write_json_response(
                stream,
                500,
                "Internal Server Error",
                &serde_json::json!({"error": err.to_string()}),
            );
        }
    }
}

#[allow(clippy::too_many_lines)]
fn parse_plugin_slash_args(args: &[String]) -> Option<RpcMethod> {
    let sub = args.first()?.to_ascii_lowercase();
    match sub.as_str() {
        "joinas" | "iam" => {
            let mut reclaim = false;
            let mut rest = Vec::new();
            for tok in &args[1..] {
                if tok == "--reclaim" && rest.is_empty() {
                    reclaim = true;
                } else {
                    rest.push(tok.clone());
                }
            }
            let name = rest.first().cloned();
            let desc = if rest.len() > 1 {
                rest[1..].join(" ")
            } else {
                String::new()
            };
            Some(RpcMethod::JoinAs {
                name,
                target_session: None,
                reclaim,
                description: desc,
                confirmation_id: None,
            })
        }
        "leave" | "cya" => Some(RpcMethod::Leave {
            for_member: None,
            confirmation_id: None,
        }),
        "rename" => {
            let new_name = args.get(1)?.clone();
            Some(RpcMethod::Rename {
                new_name,
                for_member: None,
                confirmation_id: None,
            })
        }
        "describe" => {
            if args.len() < 2 {
                return None;
            }
            Some(RpcMethod::Describe {
                description: args[1..].join(" "),
                for_member: None,
                confirmation_id: None,
            })
        }
        "list" | "who" | "ls" => Some(RpcMethod::List),
        "find" | "whois" => {
            let term = args.get(1)?.clone();
            Some(RpcMethod::Find { term })
        }
        "subscribe" | "on" => {
            let event_kind = args.get(1)?.clone();
            Some(RpcMethod::Subscribe {
                event_kind,
                for_member: None,
                confirmation_id: None,
            })
        }
        "unsubscribe" | "off" => {
            let event_kind = args.get(1)?.clone();
            Some(RpcMethod::Unsubscribe {
                event_kind,
                for_member: None,
                confirmation_id: None,
            })
        }
        "pause" => {
            let reason = if args.len() > 1 {
                Some(args[1..].join(" "))
            } else {
                None
            };
            Some(RpcMethod::Pause {
                reason,
                confirmation_id: None,
            })
        }
        "resume" => {
            let mut drop_held = false;
            let mut include_dnd = false;
            for tok in &args[1..] {
                match tok.as_str() {
                    "--drop-held" => drop_held = true,
                    "--include-dnd" => include_dnd = true,
                    _ => return None,
                }
            }
            if include_dnd && !drop_held {
                return None;
            }
            Some(RpcMethod::Resume {
                drop_held,
                include_dnd,
                confirmation_id: None,
            })
        }
        "inbox" => {
            let mut cursor = None;
            let mut idx = 1usize;
            while idx < args.len() {
                if args[idx] == "--cursor" {
                    let val = args.get(idx + 1)?;
                    cursor = Some(val.clone());
                    idx += 2;
                } else {
                    let val = args[idx].strip_prefix("--cursor=")?;
                    cursor = Some(val.to_string());
                    idx += 1;
                }
            }
            Some(RpcMethod::Inbox { cursor })
        }
        "show" => {
            let id = parse_short_id(args.get(1)?).ok()?;
            Some(RpcMethod::Show { short_id: id })
        }
        "brb" | "prepare-restart" => {
            let rest = &args[1..];
            if rest.first().is_some_and(|t| t == "--status") {
                if rest.len() > 2 {
                    return None;
                }
                return Some(RpcMethod::BrbStatus {
                    run_id: rest.get(1).cloned(),
                });
            }
            if rest.first().is_some_and(|t| t == "--cancel") {
                if rest.len() > 2 {
                    return None;
                }
                return Some(RpcMethod::BrbCancel {
                    run_id: rest.get(1).cloned(),
                });
            }
            let mut wait_secs = None;
            let mut then_cmd = None;
            let mut reason_parts = Vec::new();
            let mut idx = 0usize;
            while idx < rest.len() {
                let tok = rest[idx].as_str();
                if tok == "--wait" {
                    let parsed = rest.get(idx + 1)?.parse::<u64>().ok()?;
                    wait_secs = Some(parsed);
                    idx += 2;
                } else if let Some(val) = tok.strip_prefix("--wait=") {
                    let parsed = val.parse::<u64>().ok()?;
                    wait_secs = Some(parsed);
                    idx += 1;
                } else if tok == "--then" {
                    let val = rest.get(idx + 1)?;
                    then_cmd = Some(val.clone());
                    idx += 2;
                } else if let Some(val) = tok.strip_prefix("--then=") {
                    then_cmd = Some(val.to_string());
                    idx += 1;
                } else if tok.starts_with('-') {
                    // Reject unknown flags (e.g. `--proceed`, `--typo`) instead of treating them
                    // as reason text and inadvertently starting a `brb` countdown (`M8`).
                    return None;
                } else {
                    reason_parts.push(tok.to_string());
                    idx += 1;
                }
            }
            Some(RpcMethod::BrbStart {
                reason: reason_parts.join(" "),
                wait_secs,
                then_cmd,
                client_id: None,
                confirmation_id: None,
            })
        }
        "focus" => {
            let member_name = args.get(1)?.clone();
            Some(RpcMethod::FocusMember {
                member_name,
                expected_conversation_id: None,
                expected_membership_epoch: None,
                expected_attachment_gen: None,
            })
        }
        _ => None,
    }
}

#[allow(clippy::too_many_lines)]
fn format_plugin_result(res: &RpcResult) -> String {
    match res {
        RpcResult::Joined {
            name,
            membership_epoch,
            guardrails_mode,
            isolation,
            reclaimed,
            join_event_short_id,
            ..
        } => {
            let verb = if *reclaimed {
                "reclaimed yard membership as"
            } else {
                "joined yard as"
            };
            let badge = guardrails_mode.status_badge().unwrap_or("");
            let ev = join_event_short_id
                .as_deref()
                .map_or(String::new(), |id| format!("; join event #{id}"));
            format!(
                "{verb} @{name} (epoch {membership_epoch}; {}{ev}){}",
                isolation.display_label(),
                if badge.is_empty() {
                    String::new()
                } else {
                    format!(" {badge}")
                }
            )
        }
        RpcResult::Left { name, .. } => format!("left yard (@{name})"),
        RpcResult::Renamed {
            old_name,
            new_name,
            membership_epoch,
            ..
        } => format!("renamed @{old_name} -> @{new_name} (epoch {membership_epoch})"),
        RpcResult::Described {
            name, description, ..
        } => format!(
            "updated @{name} description: {}",
            sanitize_inline_text(description)
        ),
        RpcResult::Subscribed {
            member_name,
            event_kind,
            already_subscribed,
        } => {
            if *already_subscribed {
                format!("@{member_name} already subscribed to `{event_kind}`")
            } else {
                format!("subscribed @{member_name} to `{event_kind}`")
            }
        }
        RpcResult::Unsubscribed {
            member_name,
            event_kind,
            removed,
        } => {
            if *removed {
                format!("unsubscribed @{member_name} from `{event_kind}`")
            } else {
                format!("@{member_name} was not subscribed to `{event_kind}`")
            }
        }
        RpcResult::Paused {
            reason,
            held_count,
            in_flight_delivery_ids,
            ..
        } => format!(
            "yard paused{} (held={held_count}, in_flight={})",
            reason
                .as_deref()
                .map_or(String::new(), |r| format!(": {}", sanitize_inline_text(r))),
            in_flight_delivery_ids.len()
        ),
        RpcResult::Resumed {
            released_count,
            dropped_count,
            expired_count,
            dnd_preserved_count,
            ..
        } => format!(
            "yard resumed (released={released_count}, dropped={dropped_count}, expired={expired_count}, dnd_preserved={dnd_preserved_count})"
        ),
        RpcResult::MemberList {
            guardrails_mode,
            members,
        } => {
            let mut lines = Vec::new();
            if let Some(badge) = guardrails_mode.status_badge() {
                lines.push(badge.to_string());
            }
            if members.is_empty() {
                lines.push("yard is empty".to_string());
            } else {
                for m in members {
                    let clean_desc: String = sanitize_inline_text(&m.description)
                        .chars()
                        .map(|c| {
                            if c == '\n' || c == '\r' || c == '\t' {
                                ' '
                            } else {
                                c
                            }
                        })
                        .collect();
                    if clean_desc.trim().is_empty() {
                        lines.push(format!("@{} ({}, {})", m.name, m.harness, m.status));
                    } else {
                        lines.push(format!(
                            "@{} ({}, {}) — {}",
                            m.name,
                            m.harness,
                            m.status,
                            clean_desc.trim()
                        ));
                    }
                }
            }
            lines.join("\n")
        }
        RpcResult::ShownMessage {
            short_id,
            sender_name,
            msg_type,
            reply_to_short_id,
            body,
            body_purged,
            ..
        } => {
            // Frame untrusted body with `"  | "` and strip bidi/control chars (`H10`, `Low 1`).
            let mut out = format!("callyard @{sender_name} #{short_id} {msg_type}");
            if let Some(parent) = reply_to_short_id {
                out.push_str(" re:#");
                out.push_str(parent);
            }
            out.push('\n');
            if *body_purged {
                out.push_str("  | <body purged by retention policy>");
            } else {
                let safe = sanitize_inline_text(body.as_deref().unwrap_or(""));
                out.push_str(CONTINUATION_PREFIX);
                out.push_str(&indent_continuation_lines(&safe));
            }
            out
        }
        RpcResult::Inbox {
            member_name,
            items,
            has_more,
            remaining_count,
            next_cursor,
        } => {
            if items.is_empty() {
                format!("inbox (@{member_name}): empty")
            } else {
                let mut lines = vec![format!("inbox (@{member_name}, {} item(s)):", items.len())];
                for item in items {
                    lines.push(format!(
                        "[{}] {}",
                        item.display_status, item.rendered_preview
                    ));
                }
                if *has_more {
                    if let Some(cur) = next_cursor.as_deref() {
                        lines.push(format!(
                            "... {remaining_count} more item(s); run `/callyard inbox --cursor {cur}` to view older mail"
                        ));
                    } else {
                        lines.push(format!("... {remaining_count} more item(s)"));
                    }
                }
                lines.join("\n")
            }
        }
        RpcResult::BrbRun(view) => {
            let mut lines = vec![format!(
                "brb #{} [{}] ({} member(s), all_clear={}, active_for_caller={})",
                view.short_id,
                view.status.as_str(),
                view.members.len(),
                view.all_clear,
                view.active_for_caller
            )];
            for m in &view.members {
                lines.push(format!("  @{}: {}", m.member_name, m.decision.as_str()));
            }
            lines.join("\n")
        }
        RpcResult::BrbCancelled {
            short_id, notified, ..
        } => format!("brb #{short_id} cancelled (notified {notified} member(s))"),
        RpcResult::MemberFocused {
            member_name,
            host_kind,
            outcome,
            detail,
            ..
        } => format!("focus @{member_name} ({host_kind}, {outcome}): {detail}"),
        other => serde_json::to_string(other).unwrap_or_else(|_| "ok".to_string()),
    }
}

struct ParsedHttpRequest {
    method: String,
    target: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

fn read_http_request(stream: &mut UnixStream) -> io::Result<ParsedHttpRequest> {
    let mut reader = BufReader::new(stream);
    let mut req_line = String::new();
    let n = reader.read_line(&mut req_line)?;
    if n == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "empty request",
        ));
    }
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 2 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid HTTP request line",
        ));
    }
    let method = parts[0].to_string();
    let target = parts[1].to_string();

    let mut headers = HashMap::new();
    let mut content_length: usize = 0;
    loop {
        let mut line = String::new();
        let read = reader.read_line(&mut line)?;
        if read == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if key == "content-length" {
                content_length = val.parse().unwrap_or(0);
            }
            headers.insert(key, val);
        }
        if headers.len() > 64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "too many HTTP headers",
            ));
        }
    }

    if content_length > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "HTTP request body exceeds MAX_FRAME_BYTES",
        ));
    }
    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut body)?;
    }

    Ok(ParsedHttpRequest {
        method,
        target,
        headers,
        body,
    })
}

fn header_token(headers: &HashMap<String, String>) -> Option<&str> {
    headers
        .get("x-callyard-hook-token")
        .map(String::as_str)
        .filter(|s| !s.is_empty())
}

fn split_path_query(target: &str) -> (&str, HashMap<String, String>) {
    let Some((path, raw_q)) = target.split_once('?') else {
        return (target, HashMap::new());
    };
    let mut map = HashMap::new();
    for pair in raw_q.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(percent_decode(k), percent_decode(v));
        }
    }
    (path, map)
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        if bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn write_json_response<T: serde::Serialize>(
    stream: &mut UnixStream,
    status: u16,
    reason: &str,
    payload: &T,
) -> io::Result<()> {
    let body = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(&body)?;
    stream.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plugin_brb_parser_rejects_unknown_flags_instead_of_starting_run() {
        assert!(parse_plugin_slash_args(&["brb".into(), "--proceed".into(), "x".into()]).is_none());
        assert!(parse_plugin_slash_args(&["brb".into(), "--bogus".into()]).is_none());
        assert!(
            parse_plugin_slash_args(&["brb".into(), "--wait".into(), "notanumber".into()])
                .is_none()
        );
        assert!(
            parse_plugin_slash_args(&["brb".into(), "--status".into(), "a".into(), "b".into()])
                .is_none()
        );
        assert!(matches!(
            parse_plugin_slash_args(&["brb".into(), "reboot".into(), "--wait=45".into()]),
            Some(RpcMethod::BrbStart {
                reason,
                wait_secs: Some(45),
                ..
            }) if reason == "reboot"
        ));
    }
}
