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
    CONTINUATION_PREFIX, DeliveryStatus, MAX_FRAME_BYTES, MessageType, PluginAckRequest,
    PluginCmdRequest, PluginCmdResponse, PluginHelloRequest, PluginHelloResponse,
    PluginOutboundEvent, RpcMethod, RpcResult, canonical_request_digest, indent_continuation_lines,
    parse_short_id, sanitize_inline_text,
};
use callyard_store::RegisterSessionParams;

use crate::broker::Broker;
use crate::sys::{PeerCreds, find_harness_ancestor_pid, peer_credentials};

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
        harness: &str,
        event: &PluginOutboundEvent,
        on_handoff_initiated: Box<dyn FnOnce() + Send>,
    ) -> DeliveryAttemptOutcome {
        let q = self.queue_for(attachment_id);
        // Fast-fail in < 1 ms if no live `/events` stream is connected for this attachment (`H3`),
        // so one disconnected session can never stall the worker for 20 seconds!
        if q.connected_streams.load(Ordering::SeqCst) == 0 {
            on_handoff_initiated();
            return DeliveryAttemptOutcome::RetryableError {
                reason: format!("{harness} plugin /events stream not connected"),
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
                            "{harness} plugin reported error without pre-enqueue proof after wire write: {err}"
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
                        reason: format!(
                            "{harness} plugin /events stream disconnected before flush"
                        ),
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
                            reason: format!(
                                "{harness} plugin /events stream failed before first byte"
                            ),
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
                            reason: format!(
                                "{harness} plugin ack timed out after event entered wire write"
                            ),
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
        self.submit_and_wait_with_handoff(attachment_id, "plugin", event, Box::new(|| {}))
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
        // Claude's in-session plugin prepends guidance directly in `event.text` (`ADR-0009`).
        // `pi`/`omp` splice guidance cleanly inside `pi.on("context")` and `opencode` prepends
        // `guidance_text` before `ctx.session.synthetic`, so keep `event.text` clean for non-Claude
        // harnesses and pass `guidance_text` explicitly!
        let text = if dispatch.harness == "claude" && dispatch.restore_guidance {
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
            compaction_marker: dispatch.compaction_marker.clone(),
            membership_epoch: dispatch.recipient_epoch,
            guidance_text: dispatch
                .restore_guidance
                .then(|| dispatch.guidance_text.clone())
                .flatten(),
            target_native_session_id: Some(dispatch.native_session_id.clone()),
        };
        self.submit_and_wait_with_handoff(
            &dispatch.attachment_id,
            &dispatch.harness,
            &event,
            on_handoff_initiated,
        )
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
        ("POST", "/authorize-call") => {
            handle_authorize_call(&mut stream, peer, broker, &req.headers, &req.body);
        }
        ("POST", "/record-compaction") => {
            handle_record_compaction(&mut stream, peer, broker, &req.headers, &req.body);
        }
        ("POST", "/observe-prompt") => {
            handle_observe_prompt(&mut stream, peer, broker, &req.headers, &req.body);
        }
        ("POST", "/session-end") => {
            handle_session_end(&mut stream, peer, broker, &req.headers, &req.body);
        }
        ("POST", "/report-state") => {
            handle_report_state(&mut stream, peer, broker, &req.headers, &req.body);
        }
        ("POST", "/observer-end") => {
            handle_observer_end(&mut stream, peer, broker, &req.headers, &req.body);
        }
        ("POST", "/agy-bridge/hello") => {
            handle_agy_bridge_hello(&mut stream, peer, broker, &req.body);
        }
        ("GET", "/agy-bridge/events") => {
            handle_agy_bridge_events(stream, peer, broker, hub, &req.headers, &query, shutdown);
        }
        ("POST", "/agy-bridge/ack") => {
            handle_agy_bridge_ack(&mut stream, peer, broker, hub, &req.headers, &req.body);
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

#[allow(clippy::too_many_lines)]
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

    let harness = hello
        .harness
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("claude")
        .to_ascii_lowercase();

    // For `agy` sidecars (`callyard hook agy sidecar`), require a real live `agy` ancestor PID
    // (`O-H1`): NEVER fall back to `peer.pid` unless the caller itself is a direct `agy` binary!
    let root_pid = if harness == "agy" {
        if let Some(agy_pid) = find_harness_ancestor_pid(peer.pid, "agy") {
            agy_pid
        } else if broker.probe().verify_harness_executable(peer.pid, "agy") {
            peer.pid
        } else {
            0
        }
    } else {
        peer.pid
    };

    let mut meta_obj = match hello.endpoint_meta {
        Some(serde_json::Value::Object(m)) => m,
        _ => serde_json::Map::new(),
    };
    meta_obj.remove("csrf_token");
    meta_obj.remove("ls_address");
    meta_obj.remove("agentapi_bin");
    meta_obj.insert("plugin_att".to_string(), serde_json::json!(hello.att));
    if root_pid > 1
        && let Some(start_ts) = broker.probe().pid_start_time(root_pid)
    {
        meta_obj.insert(
            "root_pid_start_time".to_string(),
            serde_json::json!(start_ts),
        );
    }
    if let Some(tp) = hello.transcript_path.as_ref() {
        meta_obj.insert("transcript_path".to_string(), serde_json::json!(tp));
    }
    if let Some(sf) = hello.session_file.as_ref() {
        meta_obj.insert("session_file".to_string(), serde_json::json!(sf));
    }
    if let Some(psf) = hello.previous_session_file.as_ref() {
        meta_obj.insert("previous_session_file".to_string(), serde_json::json!(psf));
    }
    meta_obj.entry("resume_cmd".to_string()).or_insert_with(|| {
        serde_json::json!(callyard_protocol::format_safe_resume_cmd(
            &harness, &hello.sid
        ))
    });

    let reg = broker.register_plugin_session_verified_with_observer(
        peer,
        &RegisterSessionParams {
            harness,
            profile_ns: "default".to_string(),
            native_session_id: hello.sid,
            root_pid,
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
            endpoint_meta: serde_json::Value::Object(meta_obj),
            start_source: hello.start_source,
            derived_from_session_id: hello.derived_from_session_id,
            now: broker.now_secs(),
        },
    );

    match reg {
        Ok(r) => {
            if let (Some(tgen), Some(tsize)) = (
                hello
                    .transcript_gen
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty()),
                hello.transcript_size,
            ) {
                let _ = broker.store().prune_stale_local_guidance_watermark(
                    &r.conversation_id,
                    tgen,
                    tsize,
                );
            }
            let (_, _, _, membership_epoch, _) = broker
                .store()
                .check_guidance_with_membership(&r.conversation_id)
                .unwrap_or((false, 0, 0, 0, false));
            let resp = PluginHelloResponse {
                ok: true,
                conversation_id: r.conversation_id,
                attachment_id: r.attachment_id,
                attachment_gen: r.attachment_gen,
                hook_token: r.hook_token,
                already_joined_as: r.already_joined_as,
                membership_epoch,
                reclaim_candidate: r.reclaim_candidate,
            };
            let _ = write_json_response(stream, 200, "OK", &resp);
        }
        Err((err, observer)) => {
            if let Some((observer_id, observer_token)) = observer {
                let _ = write_json_response(
                    stream,
                    403,
                    "Forbidden",
                    &serde_json::json!({
                        "code": err.code,
                        "message": err.message,
                        "observer_id": observer_id,
                        "observer_token": observer_token,
                    }),
                );
            } else {
                let _ = write_json_response(stream, 403, "Forbidden", &err);
            }
        }
    }
}

fn handle_observer_end(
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
            &serde_json::json!({"error": "invalid /observer-end JSON"}),
        );
        return;
    };
    let observer_id = val
        .get("observer_id")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    match broker.detach_observer_for_plugin(peer, observer_id, token) {
        Ok(detached) => {
            let _ = write_json_response(
                stream,
                200,
                "OK",
                &serde_json::json!({"ok": true, "detached": detached}),
            );
        }
        Err(err) => {
            let _ = write_json_response(stream, 403, "Forbidden", &err);
        }
    }
}

fn handle_agy_bridge_hello(
    stream: &mut UnixStream,
    peer: PeerCreds,
    broker: &Arc<Broker>,
    body: &[u8],
) {
    let val = serde_json::from_slice::<serde_json::Value>(body).unwrap_or_default();
    let version = val
        .get("harness_version")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("unknown");
    let root_pid = find_harness_ancestor_pid(peer.pid, "agy").unwrap_or(0);
    match broker.register_agy_sidecar_bridge(peer, root_pid, version) {
        Ok((bridge_id, bridge_token)) => {
            let _ = write_json_response(
                stream,
                200,
                "OK",
                &serde_json::json!({
                    "ok": true,
                    "bridge_id": bridge_id,
                    "bridge_token": bridge_token,
                    "root_pid": root_pid,
                }),
            );
        }
        Err(err) => {
            let _ = write_json_response(stream, 403, "Forbidden", &err);
        }
    }
}

#[allow(clippy::too_many_arguments)]
#[allow(clippy::too_many_lines)]
fn handle_agy_bridge_events(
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
    let bridge_id = query.get("bridge_id").map_or("", String::as_str);
    let auth = match broker.authenticate_agy_sidecar_bridge(peer, bridge_id, token) {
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

    let q = hub.queue_for(&auth.bridge_id);
    let _connected_guard = ConnectedStreamGuard::enter(Arc::clone(&q));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    loop {
        if shutdown.load(Ordering::SeqCst) {
            return;
        }
        let next_event = {
            let mut deque = q
                .queue
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if deque.is_empty() {
                let (d, _) = q
                    .notify
                    .wait_timeout(deque, Duration::from_secs(1))
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                deque = d;
            }
            deque.pop_front()
        };
        if let Some(item) = next_event {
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
                continue;
            }
            let Ok(mut line) = serde_json::to_string(&item.event) else {
                item.state.store(EVENT_CANCELLED, Ordering::SeqCst);
                continue;
            };
            line.push('\n');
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
        } else if stream.write_all(b"\n").is_err() || stream.flush().is_err() {
            return;
        }
    }
}

fn handle_agy_bridge_ack(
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
            &serde_json::json!({"error": "invalid /agy-bridge/ack JSON"}),
        );
        return;
    };
    let auth = match broker.authenticate_agy_sidecar_bridge(peer, &ack.att, token) {
        Ok(a) => a,
        Err(err) => {
            let _ = write_json_response(stream, 403, "Forbidden", &err);
            return;
        }
    };
    // Verify the referenced delivery belongs to an `agy` conversation owned by THIS bridge's `root_pid`!
    let delivery = match broker.store().get_delivery(&ack.delivery_id) {
        Ok(Some(d)) => d,
        Ok(None) => {
            let _ = write_json_response(
                stream,
                403,
                "Forbidden",
                &serde_json::json!({"error": "unknown delivery_id"}),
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
    let owned_by_root = broker
        .store()
        .find_active_attachment_by_session_selector(&delivery.recipient_conv_id)
        .ok()
        .flatten()
        .is_some_and(|a| a.harness == "agy" && a.root_pid == auth.root_pid);
    if !owned_by_root {
        let _ = write_json_response(
            stream,
            403,
            "Forbidden",
            &serde_json::json!({"error": "delivery does not belong to agy bridge root_pid"}),
        );
        return;
    }

    let matched = hub.record_ack(ack.clone());
    let mut resolved_unknown = false;
    if !matched
        && ack.ok
        && matches!(
            delivery.status,
            DeliveryStatus::Unknown | DeliveryStatus::Attempting
        )
        && let Some(ref env_sha) = delivery.rendered_envelope_sha256
    {
        let corr = ack.native_corr_id.as_deref().unwrap_or("agy-sc-late-ack");
        if broker
            .store()
            .observe_delivery_attempt(
                &ack.delivery_id,
                &ack.attempt_id,
                &delivery.recipient_conv_id,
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
        &serde_json::json!({"ok": true, "matched": matched, "resolved_unknown": resolved_unknown}),
    );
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
        let corr = ack.native_corr_id.as_deref().unwrap_or("plugin-late-ack");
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
            output: "usage: /callyard joinas [--reclaim] <name> [desc] | leave | rename <name> | describe <desc> | list | find <term> | inbox | show <id> | op <op_id> | subscribe <event> | unsubscribe <event> | pause [reason] | resume [--drop-held] [--include-dnd] | brb [reason | --status [id] | --cancel [id]] | focus @member"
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
    if let (Some(tgen), Some(tsize)) = (
        query
            .get("transcript_gen")
            .map(String::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty()),
        query
            .get("transcript_size")
            .and_then(|s| s.trim().parse::<u64>().ok()),
    ) {
        let _ =
            broker
                .store()
                .prune_stale_local_guidance_watermark(&att.conversation_id, tgen, tsize);
    }
    match broker
        .store()
        .check_guidance_with_marker(&att.conversation_id)
    {
        Ok((restore, comp, delivered, membership_epoch, joined, compaction_marker)) => {
            let _ = write_json_response(
                stream,
                200,
                "OK",
                &serde_json::json!({
                    "restore_guidance": restore,
                    "compaction_epoch": comp,
                    "guidance_delivered_epoch": delivered,
                    "membership_epoch": membership_epoch,
                    "joined": joined,
                    "compaction_marker": compaction_marker,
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

fn parse_optional_non_empty_str<'a>(
    val: &'a serde_json::Value,
    field: &str,
) -> Result<Option<&'a str>, String> {
    match val.get(field) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Err(format!("invalid `{field}`: must be a non-empty string"))
            } else {
                Ok(Some(trimmed))
            }
        }
        Some(_) => Err(format!("invalid `{field}`: must be a non-empty string")),
    }
}

fn parse_optional_positive_u64(
    val: &serde_json::Value,
    field: &str,
) -> Result<Option<u64>, String> {
    match val.get(field) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(v) => match v.as_u64() {
            Some(n) if n > 0 => Ok(Some(n)),
            _ => Err(format!("invalid `{field}`: must be a positive integer")),
        },
    }
}

fn parse_optional_u64(val: &serde_json::Value, field: &str) -> Result<Option<u64>, String> {
    match val.get(field) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(v) => match v.as_u64() {
            Some(n) => Ok(Some(n)),
            _ => Err(format!("invalid `{field}`: must be a non-negative integer")),
        },
    }
}

struct GuidanceAckFields<'a> {
    sid: &'a str,
    att_id: &'a str,
    epoch: i64,
    membership_epoch: i64,
    expected_marker: Option<&'a str>,
    guided_through_offset: Option<u64>,
    transcript_gen: Option<&'a str>,
    transcript_size: Option<u64>,
}

fn parse_guidance_ack_fields(val: &serde_json::Value) -> Result<GuidanceAckFields<'_>, String> {
    let sid = val.get("sid").and_then(|v| v.as_str()).unwrap_or("");
    let att_id = val.get("att").and_then(|v| v.as_str()).unwrap_or("");
    let epoch = match val.get("epoch") {
        None | Some(serde_json::Value::Null) => 0,
        Some(v) => match v.as_i64() {
            Some(e) if e >= 0 => e,
            _ => return Err("invalid `epoch`: must be a non-negative integer".to_string()),
        },
    };
    let membership_epoch = val
        .get("membership_epoch")
        .and_then(serde_json::Value::as_i64)
        .filter(|&m| m > 0)
        .ok_or_else(|| "missing required positive membership_epoch".to_string())?;
    let expected_marker = parse_optional_non_empty_str(val, "compaction_marker")?;
    let guided_through_offset = parse_optional_positive_u64(val, "guided_through_offset")?;
    let transcript_gen = parse_optional_non_empty_str(val, "transcript_gen")?;
    let transcript_size = parse_optional_u64(val, "transcript_size")?;
    if guided_through_offset.is_some() && transcript_gen.is_none() {
        return Err("guided_through_offset requires non-empty transcript_gen".to_string());
    }
    Ok(GuidanceAckFields {
        sid,
        att_id,
        epoch,
        membership_epoch,
        expected_marker,
        guided_through_offset,
        transcript_gen,
        transcript_size,
    })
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
    let fields = match parse_guidance_ack_fields(&val) {
        Ok(f) => f,
        Err(msg) => {
            let _ = write_json_response(
                stream,
                400,
                "Bad Request",
                &serde_json::json!({"error": msg}),
            );
            return;
        }
    };
    let att = match broker.authenticate_plugin_token(peer, fields.sid, fields.att_id, token) {
        Ok(a) => a,
        Err(err) => {
            let _ = write_json_response(stream, 403, "Forbidden", &err);
            return;
        }
    };
    match broker.store().ack_guidance_with_marker_and_size(
        &att.conversation_id,
        fields.membership_epoch,
        fields.epoch,
        fields.expected_marker,
        fields.guided_through_offset,
        fields.transcript_gen,
        fields.transcript_size,
    ) {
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

fn handle_authorize_call(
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
            &serde_json::json!({"error": "invalid /authorize-call JSON"}),
        );
        return;
    };
    let sid = val.get("sid").and_then(|v| v.as_str()).unwrap_or("");
    let att_id = val.get("att").and_then(|v| v.as_str()).unwrap_or("");
    let Some(tool_use_id) = val
        .get("tool_use_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        let _ = write_json_response(
            stream,
            400,
            "Bad Request",
            &serde_json::json!({"error": "missing required non-empty tool_use_id"}),
        );
        return;
    };
    let argv: Vec<String> = val
        .get("argv")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(ToString::to_string))
                .collect()
        })
        .unwrap_or_default();

    let att = match broker.authenticate_plugin_token(peer, sid, att_id, token) {
        Ok(a) => a,
        Err(err) => {
            let _ = write_json_response(stream, 403, "Forbidden", &err);
            return;
        }
    };
    let method = match parse_plugin_agent_argv(&argv) {
        Ok(m) => m,
        Err(msg) => {
            let _ =
                write_json_response(stream, 403, "Forbidden", &serde_json::json!({"error": msg}));
            return;
        }
    };
    let Ok(digest) = canonical_request_digest(&method) else {
        let _ = write_json_response(
            stream,
            500,
            "Internal Server Error",
            &serde_json::json!({"error": "failed to digest RPC method"}),
        );
        return;
    };
    match broker.authorize_call_for_plugin(&att, tool_use_id, &digest) {
        Ok((ticket, expires_at)) => {
            let _ = write_json_response(
                stream,
                200,
                "OK",
                &serde_json::json!({
                    "ok": true,
                    "ticket": ticket,
                    "expires_at": expires_at,
                }),
            );
        }
        Err(err) => {
            let _ = write_json_response(stream, 403, "Forbidden", &err);
        }
    }
}

#[allow(clippy::too_many_lines)]
fn handle_record_compaction(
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
            &serde_json::json!({"error": "invalid /record-compaction JSON"}),
        );
        return;
    };
    let sid = val.get("sid").and_then(|v| v.as_str()).unwrap_or("");
    let att_id = val.get("att").and_then(|v| v.as_str()).unwrap_or("");
    let marker = match parse_optional_non_empty_str(&val, "compaction_marker") {
        Ok(v) => v,
        Err(msg) => {
            let _ = write_json_response(
                stream,
                400,
                "Bad Request",
                &serde_json::json!({"error": msg}),
            );
            return;
        }
    };
    let line_end_offset = match parse_optional_positive_u64(&val, "line_end_offset") {
        Ok(v) => v,
        Err(msg) => {
            let _ = write_json_response(
                stream,
                400,
                "Bad Request",
                &serde_json::json!({"error": msg}),
            );
            return;
        }
    };
    let transcript_gen = match parse_optional_non_empty_str(&val, "transcript_gen") {
        Ok(v) => v,
        Err(msg) => {
            let _ = write_json_response(
                stream,
                400,
                "Bad Request",
                &serde_json::json!({"error": msg}),
            );
            return;
        }
    };
    if line_end_offset.is_some() && transcript_gen.is_none() {
        let _ = write_json_response(
            stream,
            400,
            "Bad Request",
            &serde_json::json!({"error": "line_end_offset requires non-empty transcript_gen"}),
        );
        return;
    }
    let att = match broker.authenticate_plugin_token(peer, sid, att_id, token) {
        Ok(a) => a,
        Err(err) => {
            let _ = write_json_response(stream, 403, "Forbidden", &err);
            return;
        }
    };
    let transcript_size = match parse_optional_positive_u64(&val, "transcript_size") {
        Ok(v) => v,
        Err(msg) => {
            let _ = write_json_response(
                stream,
                400,
                "Bad Request",
                &serde_json::json!({"error": msg}),
            );
            return;
        }
    };
    match broker.record_compaction_for_plugin_with_marker_and_offset(
        &att,
        marker,
        line_end_offset,
        transcript_gen,
        transcript_size,
    ) {
        Ok(outcome) => {
            let _ = write_json_response(
                stream,
                200,
                "OK",
                &serde_json::json!({
                    "ok": true,
                    "compaction_epoch": outcome.compaction_epoch,
                    "guidance_delivered_epoch": outcome.guidance_delivered_epoch,
                    "membership_epoch": outcome.membership_epoch,
                    "recorded": outcome.recorded
                }),
            );
        }
        Err(err) => {
            let _ = write_json_response(stream, 500, "Internal Server Error", &err);
        }
    }
}

fn handle_observe_prompt(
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
            &serde_json::json!({"error": "invalid /observe-prompt JSON"}),
        );
        return;
    };
    let sid = val.get("sid").and_then(|v| v.as_str()).unwrap_or("");
    let att_id = val.get("att").and_then(|v| v.as_str()).unwrap_or("");
    let short_id = val.get("short_id").and_then(|v| v.as_str()).unwrap_or("");
    let envelope_sha256 = val
        .get("envelope_sha256")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let native_corr_id = val
        .get("native_corr_id")
        .and_then(|v| v.as_str())
        .unwrap_or("plugin-observed");
    let att = match broker.authenticate_plugin_token(peer, sid, att_id, token) {
        Ok(a) => a,
        Err(err) => {
            let _ = write_json_response(stream, 403, "Forbidden", &err);
            return;
        }
    };
    match broker.observe_prompt_for_plugin(&att, short_id, envelope_sha256, native_corr_id) {
        Ok(Some(status)) => {
            let _ = write_json_response(
                stream,
                200,
                "OK",
                &serde_json::json!({"ok": true, "matched": true, "status": status}),
            );
        }
        Ok(None) => {
            // Reject unmatched/forged look-alikes with 403 (`ADR-0009`).
            let _ = write_json_response(
                stream,
                403,
                "Forbidden",
                &serde_json::json!({"ok": false, "matched": false, "error": "no matching persisted inbound delivery for envelope digest"}),
            );
        }
        Err(err) => {
            let _ = write_json_response(stream, 400, "Bad Request", &err);
        }
    }
}

fn handle_session_end(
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
            &serde_json::json!({"error": "invalid /session-end JSON"}),
        );
        return;
    };
    let sid = val.get("sid").and_then(|v| v.as_str()).unwrap_or("");
    let att_id = val.get("att").and_then(|v| v.as_str()).unwrap_or("");
    let reason = val
        .get("reason")
        .and_then(|v| v.as_str())
        .unwrap_or("other");
    let att = match broker.authenticate_plugin_token(peer, sid, att_id, token) {
        Ok(a) => a,
        Err(err) => {
            let _ = write_json_response(stream, 403, "Forbidden", &err);
            return;
        }
    };
    match broker.session_end_for_plugin(&att, reason) {
        Ok(out) => {
            let _ = write_json_response(
                stream,
                200,
                "OK",
                &serde_json::json!({
                    "ok": true,
                    "detached_attachments": out.detached_attachments,
                    "clear_lineage_recorded": out.clear_lineage_recorded,
                }),
            );
        }
        Err(err) => {
            let _ = write_json_response(stream, 500, "Internal Server Error", &err);
        }
    }
}

fn handle_report_state(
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
            &serde_json::json!({"error": "invalid /report-state JSON"}),
        );
        return;
    };
    let sid = val.get("sid").and_then(|v| v.as_str()).unwrap_or("");
    let att_id = val.get("att").and_then(|v| v.as_str()).unwrap_or("");
    let state = val.get("state").and_then(|v| v.as_str()).unwrap_or("");
    let tool_use_id = val
        .get("tool_use_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let tool_outcome = val
        .get("tool_outcome")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let att = match broker.authenticate_plugin_token(peer, sid, att_id, token) {
        Ok(a) => a,
        Err(err) => {
            let _ = write_json_response(stream, 403, "Forbidden", &err);
            return;
        }
    };
    match broker.report_state_with_tool_correlation_for_plugin(
        &att,
        state,
        tool_use_id,
        tool_outcome,
    ) {
        Ok(armed) => {
            let _ = write_json_response(
                stream,
                200,
                "OK",
                &serde_json::json!({"ok": true, "armed_owed_reminders": armed}),
            );
        }
        Err(err) => {
            let _ = write_json_response(stream, 400, "Bad Request", &err);
        }
    }
}

/// Parses an agent CLI argument vector (submitted by `pi`/`omp`/`opencode` extensions to
/// `POST /authorize-call`) into the exact same [`RpcMethod`] representation produced by
/// `callyard-cli::parse_agent_cli_to_rpc` so `canonical_request_digest(&method)` matches byte-for-byte!
#[allow(clippy::too_many_lines)]
pub fn parse_plugin_agent_argv(argv: &[String]) -> Result<RpcMethod, String> {
    let Some(first) = argv.first() else {
        return Err("missing callyard subcommand".to_string());
    };
    let sub = first.to_ascii_lowercase();
    let rest = &argv[1..];
    match sub.as_str() {
        "list" | "who" | "ls" => {
            if !rest.is_empty() {
                return Err("`list` takes no arguments".to_string());
            }
            Ok(RpcMethod::List)
        }
        "find" | "whois" => {
            if rest.len() != 1 {
                return Err("`find` requires exactly one search term".to_string());
            }
            Ok(RpcMethod::Find {
                term: rest[0].clone(),
            })
        }
        "inbox" => {
            let mut cursor = None;
            let mut i = 0;
            while i < rest.len() {
                if rest[i] == "--cursor" {
                    let v = rest.get(i + 1).ok_or("missing --cursor value")?;
                    cursor = Some(v.clone());
                    i += 2;
                } else if let Some(v) = rest[i].strip_prefix("--cursor=") {
                    cursor = Some(v.to_string());
                    i += 1;
                } else {
                    return Err(format!("unsupported `inbox` argument `{}`", rest[i]));
                }
            }
            Ok(RpcMethod::Inbox { cursor })
        }
        "show" => {
            if rest.len() != 1 {
                return Err("`show` requires exactly one message ID".to_string());
            }
            let normalized =
                callyard_protocol::parse_short_id(&rest[0]).map_err(|e| e.to_string())?;
            Ok(RpcMethod::Show {
                short_id: normalized,
            })
        }
        "op" => {
            if rest.len() != 1 {
                return Err("`op` requires exactly one operation ID".to_string());
            }
            Ok(RpcMethod::OpLookup {
                op_id: rest[0].clone(),
            })
        }
        "send" | "broadcast" => {
            let is_broadcast = sub == "broadcast";
            let mut explicit_type: Option<u8> = None;
            let mut explicit_kind: Option<u8> = None;
            let mut preview = false;
            let mut expected_digest: Option<String> = None;
            let mut positionals = Vec::new();
            let mut i = 0;
            let mut after_sep = false;
            let parse_kind = |raw: &str| -> Result<u8, String> {
                match raw.to_ascii_lowercase().as_str() {
                    "fyi" => Ok(1),
                    "request" => Ok(2),
                    "reply" => Ok(3),
                    other => Err(format!("invalid --kind value `{other}`")),
                }
            };
            while i < rest.len() {
                let tok = rest[i].as_str();
                if !after_sep && tok == "--" {
                    after_sep = true;
                    i += 1;
                    continue;
                }
                if !after_sep {
                    if tok == "--type" {
                        let v = rest.get(i + 1).ok_or("missing --type value")?;
                        if v == "--" {
                            return Err("missing --type value".to_string());
                        }
                        explicit_type = Some(v.parse::<u8>().map_err(|_| "invalid --type value")?);
                        i += 2;
                        continue;
                    }
                    if let Some(v) = tok.strip_prefix("--type=") {
                        explicit_type = Some(v.parse::<u8>().map_err(|_| "invalid --type value")?);
                        i += 1;
                        continue;
                    }
                    if tok == "--kind" {
                        let v = rest.get(i + 1).ok_or("missing --kind value")?;
                        if v == "--" {
                            return Err("missing --kind value".to_string());
                        }
                        explicit_kind = Some(parse_kind(v)?);
                        i += 2;
                        continue;
                    }
                    if let Some(v) = tok.strip_prefix("--kind=") {
                        explicit_kind = Some(parse_kind(v)?);
                        i += 1;
                        continue;
                    }
                    if tok == "--preview" {
                        preview = true;
                        i += 1;
                        continue;
                    }
                    if tok.starts_with("--preview=") {
                        return Err(format!("malformed boolean flag `{tok}`"));
                    }
                    if tok == "--expected-digest" {
                        let v = rest.get(i + 1).ok_or("missing --expected-digest value")?;
                        if v == "--" {
                            return Err("missing --expected-digest value".to_string());
                        }
                        expected_digest = Some(v.clone());
                        i += 2;
                        continue;
                    }
                    if let Some(v) = tok.strip_prefix("--expected-digest=") {
                        expected_digest = Some(v.to_string());
                        i += 1;
                        continue;
                    }
                }
                // Match CLI `preprocess_freeform_args`: unknown `-...` tokens are treated as
                // freeform body text (e.g., `callyard send @a "- bullet"`, `A-M2`).
                positionals.push(rest[i].clone());
                i += 1;
            }
            if explicit_type.is_some() && explicit_kind.is_some() {
                return Err("cannot specify both `--type` and `--kind`".to_string());
            }
            let msg_type_u8 = explicit_type.or(explicit_kind).unwrap_or(1);
            if preview {
                let recipients = if is_broadcast {
                    vec!["@all".to_string()]
                } else {
                    let rs: Vec<String> = positionals
                        .iter()
                        .take_while(|a| a.starts_with('@'))
                        .cloned()
                        .collect();
                    if rs.is_empty() {
                        return Err(
                            "--preview requires at least one `@recipient` or `@group`".to_string()
                        );
                    }
                    rs
                };
                return Ok(RpcMethod::PreviewRecipients { recipients });
            }
            let ty = MessageType::try_sendable(msg_type_u8).map_err(|e| e.to_string())?;
            let (recipients, body) = if is_broadcast {
                let body = positionals.join(" ");
                if body.trim().is_empty() {
                    return Err("broadcast requires a non-empty message body".to_string());
                }
                (vec!["@all".to_string()], body)
            } else {
                let mut recipients = Vec::new();
                let mut body_start = 0usize;
                for (idx, tok) in positionals.iter().enumerate() {
                    if tok.starts_with('@') && body_start == idx {
                        recipients.push(tok.clone());
                        body_start = idx + 1;
                    } else {
                        break;
                    }
                }
                if recipients.is_empty() {
                    return Err("send requires at least one @recipient".to_string());
                }
                let body = positionals[body_start..].join(" ");
                if body.trim().is_empty() {
                    return Err("send requires a non-empty message body".to_string());
                }
                (recipients, body)
            };
            if let Some(dig) = expected_digest {
                Ok(RpcMethod::SendValidated {
                    msg_type: ty,
                    recipients,
                    body,
                    expected_recipient_digest: Some(dig),
                })
            } else {
                Ok(RpcMethod::Send {
                    msg_type: ty,
                    recipients,
                    body,
                })
            }
        }
        "reply" => {
            let mut note: Option<String> = None;
            let mut positionals = Vec::new();
            let mut i = 0;
            let mut after_sep = false;
            while i < rest.len() {
                let tok = rest[i].as_str();
                if !after_sep && tok == "--" {
                    after_sep = true;
                    i += 1;
                    continue;
                }
                if !after_sep {
                    if tok == "--note" {
                        let v = rest.get(i + 1).ok_or("missing --note value")?;
                        if v == "--" {
                            return Err("missing --note value".to_string());
                        }
                        note = Some(v.clone());
                        i += 2;
                        continue;
                    }
                    if let Some(v) = tok.strip_prefix("--note=") {
                        note = Some(v.to_string());
                        i += 1;
                        continue;
                    }
                }
                // Match CLI `preprocess_freeform_args` (accept leading-hyphen body tokens, `A-M2`).
                positionals.push(rest[i].clone());
                i += 1;
            }
            if positionals.len() < 2 {
                return Err("reply requires `<id>` and a non-empty message body".to_string());
            }
            let target_short_id =
                callyard_protocol::parse_short_id(&positionals[0]).map_err(|e| e.to_string())?;
            let mut extra_recipients = Vec::new();
            let mut body_start = 1usize;
            for (idx, tok) in positionals[1..].iter().enumerate() {
                if tok.starts_with('@') && body_start == idx + 1 {
                    extra_recipients.push(tok.clone());
                    body_start = idx + 2;
                } else {
                    break;
                }
            }
            let body = positionals[body_start..].join(" ");
            if body.trim().is_empty() {
                return Err("reply requires a non-empty message body".to_string());
            }
            Ok(RpcMethod::Reply {
                target_short_id,
                body,
                note,
                extra_recipients,
            })
        }
        "joinas" | "iam" => {
            let mut positionals = Vec::new();
            let mut after_sep = false;
            for tok in rest {
                if !after_sep && tok == "--" {
                    after_sep = true;
                    continue;
                }
                if !after_sep && tok.starts_with('-') {
                    return Err(format!("flag `{tok}` is not allowed on agent `joinas`"));
                }
                positionals.push(tok.clone());
            }
            let name = positionals.first().cloned();
            let description = if positionals.len() > 1 {
                positionals[1..].join(" ")
            } else {
                String::new()
            };
            Ok(RpcMethod::JoinAs {
                name,
                target_session: None,
                reclaim: false,
                description,
                confirmation_id: None,
            })
        }
        "leave" | "cya" => {
            if !rest.is_empty() {
                return Err("flags/arguments are not allowed on agent `leave`".to_string());
            }
            Ok(RpcMethod::Leave {
                for_member: None,
                confirmation_id: None,
            })
        }
        "rename" => {
            if rest.len() != 1 || rest[0].starts_with('-') {
                return Err("agent `rename` requires exactly `<new_name>`".to_string());
            }
            Ok(RpcMethod::Rename {
                new_name: rest[0].clone(),
                for_member: None,
                confirmation_id: None,
            })
        }
        "describe" => {
            let mut parts = Vec::new();
            let mut after_sep = false;
            for tok in rest {
                if !after_sep && tok == "--" {
                    after_sep = true;
                    continue;
                }
                if !after_sep
                    && (tok == "--for"
                        || tok.starts_with("--for=")
                        || tok == "--confirmation-id"
                        || tok.starts_with("--confirmation-id="))
                {
                    return Err(format!("flag `{tok}` is not allowed on agent `describe`"));
                }
                parts.push(tok.clone());
            }
            if parts.is_empty() {
                return Err("`describe` requires description text".to_string());
            }
            Ok(RpcMethod::Describe {
                description: parts.join(" "),
                for_member: None,
                confirmation_id: None,
            })
        }
        "subscribe" | "on" => {
            if rest.len() != 1 || rest[0].starts_with('-') {
                return Err("agent `subscribe` requires `<event>`".to_string());
            }
            Ok(RpcMethod::Subscribe {
                event_kind: rest[0].clone(),
                for_member: None,
                confirmation_id: None,
            })
        }
        "unsubscribe" | "off" => {
            if rest.len() != 1 || rest[0].starts_with('-') {
                return Err("agent `unsubscribe` requires `<event>`".to_string());
            }
            Ok(RpcMethod::Unsubscribe {
                event_kind: rest[0].clone(),
                for_member: None,
                confirmation_id: None,
            })
        }
        "pause" => {
            let mut parts = Vec::new();
            let mut after_sep = false;
            for tok in rest {
                if !after_sep && tok == "--" {
                    after_sep = true;
                    continue;
                }
                if !after_sep
                    && (tok == "--confirmation-id" || tok.starts_with("--confirmation-id="))
                {
                    return Err("flags are not allowed on agent `pause`".to_string());
                }
                parts.push(tok.clone());
            }
            Ok(RpcMethod::Pause {
                reason: (!parts.is_empty()).then(|| parts.join(" ")),
                confirmation_id: None,
            })
        }
        "resume" => {
            let mut drop_held = false;
            let mut include_dnd = false;
            for tok in rest {
                match tok.as_str() {
                    "--drop-held" => drop_held = true,
                    "--include-dnd" => include_dnd = true,
                    other => return Err(format!("unsupported flag `{other}` on agent `resume`")),
                }
            }
            Ok(RpcMethod::Resume {
                drop_held,
                include_dnd,
                confirmation_id: None,
            })
        }
        "brb" | "prepare-restart" => {
            let mut wait: u64 = 120;
            let mut status: Option<String> = None;
            let mut cancel: Option<String> = None;
            let mut reason_parts = Vec::new();
            let mut i = 0;
            while i < rest.len() {
                let tok = rest[i].as_str();
                if tok == "--then"
                    || tok.starts_with("--then=")
                    || tok == "--proceed"
                    || tok.starts_with("--proceed=")
                    || tok == "--confirmation-id"
                    || tok.starts_with("--confirmation-id=")
                {
                    return Err(
                        "flags `--then`, `--proceed`, and `--confirmation-id` are strictly outside-operator-only"
                            .to_string(),
                    );
                } else if tok == "--status" {
                    if let Some(next) = rest.get(i + 1)
                        && !next.starts_with('-')
                    {
                        status = Some(next.clone());
                        i += 2;
                    } else {
                        status = Some("active".to_string());
                        i += 1;
                    }
                } else if let Some(v) = tok.strip_prefix("--status=") {
                    status = Some(v.to_string());
                    i += 1;
                } else if tok == "--cancel" {
                    if let Some(next) = rest.get(i + 1)
                        && !next.starts_with('-')
                    {
                        cancel = Some(next.clone());
                        i += 2;
                    } else {
                        cancel = Some("active".to_string());
                        i += 1;
                    }
                } else if let Some(v) = tok.strip_prefix("--cancel=") {
                    cancel = Some(v.to_string());
                    i += 1;
                } else if tok == "--wait" {
                    let v = rest.get(i + 1).ok_or("missing --wait value")?;
                    wait = v.parse::<u64>().map_err(|_| "invalid --wait value")?;
                    i += 2;
                } else if let Some(v) = tok.strip_prefix("--wait=") {
                    wait = v.parse::<u64>().map_err(|_| "invalid --wait value")?;
                    i += 1;
                } else if tok == "--json" {
                    i += 1;
                } else if tok.starts_with('-') {
                    return Err(format!("unsupported flag `{tok}` on `brb`"));
                } else {
                    reason_parts.push(rest[i].clone());
                    i += 1;
                }
            }
            if let Some(sel) = status {
                let run_id = if sel == "active" {
                    None
                } else {
                    Some(callyard_protocol::parse_short_id(&sel).map_err(|e| e.to_string())?)
                };
                return Ok(RpcMethod::BrbStatus { run_id });
            }
            if let Some(sel) = cancel {
                let run_id = if sel == "active" {
                    None
                } else {
                    Some(callyard_protocol::parse_short_id(&sel).map_err(|e| e.to_string())?)
                };
                return Ok(RpcMethod::BrbCancel { run_id });
            }
            Ok(RpcMethod::BrbStart {
                reason: reason_parts.join(" "),
                wait_secs: Some(wait),
                then_cmd: None,
                client_id: None,
                confirmation_id: None,
            })
        }
        "alert" => {
            let mut urgent = false;
            let mut msg_parts = Vec::new();
            let mut after_sep = false;
            for tok in rest {
                if !after_sep && tok == "--" {
                    after_sep = true;
                    continue;
                }
                if !after_sep {
                    if tok == "--urgent" {
                        urgent = true;
                        continue;
                    }
                    if tok == "--json" {
                        continue;
                    }
                    if tok == "--allow-urgent"
                        || tok.starts_with("--allow-urgent=")
                        || tok == "--deny-urgent"
                        || tok.starts_with("--deny-urgent=")
                        || tok == "--confirmation-id"
                        || tok.starts_with("--confirmation-id=")
                    {
                        return Err(format!("flag `{tok}` is not allowed on agent `alert`"));
                    }
                }
                msg_parts.push(tok.clone());
            }
            if msg_parts
                .first()
                .is_some_and(|w| w == "allow-urgent" || w == "deny-urgent")
            {
                return Err(
                    "urgent alert allowlist management is strictly outside-operator-only"
                        .to_string(),
                );
            }
            Ok(RpcMethod::SendAlert {
                urgent,
                message: msg_parts.join(" "),
            })
        }
        "owed" => {
            let mut include_closed = false;
            for tok in rest {
                match tok.as_str() {
                    "--all" => include_closed = true,
                    "--json" => {}
                    "nag" | "dismiss" | "close" => {
                        return Err(
                            "`owed nag` and `owed dismiss` are operator-only; run `cyrd owed ...` from an outside terminal or use Callyard Companion"
                                .to_string(),
                        );
                    }
                    other => return Err(format!("unsupported flag `{other}` on `owed`")),
                }
            }
            Ok(RpcMethod::ListOwed { include_closed })
        }
        "dnd" => {
            let mut dur: Option<&str> = None;
            for tok in rest {
                if tok == "--json" {
                    continue;
                }
                if tok.starts_with('-') {
                    return Err(format!("flag `{tok}` is not allowed on agent `dnd`"));
                }
                if dur.is_some() {
                    return Err("`dnd` takes at most one duration argument".to_string());
                }
                dur = Some(tok.as_str());
            }
            match dur.map(str::trim).filter(|s| !s.is_empty()) {
                None => Ok(RpcMethod::SetDnd {
                    for_member: None,
                    duration_secs: None,
                    indefinite: false,
                    off: false,
                }),
                Some(r) if r.eq_ignore_ascii_case("off") => Ok(RpcMethod::SetDnd {
                    for_member: None,
                    duration_secs: None,
                    indefinite: false,
                    off: true,
                }),
                Some(r) if r.eq_ignore_ascii_case("on") => Ok(RpcMethod::SetDnd {
                    for_member: None,
                    duration_secs: None,
                    indefinite: true,
                    off: false,
                }),
                Some(r) => {
                    let secs = parse_simple_duration_secs(r)?;
                    Ok(RpcMethod::SetDnd {
                        for_member: None,
                        duration_secs: Some(secs),
                        indefinite: false,
                        off: false,
                    })
                }
            }
        }
        "mute" => {
            let mut arg: Option<&str> = None;
            for tok in rest {
                if tok == "--json" {
                    continue;
                }
                if tok.starts_with('-') {
                    return Err(format!("flag `{tok}` is not allowed on agent `mute`"));
                }
                if arg.is_some() {
                    return Err("`mute` takes at most one state/duration argument".to_string());
                }
                arg = Some(tok.as_str());
            }
            match arg.map(str::trim).filter(|s| !s.is_empty()) {
                None => Ok(RpcMethod::SetMute {
                    muted: None,
                    duration_secs: None,
                }),
                Some(r) if r.eq_ignore_ascii_case("on") => Ok(RpcMethod::SetMute {
                    muted: Some(true),
                    duration_secs: None,
                }),
                Some(r) if r.eq_ignore_ascii_case("off") => Ok(RpcMethod::SetMute {
                    muted: Some(false),
                    duration_secs: None,
                }),
                Some(r) => Ok(RpcMethod::SetMute {
                    muted: Some(true),
                    duration_secs: Some(parse_simple_duration_secs(r)?),
                }),
            }
        }
        "group" | "groups" => match rest.first().map(|s| s.to_ascii_lowercase()).as_deref() {
            Some("list" | "ls") => Ok(RpcMethod::ListGroups),
            Some("create") => {
                let mut name: Option<String> = None;
                let mut parent_group_id: Option<String> = None;
                let mut description = String::new();
                let mut i = 1;
                while i < rest.len() {
                    let tok = rest[i].as_str();
                    if tok == "--parent" {
                        let v = rest.get(i + 1).ok_or("missing --parent value")?;
                        parent_group_id = Some(v.clone());
                        i += 2;
                    } else if let Some(v) = tok.strip_prefix("--parent=") {
                        parent_group_id = Some(v.to_string());
                        i += 1;
                    } else if tok == "--description" {
                        let v = rest.get(i + 1).ok_or("missing --description value")?;
                        description.clone_from(v);
                        i += 2;
                    } else if let Some(v) = tok.strip_prefix("--description=") {
                        description = v.to_string();
                        i += 1;
                    } else if tok == "--json" {
                        i += 1;
                    } else if tok.starts_with('-') {
                        return Err(format!("unsupported flag `{tok}` on `group create`"));
                    } else if name.is_none() {
                        name = Some(rest[i].clone());
                        i += 1;
                    } else {
                        return Err(format!("unexpected extra arg `{tok}` on `group create`"));
                    }
                }
                Ok(RpcMethod::CreateGroup {
                    name: name.ok_or("`group create` requires a name")?,
                    parent_group_id,
                    description,
                })
            }
            _ => Err(
                "only `group list` and `group create` are permitted in plugin authorize-call"
                    .to_string(),
            ),
        },
        other => Err(format!(
            "callyard subcommand `{other}` cannot be invoked via agent call ticket"
        )),
    }
}

fn parse_simple_duration_secs(raw: &str) -> Result<u64, String> {
    // Reuse the EXACT shared `callyard_notify::parse_human_duration_secs` parser used by
    // `callyard-cli` so compound durations like `1h30m` match 100% (`A-M2`)!
    callyard_notify::parse_human_duration_secs(raw)
}

#[allow(clippy::too_many_lines)]
fn parse_plugin_slash_args(args: &[String]) -> Option<RpcMethod> {
    let sub = args.first()?.to_ascii_lowercase();
    match sub.as_str() {
        "joinas" | "iam" => {
            let mut reclaim = false;
            let mut confirmation_id = None;
            let mut after_sep = false;
            let mut rest = Vec::new();
            let mut i = 1;
            while i < args.len() {
                let tok = &args[i];
                if !after_sep && tok == "--" {
                    after_sep = true;
                    i += 1;
                    continue;
                }
                if !after_sep && tok == "--reclaim" && rest.is_empty() {
                    reclaim = true;
                    i += 1;
                    continue;
                }
                if !after_sep && tok == "--confirmation-id" && i + 1 < args.len() {
                    confirmation_id = Some(args[i + 1].clone());
                    i += 2;
                    continue;
                }
                if !after_sep && let Some(v) = tok.strip_prefix("--confirmation-id=") {
                    confirmation_id = Some(v.to_string());
                    i += 1;
                    continue;
                }
                rest.push(tok.clone());
                i += 1;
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
                confirmation_id,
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
        "op" => {
            let op_id = args.get(1)?.trim().to_string();
            if op_id.is_empty() {
                return None;
            }
            Some(RpcMethod::OpLookup { op_id })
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
        RpcResult::OpResult {
            op_id,
            found,
            cached_result,
        } => {
            if *found {
                let inner = cached_result
                    .as_deref()
                    .map_or_else(|| "committed".to_string(), format_plugin_result);
                format!("op {op_id}: found ({inner})")
            } else {
                format!("op {op_id}: not found")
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

    #[test]
    fn plugin_owed_parser_rejects_operator_only_nag_dismiss_and_close() {
        assert!(matches!(
            parse_plugin_agent_argv(&["owed".into()]),
            Ok(RpcMethod::ListOwed {
                include_closed: false
            })
        ));
        assert!(matches!(
            parse_plugin_agent_argv(&["owed".into(), "--all".into()]),
            Ok(RpcMethod::ListOwed {
                include_closed: true
            })
        ));
        for sub in ["nag", "dismiss", "close"] {
            let err = parse_plugin_agent_argv(&["owed".into(), sub.into(), "53d".into()])
                .expect_err("operator-only owed subcommand must be rejected on plugin surface");
            assert!(
                err.contains("operator-only"),
                "expected operator-only error for `{sub}`, got: {err}"
            );
        }
    }
}
