//! Local UDS operator client & background `StreamEvents` receiver (`ADR-0012` §4 & §8).
//!
//! Strictly local Unix Domain Socket (`broker.sock`) only — zero listening ports, zero shell
//! invocations, zero file-based secrets. Uses Companion-scoped idempotency `op_id`s on mutating
//! operator calls so timeout / retry outcomes are always inspectable via `OpLookup`.

use std::env;
use std::io;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use callyard_protocol::{
    CallerClaim, ConfirmationDecisionKind, ErrorCode, EventStreamPacket, MessageType, RpcError,
    RpcMethod, RpcRequest, RpcResponse, RpcResult, WatchSnapshot, read_frame, write_frame,
};
use uuid::Uuid;

/// Resolves the active local `broker.sock` path (`$CALLYARD_RUNTIME_DIR/broker.sock` or
/// `/tmp/callyard-<uid>/broker.sock`).
pub fn broker_socket_path() -> PathBuf {
    if let Ok(dir) = env::var("CALLYARD_RUNTIME_DIR")
        && !dir.trim().is_empty()
    {
        return PathBuf::from(dir).join("broker.sock");
    }
    #[cfg(unix)]
    let uid = {
        #[allow(unsafe_code)]
        // SAFETY: `geteuid` has no preconditions and returns the effective UID.
        unsafe {
            libc::geteuid()
        }
    };
    #[cfg(not(unix))]
    let uid = 0u32;
    PathBuf::from(format!("/tmp/callyard-{uid}")).join("broker.sock")
}

/// Current wall-clock epoch milliseconds.
pub fn now_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis(),
    )
    .unwrap_or(0)
}

/// Typed client failure distinguishing transport/offline vs auth/untrusted vs RPC error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientError {
    Offline(String),
    UntrustedOrRevoked(String),
    TimeoutOrUncertain {
        op_id: Option<String>,
        reason: String,
    },
    Rpc(RpcError),
}

impl ClientError {
    pub fn display_message(&self) -> String {
        match self {
            Self::Offline(m) => format!("Daemon offline: {m}"),
            Self::UntrustedOrRevoked(m) => format!("Companion not trusted: {m}"),
            Self::TimeoutOrUncertain { op_id, reason } => match op_id {
                Some(id) => format!("Outcome uncertain (op {id}): {reason}"),
                None => format!("Outcome uncertain: {reason}"),
            },
            Self::Rpc(e) => e.message.clone(),
        }
    }
}

/// Synchronous UDS client for Callyard Companion operator RPCs.
#[derive(Debug, Clone)]
pub struct CompanionClient {
    sock_path: PathBuf,
}

impl Default for CompanionClient {
    fn default() -> Self {
        Self::new(broker_socket_path())
    }
}

impl CompanionClient {
    pub const fn new(sock_path: PathBuf) -> Self {
        Self { sock_path }
    }

    pub fn call(&self, mutating: bool, method: RpcMethod) -> Result<RpcResult, ClientError> {
        let op_id = mutating.then(|| format!("cmp-{}", Uuid::now_v7().simple()));
        self.call_with_op_id(op_id, method)
    }

    pub fn call_with_op_id(
        &self,
        op_id: Option<String>,
        method: RpcMethod,
    ) -> Result<RpcResult, ClientError> {
        let mut stream = UnixStream::connect(&self.sock_path)
            .map_err(|e| ClientError::Offline(format!("{}: {e}", self.sock_path.display())))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(6)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(4)));
        let req = RpcRequest::new(op_id.clone(), CallerClaim::default(), method);
        if let Err(err) = write_frame(&mut stream, &req) {
            return Err(ClientError::Offline(format!("write failed: {err}")));
        }
        match read_frame::<_, RpcResponse>(&mut stream) {
            Ok(resp) => match resp.into_result() {
                Ok(ok) => Ok(ok),
                Err(rpc_err) => {
                    if matches!(
                        rpc_err.code,
                        ErrorCode::NotOperatorTerminal | ErrorCode::Unauthorized
                    ) {
                        Err(ClientError::UntrustedOrRevoked(rpc_err.message))
                    } else {
                        Err(ClientError::Rpc(rpc_err))
                    }
                }
            },
            Err(err) => {
                if op_id.is_some() {
                    Err(ClientError::TimeoutOrUncertain {
                        op_id,
                        reason: err.to_string(),
                    })
                } else {
                    Err(ClientError::Offline(format!("read failed: {err}")))
                }
            }
        }
    }

    pub fn fetch_watch_snapshot(&self) -> Result<WatchSnapshot, ClientError> {
        match self.call(false, RpcMethod::WatchSnapshot)? {
            RpcResult::WatchSnapshot(snap) => Ok(*snap),
            _ => Err(ClientError::Offline(
                "unexpected non-WatchSnapshot response".to_string(),
            )),
        }
    }

    pub fn preview_recipients(
        &self,
        recipients: Vec<String>,
    ) -> Result<callyard_protocol::RecipientPreviewView, ClientError> {
        match self.call(false, RpcMethod::PreviewRecipients { recipients })? {
            RpcResult::RecipientPreview(p) => Ok(p),
            _ => Err(ClientError::Offline(
                "unexpected response to PreviewRecipients".to_string(),
            )),
        }
    }

    pub fn send_validated(
        &self,
        op_id: String,
        msg_type: MessageType,
        recipients: Vec<String>,
        body: String,
        expected_recipient_digest: Option<String>,
    ) -> Result<RpcResult, ClientError> {
        self.call_with_op_id(
            Some(op_id),
            RpcMethod::SendValidated {
                msg_type,
                recipients,
                body,
                expected_recipient_digest,
            },
        )
    }

    pub fn reply(
        &self,
        op_id: String,
        target_short_id: String,
        body: String,
    ) -> Result<RpcResult, ClientError> {
        self.call_with_op_id(
            Some(op_id),
            RpcMethod::Reply {
                target_short_id,
                body,
                note: None,
                extra_recipients: Vec::new(),
            },
        )
    }

    pub fn show_message(&self, short_id: String) -> Result<RpcResult, ClientError> {
        self.call(false, RpcMethod::Show { short_id })
    }

    pub fn op_lookup(&self, op_id: String) -> Result<RpcResult, ClientError> {
        self.call(false, RpcMethod::OpLookup { op_id })
    }

    pub fn focus_member(
        &self,
        member_name: String,
        expected_conversation_id: String,
        expected_membership_epoch: i64,
        expected_attachment_gen: i64,
    ) -> Result<RpcResult, ClientError> {
        self.call(
            false,
            RpcMethod::FocusMember {
                member_name,
                expected_conversation_id: Some(expected_conversation_id),
                expected_membership_epoch: Some(expected_membership_epoch),
                expected_attachment_gen: Some(expected_attachment_gen),
            },
        )
    }

    pub fn focus_alert(&self, alert_id: String) -> Result<RpcResult, ClientError> {
        self.call(false, RpcMethod::FocusAlert { alert_id })
    }

    pub fn dismiss_alert(&self, alert_id: String) -> Result<RpcResult, ClientError> {
        self.call(true, RpcMethod::DismissAlert { alert_id })
    }

    pub fn mark_operator_reply_read(
        &self,
        msg_id: String,
        dismiss: bool,
    ) -> Result<RpcResult, ClientError> {
        self.call(true, RpcMethod::MarkOperatorReplyRead { msg_id, dismiss })
    }

    pub fn get_confirmation_detail(
        &self,
        confirmation_id: String,
    ) -> Result<callyard_protocol::ConfirmationDetailView, ClientError> {
        match self.call(false, RpcMethod::GetConfirmationDetail { confirmation_id })? {
            RpcResult::ConfirmationDetail(d) => Ok(d),
            _ => Err(ClientError::Offline(
                "unexpected response to GetConfirmationDetail".to_string(),
            )),
        }
    }

    pub fn confirm_decision(
        &self,
        confirmation_id: String,
        binding_sha256: String,
        decision: ConfirmationDecisionKind,
    ) -> Result<RpcResult, ClientError> {
        self.call(
            true,
            RpcMethod::ConfirmDecision {
                confirmation_id,
                binding_sha256,
                decision,
            },
        )
    }

    pub fn revoke_confirmation(&self, confirmation_id: String) -> Result<RpcResult, ClientError> {
        self.call(true, RpcMethod::RevokeConfirmation { confirmation_id })
    }

    pub fn set_paused(&self, paused: bool) -> Result<RpcResult, ClientError> {
        if paused {
            self.call(
                true,
                RpcMethod::Pause {
                    reason: Some("Paused from Callyard Companion".to_string()),
                    confirmation_id: None,
                },
            )
        } else {
            self.call(
                true,
                RpcMethod::Resume {
                    drop_held: false,
                    include_dnd: false,
                    confirmation_id: None,
                },
            )
        }
    }

    pub fn set_mute(&self, muted: bool) -> Result<RpcResult, ClientError> {
        self.call(
            true,
            RpcMethod::SetMute {
                muted: Some(muted),
                duration_secs: None,
            },
        )
    }

    pub fn set_member_dnd(
        &self,
        member_name: String,
        active: bool,
    ) -> Result<RpcResult, ClientError> {
        self.call(
            true,
            RpcMethod::SetDnd {
                for_member: Some(member_name),
                duration_secs: None,
                indefinite: active,
                off: !active,
            },
        )
    }

    pub fn create_group(
        &self,
        name: String,
        parent_group_id: Option<String>,
        description: String,
    ) -> Result<RpcResult, ClientError> {
        self.call(
            true,
            RpcMethod::CreateGroup {
                name,
                parent_group_id,
                description,
            },
        )
    }

    pub fn rename_group(
        &self,
        group_id: String,
        new_name: String,
        expected_revision: i64,
    ) -> Result<RpcResult, ClientError> {
        self.call(
            true,
            RpcMethod::UpdateGroup {
                group_id,
                name: Some(new_name),
                parent_group_id: None,
                description: None,
                expected_revision,
            },
        )
    }

    pub fn delete_group(
        &self,
        group_id: String,
        expected_revision: i64,
    ) -> Result<RpcResult, ClientError> {
        self.call(
            true,
            RpcMethod::DeleteGroup {
                group_id,
                expected_revision,
            },
        )
    }

    pub fn set_group_members(
        &self,
        group_id: String,
        conversation_ids: Vec<String>,
        expected_revision: i64,
    ) -> Result<RpcResult, ClientError> {
        self.call(
            true,
            RpcMethod::SetGroupMembers {
                group_id,
                conversation_ids,
                expected_revision,
            },
        )
    }

    pub fn reorder_groups(
        &self,
        group_orders: Vec<(String, i64)>,
        member_orders: Vec<(String, i64)>,
        expected_group_revisions: Vec<(String, i64)>,
    ) -> Result<RpcResult, ClientError> {
        self.call(
            true,
            RpcMethod::ReorderGroups {
                group_orders,
                member_orders,
                expected_group_revisions,
            },
        )
    }

    pub fn update_group_parent(
        &self,
        group_id: String,
        parent_group_id: Option<String>,
        expected_revision: i64,
    ) -> Result<RpcResult, ClientError> {
        self.call(
            true,
            RpcMethod::UpdateGroup {
                group_id,
                name: None,
                parent_group_id: Some(parent_group_id),
                description: None,
                expected_revision,
            },
        )
    }

    pub fn cancel_brb(&self, run_id: Option<String>) -> Result<RpcResult, ClientError> {
        self.call(true, RpcMethod::BrbCancel { run_id })
    }
}

/// Stateful incremental reader for length-prefixed (`u32` big-endian) JSON stream frames (`L11`).
///
/// Accumulates partial header and payload bytes across `WouldBlock`/`TimedOut` poll windows
/// instead of discarding them and desynchronizing the UDS byte stream!
struct IncrementalFrameReader {
    buf: Vec<u8>,
}

impl IncrementalFrameReader {
    fn new() -> Self {
        Self {
            buf: Vec::with_capacity(4096),
        }
    }

    fn try_read_next<T: serde::de::DeserializeOwned>(
        &mut self,
        stream: &mut UnixStream,
    ) -> Result<Option<T>, callyard_protocol::FrameError> {
        use std::io::Read as _;
        loop {
            if self.buf.len() >= 4 {
                let len = u32::from_be_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]])
                    as usize;
                if len == 0 {
                    return Err(callyard_protocol::FrameError::EmptyFrame);
                }
                if len > callyard_protocol::MAX_FRAME_BYTES {
                    return Err(callyard_protocol::FrameError::FrameTooLarge { actual: len });
                }
                if self.buf.len() >= 4 + len {
                    let payload = self.buf[4..4 + len].to_vec();
                    self.buf.drain(..4 + len);
                    let decoded = serde_json::from_slice(&payload)?;
                    return Ok(Some(decoded));
                }
            }

            let mut chunk = [0u8; 4096];
            match stream.read(&mut chunk) {
                Ok(0) => {
                    return Err(callyard_protocol::FrameError::Io(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "event stream EOF",
                    )));
                }
                Ok(n) => self.buf.extend_from_slice(&chunk[..n]),
                Err(ref e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    return Ok(None);
                }
                Err(e) => return Err(callyard_protocol::FrameError::Io(e)),
            }
        }
    }
}

/// Messages pushed from the background UDS stream worker into the GPUI UI thread.
#[derive(Debug, Clone)]
pub enum DaemonUpdate {
    Snapshot {
        snapshot: Box<WatchSnapshot>,
        capabilities: Vec<String>,
        clear_gap: bool,
    },
    Packet(EventStreamPacket),
    UntrustedOrRevoked {
        reason: String,
    },
    Offline {
        reason: String,
    },
}

/// Control handle for the background `WatchSnapshot` + `StreamEvents` UDS worker thread.
pub struct StreamHandle {
    shutdown: Arc<AtomicBool>,
    resync_requested: Arc<AtomicBool>,
    reconnect_now: Arc<AtomicBool>,
}

impl StreamHandle {
    pub fn request_resync(&self) {
        self.resync_requested.store(true, Ordering::SeqCst);
    }

    pub fn request_reconnect(&self) {
        self.reconnect_now.store(true, Ordering::SeqCst);
        self.resync_requested.store(true, Ordering::SeqCst);
    }

    pub fn shutdown(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
    }
}

impl Drop for StreamHandle {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
    }
}

/// Starts a background UDS thread maintaining an authenticated `WatchSnapshot` + live
/// `StreamEvents` subscription with jittered exponential backoff (`1s -> 2s -> 5s`).
pub fn spawn_daemon_stream(client: CompanionClient) -> (StreamHandle, Receiver<DaemonUpdate>) {
    let (tx, rx) = mpsc::channel();
    let shutdown = Arc::new(AtomicBool::new(false));
    let resync_requested = Arc::new(AtomicBool::new(false));
    let reconnect_now = Arc::new(AtomicBool::new(false));

    let handle = StreamHandle {
        shutdown: Arc::clone(&shutdown),
        resync_requested: Arc::clone(&resync_requested),
        reconnect_now: Arc::clone(&reconnect_now),
    };

    thread::spawn(move || {
        run_stream_loop(&client, &tx, &shutdown, &resync_requested, &reconnect_now);
    });

    (handle, rx)
}

#[allow(clippy::too_many_lines)]
fn run_stream_loop(
    client: &CompanionClient,
    tx: &Sender<DaemonUpdate>,
    shutdown: &AtomicBool,
    resync_requested: &AtomicBool,
    reconnect_now: &AtomicBool,
) {
    let backoffs_ms: [u64; 3] = [1000, 2000, 5000];
    let mut backoff_idx = 0usize;

    while !shutdown.load(Ordering::SeqCst) {
        reconnect_now.store(false, Ordering::SeqCst);

        // 1. Handshake `Ping` for capability negotiation (`I2`).
        let capabilities = match client.call(false, RpcMethod::Ping) {
            Ok(RpcResult::Pong { capabilities, .. }) => capabilities,
            Ok(_) => Vec::new(),
            Err(ClientError::UntrustedOrRevoked(reason)) => {
                let _ = tx.send(DaemonUpdate::UntrustedOrRevoked { reason });
                sleep_interruptible(
                    Duration::from_millis(backoffs_ms[backoff_idx]),
                    shutdown,
                    reconnect_now,
                );
                backoff_idx = (backoff_idx + 1).min(backoffs_ms.len() - 1);
                continue;
            }
            Err(err) => {
                let _ = tx.send(DaemonUpdate::Offline {
                    reason: err.display_message(),
                });
                sleep_interruptible(
                    Duration::from_millis(backoffs_ms[backoff_idx]),
                    shutdown,
                    reconnect_now,
                );
                backoff_idx = (backoff_idx + 1).min(backoffs_ms.len() - 1);
                continue;
            }
        };

        // 2. Fetch authoritative `WatchSnapshot`.
        let snap = match client.fetch_watch_snapshot() {
            Ok(s) => s,
            Err(ClientError::UntrustedOrRevoked(reason)) => {
                let _ = tx.send(DaemonUpdate::UntrustedOrRevoked { reason });
                sleep_interruptible(
                    Duration::from_millis(backoffs_ms[backoff_idx]),
                    shutdown,
                    reconnect_now,
                );
                backoff_idx = (backoff_idx + 1).min(backoffs_ms.len() - 1);
                continue;
            }
            Err(err) => {
                let _ = tx.send(DaemonUpdate::Offline {
                    reason: err.display_message(),
                });
                sleep_interruptible(
                    Duration::from_millis(backoffs_ms[backoff_idx]),
                    shutdown,
                    reconnect_now,
                );
                backoff_idx = (backoff_idx + 1).min(backoffs_ms.len() - 1);
                continue;
            }
        };

        backoff_idx = 0;
        let after_seq = snap.latest_seq;
        if tx
            .send(DaemonUpdate::Snapshot {
                snapshot: Box::new(snap),
                capabilities,
                clear_gap: true,
            })
            .is_err()
        {
            return;
        }

        // 3. Open live `StreamEvents` UDS stream.
        let mut stream = match UnixStream::connect(&client.sock_path) {
            Ok(s) => s,
            Err(err) => {
                let _ = tx.send(DaemonUpdate::Offline {
                    reason: err.to_string(),
                });
                sleep_interruptible(Duration::from_secs(1), shutdown, reconnect_now);
                continue;
            }
        };
        let _ = stream.set_write_timeout(Some(Duration::from_secs(4)));
        let _ = stream.set_read_timeout(Some(Duration::from_secs(4)));

        let req = RpcRequest::new(
            None,
            CallerClaim::default(),
            RpcMethod::StreamEvents { after_seq },
        );
        if write_frame(&mut stream, &req).is_err() {
            sleep_interruptible(Duration::from_secs(1), shutdown, reconnect_now);
            continue;
        }
        match read_frame::<_, RpcResponse>(&mut stream) {
            Ok(resp) if resp.ok.is_some() => {}
            Ok(resp) => {
                if let Some(err) = resp.error {
                    if matches!(
                        err.code,
                        ErrorCode::NotOperatorTerminal | ErrorCode::Unauthorized
                    ) {
                        let _ = tx.send(DaemonUpdate::UntrustedOrRevoked {
                            reason: err.message,
                        });
                    } else {
                        let _ = tx.send(DaemonUpdate::Offline {
                            reason: err.message,
                        });
                    }
                }
                sleep_interruptible(Duration::from_secs(2), shutdown, reconnect_now);
                continue;
            }
            Err(err) => {
                let _ = tx.send(DaemonUpdate::Offline {
                    reason: err.to_string(),
                });
                sleep_interruptible(Duration::from_secs(1), shutdown, reconnect_now);
                continue;
            }
        }

        // Read stream packets with short read timeout using a stateful incremental frame reader so
        // partial bytes arriving across a 350ms timeout NEVER discard or desync the stream (`L11`).
        let _ = stream.set_read_timeout(Some(Duration::from_millis(350)));
        let mut frame_reader = IncrementalFrameReader::new();
        while !shutdown.load(Ordering::SeqCst) && !reconnect_now.load(Ordering::SeqCst) {
            if resync_requested.swap(false, Ordering::SeqCst)
                && let Ok(fresh) = client.fetch_watch_snapshot()
            {
                let _ = tx.send(DaemonUpdate::Snapshot {
                    snapshot: Box::new(fresh),
                    capabilities: Vec::new(),
                    clear_gap: true,
                });
            }

            match frame_reader.try_read_next::<EventStreamPacket>(&mut stream) {
                Ok(Some(pkt)) => {
                    let needs_refresh = match &pkt {
                        EventStreamPacket::Gap { .. } => true,
                        EventStreamPacket::Event(ev) => matches!(
                            ev.event_kind.as_str(),
                            "member_joined"
                                | "member_left"
                                | "member_renamed"
                                | "member_described"
                                | "member_dnd_changed"
                                | "member_dnd_expired"
                                | "member_urgent_acl_changed"
                                | "group_changed"
                                | "confirmation_created"
                                | "confirmation_resolved"
                                | "operator_reply_received"
                                | "alert_sent"
                                | "alert_dismissed"
                                | "alert_delivery_completed"
                                | "obligation_owed"
                                | "message_replied"
                                | "attachment_state_changed"
                                | "yard_paused"
                                | "yard_resumed"
                                | "alerts_mute_changed"
                                | "guardrails_changed"
                                | "brb_started"
                                | "brb_replied"
                                | "brb_cancelled"
                                | "brb_proceeded"
                                | "companion_trust_updated"
                        ),
                        EventStreamPacket::Keepalive { .. } => false,
                    };
                    if tx.send(DaemonUpdate::Packet(pkt)).is_err() {
                        return;
                    }
                    if needs_refresh && let Ok(fresh) = client.fetch_watch_snapshot() {
                        let _ = tx.send(DaemonUpdate::Snapshot {
                            snapshot: Box::new(fresh),
                            capabilities: Vec::new(),
                            clear_gap: false,
                        });
                    }
                }
                Ok(None) => {
                    // Normal poll timeout with any partial frame bytes safely preserved in `frame_reader`.
                }
                Err(err) => {
                    // Check immediately if trust was revoked vs daemon offline (`B1`).
                    match client.fetch_watch_snapshot() {
                        Err(ClientError::UntrustedOrRevoked(reason)) => {
                            let _ = tx.send(DaemonUpdate::UntrustedOrRevoked { reason });
                        }
                        _ => {
                            let _ = tx.send(DaemonUpdate::Offline {
                                reason: format!("event stream closed ({err})"),
                            });
                        }
                    }
                    break;
                }
            }
        }
    }
}

fn sleep_interruptible(dur: Duration, shutdown: &AtomicBool, wake: &AtomicBool) {
    let steps = (dur.as_millis() / 50).max(1);
    for _ in 0..steps {
        if shutdown.load(Ordering::SeqCst) || wake.load(Ordering::SeqCst) {
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }
}
