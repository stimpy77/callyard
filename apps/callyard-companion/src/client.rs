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
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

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

    pub fn preview_reply(
        &self,
        target_short_id: String,
        extra_recipients: Vec<String>,
    ) -> Result<callyard_protocol::RecipientPreviewView, ClientError> {
        match self.call(
            false,
            RpcMethod::PreviewReply {
                target_short_id,
                extra_recipients,
            },
        )? {
            RpcResult::RecipientPreview(p) => Ok(p),
            _ => Err(ClientError::Offline(
                "unexpected response to PreviewReply".to_string(),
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
        expected_recipient_digest: Option<String>,
    ) -> Result<RpcResult, ClientError> {
        self.call_with_op_id(
            Some(op_id),
            RpcMethod::ReplyValidated {
                target_short_id,
                body,
                note: None,
                extra_recipients: Vec::new(),
                expected_recipient_digest,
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

    pub fn nag_owed(
        &self,
        short_id: String,
        recipient: Option<String>,
    ) -> Result<RpcResult, ClientError> {
        self.call(
            true,
            RpcMethod::NagOwed {
                short_id,
                recipient,
            },
        )
    }

    pub fn dismiss_owed(
        &self,
        short_id: String,
        recipient: Option<String>,
    ) -> Result<RpcResult, ClientError> {
        self.call(
            true,
            RpcMethod::DismissOwed {
                short_id,
                recipient,
            },
        )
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
        expected_members: Vec<callyard_protocol::ExpectedMemberMove>,
        expected_source_group_revisions: Vec<(String, i64)>,
    ) -> Result<RpcResult, ClientError> {
        self.call(
            true,
            RpcMethod::SetGroupMembers {
                group_id,
                conversation_ids,
                expected_revision,
                expected_members,
                expected_source_group_revisions,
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

/// Controls how a `WatchSnapshot` interacts with the contiguous live stream cursor (`H2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotSyncMode {
    /// First connection (or DB reset where `latest_seq` moved backward): initializes the stream
    /// cursor from `snapshot.latest_seq` and clears any prior gap notice.
    InitialConnect,
    /// Routine mutation/keepalive/reconnect reconciliation: updates durable collections and merges
    /// `recent_events`, NEVER jumping `stream_cursor_seq` over queued stream events or clearing gaps.
    Reconcile,
    /// Explicit user-requested resync (`Resync Now` / Command Palette): acknowledges any active
    /// gap notice and advances `stream_cursor_seq` to `snapshot.latest_seq`.
    ExplicitGapResync,
}

/// Messages pushed from the background UDS stream worker into the GPUI UI thread.
#[derive(Debug, Clone)]
pub enum DaemonUpdate {
    Snapshot {
        snapshot: Box<WatchSnapshot>,
        capabilities: Vec<String>,
        sync_mode: SnapshotSyncMode,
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
    refresh_requested: Arc<AtomicBool>,
    gap_resync_requested: Arc<AtomicBool>,
    reconnect_now: Arc<AtomicBool>,
}

impl StreamHandle {
    /// Requests a routine durable snapshot reconciliation WITHOUT advancing `stream_cursor_seq`
    /// or dismissing any active sequence-gap banner (`H2`).
    pub fn request_refresh(&self) {
        self.refresh_requested.store(true, Ordering::SeqCst);
    }

    /// Requests an explicit user-initiated gap resync (`Resync Now`), advancing the stream cursor
    /// and acknowledging any displayed gap notice (`H2`).
    pub fn request_gap_resync(&self) {
        self.gap_resync_requested.store(true, Ordering::SeqCst);
    }

    pub fn request_reconnect(&self) {
        self.reconnect_now.store(true, Ordering::SeqCst);
        self.refresh_requested.store(true, Ordering::SeqCst);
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
    let refresh_requested = Arc::new(AtomicBool::new(false));
    let gap_resync_requested = Arc::new(AtomicBool::new(false));
    let reconnect_now = Arc::new(AtomicBool::new(false));

    let handle = StreamHandle {
        shutdown: Arc::clone(&shutdown),
        refresh_requested: Arc::clone(&refresh_requested),
        gap_resync_requested: Arc::clone(&gap_resync_requested),
        reconnect_now: Arc::clone(&reconnect_now),
    };

    thread::spawn(move || {
        run_stream_loop(
            &client,
            &tx,
            &shutdown,
            &refresh_requested,
            &gap_resync_requested,
            &reconnect_now,
        );
    });

    (handle, rx)
}

#[allow(clippy::too_many_lines)]
fn run_stream_loop(
    client: &CompanionClient,
    tx: &Sender<DaemonUpdate>,
    shutdown: &AtomicBool,
    refresh_requested: &AtomicBool,
    gap_resync_requested: &AtomicBool,
    reconnect_now: &AtomicBool,
) {
    let backoffs_ms: [u64; 3] = [1000, 2000, 5000];
    let mut backoff_idx = 0usize;
    let mut last_stream_seq: Option<i64> = None;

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
        // On initial connect (or if the database was reset backward), anchor the stream cursor
        // at `snap.latest_seq`. On reconnect to the same timeline, resume `StreamEvents` from the
        // last contiguous sequence so the daemon replays every missed event or emits an explicit
        // `EventStreamPacket::Gap` for any pruned backlog (`H2`).
        let is_initial_or_reset = last_stream_seq.is_none_or(|prev| snap.latest_seq < prev);
        let (sync_mode, after_seq) = if is_initial_or_reset {
            last_stream_seq = Some(snap.latest_seq);
            (SnapshotSyncMode::InitialConnect, snap.latest_seq)
        } else {
            (
                SnapshotSyncMode::Reconcile,
                last_stream_seq.unwrap_or(snap.latest_seq),
            )
        };
        if tx
            .send(DaemonUpdate::Snapshot {
                snapshot: Box::new(snap),
                capabilities,
                sync_mode,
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
                        ErrorCode::NotOperatorTerminal
                            | ErrorCode::Unauthorized
                            | ErrorCode::Forbidden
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
        // partial bytes arriving across a timeout NEVER discard or desync the stream (`L11`).
        // Coalesce burst refreshes (`H6`), retry failed refreshes (`M1`), and periodically reconcile
        // so Companion can never remain indefinitely stale!
        let _ = stream.set_read_timeout(Some(Duration::from_millis(120)));
        let mut frame_reader = IncrementalFrameReader::new();
        let mut pending_refresh = false;
        let mut pending_gap_resync = false;
        let mut last_refresh_at = Instant::now();
        let mut last_refresh_attempt_at = Instant::now();
        let mut consecutive_refresh_failures = 0u32;

        'stream_loop: while !shutdown.load(Ordering::SeqCst)
            && !reconnect_now.load(Ordering::SeqCst)
        {
            if refresh_requested.swap(false, Ordering::SeqCst) {
                pending_refresh = true;
            }
            if gap_resync_requested.swap(false, Ordering::SeqCst) {
                pending_refresh = true;
                pending_gap_resync = true;
            }

            // Drain up to 128 immediately available packets before triggering a coalesced snapshot
            // refresh so a 64-recipient burst issues ONE refresh instead of 65 (`H6`).
            let mut drained_any = false;
            for _ in 0..128 {
                match frame_reader.try_read_next::<EventStreamPacket>(&mut stream) {
                    Ok(Some(pkt)) => {
                        drained_any = true;
                        match &pkt {
                            EventStreamPacket::Event(ev) => {
                                last_stream_seq =
                                    Some(last_stream_seq.map_or(ev.seq, |cur| cur.max(ev.seq)));
                            }
                            EventStreamPacket::Gap {
                                last_missed_seq, ..
                            } => {
                                last_stream_seq = Some(
                                    last_stream_seq
                                        .map_or(*last_missed_seq, |cur| cur.max(*last_missed_seq)),
                                );
                            }
                            EventStreamPacket::Keepalive { .. } => {}
                        }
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
                                    | "member_reclaimed"
                                    | "session_ended"
                                    | "group_changed"
                                    | "confirmation_created"
                                    | "confirmation_resolved"
                                    | "confirmation_consumed"
                                    | "operator_reply_received"
                                    | "operator_reply_updated"
                                    | "alert_sent"
                                    | "alert_dismissed"
                                    | "alert_delivery_completed"
                                    | "obligation_owed"
                                    | "owed_reminder_enqueued"
                                    | "owed_nagged"
                                    | "owed_dismissed"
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
                            EventStreamPacket::Keepalive { .. } => {
                                last_refresh_at.elapsed() >= Duration::from_secs(15)
                            }
                        };
                        if needs_refresh {
                            pending_refresh = true;
                        }
                        if tx.send(DaemonUpdate::Packet(pkt)).is_err() {
                            return;
                        }
                    }
                    Ok(None) => break,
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
                        break 'stream_loop;
                    }
                }
            }

            if !drained_any && last_refresh_at.elapsed() >= Duration::from_secs(15) {
                pending_refresh = true;
            }

            let refresh_wait_ms =
                250u64.saturating_mul(1u64 << consecutive_refresh_failures.min(4));
            if pending_refresh
                && (consecutive_refresh_failures == 0
                    || last_refresh_attempt_at.elapsed() >= Duration::from_millis(refresh_wait_ms))
            {
                last_refresh_attempt_at = Instant::now();
                match client.fetch_watch_snapshot() {
                    Ok(fresh) => {
                        pending_refresh = false;
                        let explicit_gap = std::mem::take(&mut pending_gap_resync);
                        if explicit_gap {
                            last_stream_seq = Some(
                                last_stream_seq
                                    .map_or(fresh.latest_seq, |cur| cur.max(fresh.latest_seq)),
                            );
                        }
                        consecutive_refresh_failures = 0;
                        last_refresh_at = Instant::now();
                        if tx
                            .send(DaemonUpdate::Snapshot {
                                snapshot: Box::new(fresh),
                                capabilities: Vec::new(),
                                sync_mode: if explicit_gap {
                                    SnapshotSyncMode::ExplicitGapResync
                                } else {
                                    SnapshotSyncMode::Reconcile
                                },
                            })
                            .is_err()
                        {
                            return;
                        }
                    }
                    Err(ClientError::UntrustedOrRevoked(reason)) => {
                        let _ = tx.send(DaemonUpdate::UntrustedOrRevoked { reason });
                        break 'stream_loop;
                    }
                    Err(_) => {
                        consecutive_refresh_failures =
                            consecutive_refresh_failures.saturating_add(1);
                    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::AtomicUsize;

    fn minimal_snapshot(latest_seq: i64, recent_seqs: &[i64]) -> WatchSnapshot {
        WatchSnapshot {
            machine_id: "tardis".to_string(),
            daemon_gen: 1,
            guardrails_mode: callyard_protocol::GuardrailMode::Standard,
            persisted_guardrails_mode: callyard_protocol::GuardrailMode::Standard,
            process_yolo_override: false,
            paused: false,
            paused_reason: None,
            alerts_muted: false,
            alerts_muted_until: None,
            quiet_hours: None,
            quiet_hours_active: false,
            urgent_sound: "default".to_string(),
            members: Vec::new(),
            total_members: 0,
            members_truncated: false,
            open_owed: Vec::new(),
            total_open_owed: 0,
            open_owed_truncated: false,
            active_brb: None,
            recent_alerts: Vec::new(),
            alerts_truncated: false,
            recent_events: recent_seqs
                .iter()
                .map(|&seq| callyard_protocol::EventLogEntry {
                    seq,
                    event_kind: "message_sent".to_string(),
                    payload: serde_json::json!({ "seq": seq }),
                    created_at: 1000 + seq,
                })
                .collect(),
            latest_seq,
            groups: Vec::new(),
            total_groups: 0,
            groups_truncated: false,
            pending_confirmations: Vec::new(),
            total_pending_confirmations: 0,
            pending_confirmations_truncated: false,
            operator_mailbox: Vec::new(),
            operator_mailbox_truncated: false,
            unread_operator_replies: 0,
            attention_total_count: 0,
            companion_trusted: true,
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn h2_stream_worker_resumes_from_last_contiguous_seq_and_surfaces_pruned_gaps() {
        let short_tag = &Uuid::now_v7().simple().to_string()[..8];
        let dir = PathBuf::from("/tmp").join(format!("cyrd-h2-{short_tag}"));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let sock_path = dir.join("broker.sock");
        let listener = UnixListener::bind(&sock_path).expect("bind mock uds");
        let stream_after_seqs: Arc<std::sync::Mutex<Vec<i64>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded = Arc::clone(&stream_after_seqs);
        let stream_connects = Arc::new(AtomicUsize::new(0));
        let connects_srv = Arc::clone(&stream_connects);
        let stop_srv = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop_srv);
        let snap_calls = Arc::new(AtomicUsize::new(0));
        let snap_srv = Arc::clone(&snap_calls);

        let srv = thread::spawn(move || {
            let _ = listener.set_nonblocking(true);
            while !stop_flag.load(Ordering::SeqCst) {
                let Ok((mut conn, _)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(10));
                    continue;
                };
                let _ = conn.set_nonblocking(false);
                let _ = conn.set_read_timeout(Some(Duration::from_secs(2)));
                let _ = conn.set_write_timeout(Some(Duration::from_secs(2)));
                let Ok(req) = read_frame::<_, RpcRequest>(&mut conn) else {
                    continue;
                };
                match req.method {
                    RpcMethod::Ping => {
                        let resp = RpcResponse::success(
                            req.op_id,
                            RpcResult::Pong {
                                daemon_gen: 1,
                                guardrails_mode: callyard_protocol::GuardrailMode::Standard,
                                persisted_guardrails_mode:
                                    callyard_protocol::GuardrailMode::Standard,
                                capabilities: vec!["groups_v1".to_string()],
                            },
                        );
                        let _ = write_frame(&mut conn, &resp);
                    }
                    RpcMethod::WatchSnapshot => {
                        let n = snap_srv.fetch_add(1, Ordering::SeqCst);
                        let snap = if n == 0 {
                            minimal_snapshot(100, &[100])
                        } else {
                            // Subsequent snapshots jump to 165 with only 116..=165!
                            let recent: Vec<i64> = (116..=165).collect();
                            minimal_snapshot(165, &recent)
                        };
                        let resp = RpcResponse::success(
                            req.op_id,
                            RpcResult::WatchSnapshot(Box::new(snap)),
                        );
                        let _ = write_frame(&mut conn, &resp);
                    }
                    RpcMethod::StreamEvents { after_seq } => {
                        recorded.lock().unwrap().push(after_seq);
                        let c = connects_srv.fetch_add(1, Ordering::SeqCst);
                        let stop_conn = Arc::clone(&stop_flag);
                        thread::spawn(move || {
                            let init = RpcResponse::success(
                                req.op_id,
                                RpcResult::EventPollResult {
                                    events: Vec::new(),
                                    latest_seq: if c == 0 { 101 } else { 165 },
                                    gap_dropped: 0,
                                },
                            );
                            if write_frame(&mut conn, &init).is_err() {
                                return;
                            }
                            if c == 0 {
                                // First connection: emit event 101, then drop connection cleanly
                                // (simulating transient daemon disconnect before 102..=115!).
                                let ev101 =
                                    EventStreamPacket::Event(callyard_protocol::EventLogEntry {
                                        seq: 101,
                                        event_kind: "message_sent".to_string(),
                                        payload: serde_json::json!({ "seq": 101 }),
                                        created_at: 1101,
                                    });
                                let _ = write_frame(&mut conn, &ev101);
                                thread::sleep(Duration::from_millis(60));
                                // Close stream to trigger reconnect!
                            } else {
                                // Reconnect: MUST have subscribed from `after_seq = 101` (NOT 165!).
                                // Emit a pruned Gap 102..=110 followed by catch-up events 111..=115.
                                let _ = write_frame(
                                    &mut conn,
                                    &EventStreamPacket::Gap {
                                        dropped_count: 9,
                                        first_missed_seq: 102,
                                        last_missed_seq: 110,
                                    },
                                );
                                for seq in 111..=115 {
                                    let _ = write_frame(
                                        &mut conn,
                                        &EventStreamPacket::Event(
                                            callyard_protocol::EventLogEntry {
                                                seq,
                                                event_kind: "message_sent".to_string(),
                                                payload: serde_json::json!({ "seq": seq }),
                                                created_at: 1000 + seq,
                                            },
                                        ),
                                    );
                                }
                                while !stop_conn.load(Ordering::SeqCst) {
                                    thread::sleep(Duration::from_millis(20));
                                }
                            }
                        });
                    }
                    _ => {}
                }
            }
        });

        let (handle, rx) = spawn_daemon_stream(CompanionClient::new(sock_path));
        let mut st = crate::state::CompanionState::default();
        let deadline = Instant::now() + Duration::from_secs(6);
        let mut saw_gap_and_catchup = false;
        let mut requested_routine_refresh = false;
        let mut saw_reconcile_keeping_gap = false;
        let mut sent_explicit_resync = false;
        let mut gap_cleared_after_explicit_resync = false;

        while Instant::now() < deadline {
            if let Ok(upd) = rx.recv_timeout(Duration::from_millis(50)) {
                match upd {
                    DaemonUpdate::Snapshot {
                        snapshot,
                        capabilities,
                        sync_mode,
                    } => {
                        st.apply_snapshot(*snapshot, capabilities, sync_mode, now_ms(), 1000);
                        if requested_routine_refresh
                            && !saw_reconcile_keeping_gap
                            && sync_mode == SnapshotSyncMode::Reconcile
                        {
                            // Routine Reconcile snapshot ACTUALLY applied while gap is open:
                            // `gap_notice` MUST survive!
                            assert!(
                                st.gap_notice.is_some(),
                                "H2: applied routine Reconcile snapshot must NEVER clear an unacknowledged gap"
                            );
                            saw_reconcile_keeping_gap = true;
                            sent_explicit_resync = true;
                            handle.request_gap_resync();
                        } else if sent_explicit_resync
                            && sync_mode == SnapshotSyncMode::ExplicitGapResync
                            && st.gap_notice.is_none()
                        {
                            gap_cleared_after_explicit_resync = true;
                            break;
                        }
                    }
                    DaemonUpdate::Packet(pkt) => {
                        st.apply_packet(pkt, now_ms());
                        if !saw_gap_and_catchup
                            && st.gap_notice.is_some()
                            && st.events.iter().any(|e| e.seq == 115)
                        {
                            saw_gap_and_catchup = true;
                            // Trigger routine mutation refresh FIRST and wait for its `Reconcile`
                            // snapshot to actually arrive and be applied above!
                            requested_routine_refresh = true;
                            handle.request_refresh();
                        }
                    }
                    DaemonUpdate::Offline { reason } => st.set_offline(reason),
                    DaemonUpdate::UntrustedOrRevoked { reason } => st.set_untrusted(reason),
                }
            }
        }

        handle.shutdown();
        stop_srv.store(true, Ordering::SeqCst);
        let _ = srv.join();
        let _ = std::fs::remove_dir_all(&dir);

        let afters = stream_after_seqs.lock().unwrap().clone();
        assert!(
            afters.len() >= 2 && afters[0] == 100 && afters[1] == 101,
            "H2: reconnect must resume StreamEvents from last contiguous seq 101 (not snapshot tip 165), got {afters:?}"
        );
        assert!(
            saw_gap_and_catchup,
            "H2: reconnect must deliver both pruned Gap (102..=110) and catch-up events (111..=115)"
        );
        assert!(
            saw_reconcile_keeping_gap,
            "H2: routine Reconcile snapshot must arrive and preserve gap_notice before explicit resync"
        );
        assert!(
            gap_cleared_after_explicit_resync,
            "H2: explicit request_gap_resync must clear gap_notice"
        );
    }
}
