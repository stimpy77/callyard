//! UDS JSON-RPC client with mandatory endpoint verification (`ADR-0005`, `ADR-0008`),
//! explicit pre-send vs post-send error classification (`H5`, `M16`), tight total deadlines
//! (`M10`), and automatic transient-failure retry reusing the exact same client `op_id` (`ADR-0004`).

use std::env;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use callyard_daemon::{
    BROKER_SOCK_NAME, HOOK_SOCK_NAME, default_runtime_dir, verify_client_endpoint,
};
use callyard_protocol::{
    CallerClaim, EventStreamPacket, FrameError, MAX_FRAME_BYTES, RpcError, RpcMethod, RpcRequest,
    RpcResponse, RpcResult, read_frame, write_frame,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use uuid::Uuid;

/// Default client RPC timeout for interactive CLI commands.
pub const DEFAULT_RPC_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum automatic retries on transient transport errors while reusing the same `op_id`.
const MAX_TRANSIENT_RETRIES: usize = 2;

/// Outcome of a CLI or hook RPC call.
#[derive(Debug)]
pub enum ClientError {
    /// No daemon is listening at the verified socket path (`NotFound` / `ConnectionRefused`)
    /// strictly BEFORE any request bytes were sent (`M16`).
    ConnectBeforeSend(String),
    /// Endpoint failed mandatory `0700` / ownership / non-symlink hygiene checks (`ADR-0005`).
    EndpointInvalid(String),
    /// Other pre-send I/O or deadline error before transmitting the request frame.
    TransportBeforeSend(String),
    /// Transport failed AFTER transmitting a mutating request; outcome is uncertain (`H5`).
    Uncertain { op_id: String, detail: String },
    /// Structured error returned by the broker.
    Broker(RpcError),
}

impl std::fmt::Display for ClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ConnectBeforeSend(msg) => {
                write!(f, "callyard: cannot connect to broker daemon: {msg}")
            }
            Self::EndpointInvalid(msg) => {
                write!(f, "callyard: broker endpoint hygiene check failed: {msg}")
            }
            Self::TransportBeforeSend(msg) => {
                write!(f, "callyard: transport error before send: {msg}")
            }
            Self::Uncertain { op_id, detail } => write!(
                f,
                "callyard: transport error after sending request ({detail}).\n\
                 Outcome is uncertain (op_id: {op_id}).\n\
                 Run `callyard op {op_id}` to check whether it succeeded without creating a duplicate."
            ),
            Self::Broker(err) => {
                write!(f, "callyard [{:?}]: {}", err.code, err.message)
            }
        }
    }
}

/// Verified UDS client targeting `<runtime_dir>/broker.sock` or `<runtime_dir>/hook.sock`.
pub struct BrokerClient {
    sock_path: PathBuf,
}

impl BrokerClient {
    /// Targets `<runtime_dir>/broker.sock` (interactive CLI & Claude single-use ticket calls).
    pub fn from_env() -> Self {
        Self::new(default_runtime_dir().join(BROKER_SOCK_NAME))
    }

    /// Targets `<runtime_dir>/hook.sock` (outside-sandbox harness hooks ONLY, `H1`).
    pub fn for_hook_from_env() -> Self {
        Self::new(default_runtime_dir().join(HOOK_SOCK_NAME))
    }

    pub fn new(sock_path: PathBuf) -> Self {
        Self { sock_path }
    }

    /// Reads any single-use `PreToolUse` call ticket injected into the Bash environment by
    /// outside-sandbox `PreToolUse` hooks (`ADR-0008`). When a ticket is present inside a live
    /// `agy` root session, also relays transient RAM-only `ANTIGRAVITY_LS_ADDRESS` /
    /// `ANTIGRAVITY_CSRF_TOKEN` values over authenticated UDS (daemon stores them strictly in
    /// RAM-only `AgyCredentialVault` after ticket verification — NEVER written to SQLite, `O-M5`).
    pub fn caller_claim_from_env() -> CallerClaim {
        let call_ticket = env::var("CALLYARD_CALL_TICKET")
            .ok()
            .filter(|s| !s.is_empty());
        let (agy_ls_address, agy_csrf_token) = if call_ticket.is_some() {
            (
                env::var("ANTIGRAVITY_LS_ADDRESS")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty()),
                env::var("ANTIGRAVITY_CSRF_TOKEN")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty()),
            )
        } else {
            (None, None)
        };
        CallerClaim {
            call_ticket,
            agy_ls_address,
            agy_csrf_token,
            ..CallerClaim::default()
        }
    }

    /// Executes a single RPC call strictly bounded by ONE absolute wall-clock `deadline` across
    /// non-blocking `AF_UNIX` connect, request framing/write, response header read, and response
    /// payload read (`ADR-0004`, `M10`, `R4-H1`).
    ///
    /// Surfaces [`ClientError::Uncertain`] with `op_id` whenever a mutating request fails AFTER
    /// any byte of the request frame has been written (`H5`).
    pub fn call_within_deadline(
        &self,
        req: &RpcRequest,
        deadline: Instant,
    ) -> Result<RpcResult, ClientError> {
        if Instant::now() >= deadline {
            return Err(ClientError::TransportBeforeSend(
                "hook budget exceeded before connect".to_string(),
            ));
        }
        verify_client_endpoint(&self.sock_path).map_err(|e| classify_endpoint_err(&e))?;
        let mut stream = connect_unix_with_deadline(&self.sock_path, deadline)
            .map_err(|e| classify_connect_err(&e))?;

        let mut wrote_any_byte = false;
        if let Err(e) = write_frame_until(&mut stream, req, deadline, &mut wrote_any_byte) {
            return if wrote_any_byte {
                Err(post_write_err(req, &e.to_string()))
            } else {
                Err(ClientError::TransportBeforeSend(e.to_string()))
            };
        }

        let resp: RpcResponse = read_frame_until(&mut stream, deadline)
            .map_err(|e| post_write_err(req, &e.to_string()))?;
        resp.into_result().map_err(ClientError::Broker)
    }

    /// Executes a CLI RPC request, automatically retrying transient transport errors with the
    /// exact same client-generated `op_id` for mutating calls (`ADR-0004`, `H6`).
    pub fn call(
        &self,
        mutating: bool,
        caller: CallerClaim,
        method: RpcMethod,
    ) -> Result<RpcResult, ClientError> {
        let op_id = mutating.then(|| format!("op-{}", Uuid::now_v7().simple()));
        let req = RpcRequest::new(op_id.clone(), caller, method);

        let attempts = if mutating {
            1 + MAX_TRANSIENT_RETRIES
        } else {
            1
        };
        let mut sent_at_least_once = false;

        for attempt in 0..attempts {
            if let Err(err) = verify_client_endpoint(&self.sock_path) {
                if sent_at_least_once && let Some(ref oid) = op_id {
                    return Err(ClientError::Uncertain {
                        op_id: oid.clone(),
                        detail: format!("endpoint verification failed on retry: {err}"),
                    });
                }
                return Err(classify_endpoint_err(&err));
            }

            let mut stream = match UnixStream::connect(&self.sock_path) {
                Ok(s) => s,
                Err(err) => {
                    if attempt + 1 < attempts && is_transient_io(&err) {
                        thread::sleep(Duration::from_millis(60));
                        continue;
                    }
                    if sent_at_least_once && let Some(ref oid) = op_id {
                        return Err(ClientError::Uncertain {
                            op_id: oid.clone(),
                            detail: err.to_string(),
                        });
                    }
                    return Err(classify_connect_err(&err));
                }
            };
            let _ = stream.set_read_timeout(Some(DEFAULT_RPC_TIMEOUT));
            let _ = stream.set_write_timeout(Some(DEFAULT_RPC_TIMEOUT));

            if let Err(err) = write_frame(&mut stream, &req) {
                if attempt + 1 < attempts && is_transient_frame(&err) {
                    thread::sleep(Duration::from_millis(60));
                    continue;
                }
                if sent_at_least_once && let Some(ref oid) = op_id {
                    return Err(ClientError::Uncertain {
                        op_id: oid.clone(),
                        detail: err.to_string(),
                    });
                }
                return Err(ClientError::TransportBeforeSend(err.to_string()));
            }
            sent_at_least_once = true;

            match read_frame::<_, RpcResponse>(&mut stream) {
                Ok(resp) => match resp.into_result() {
                    Ok(val) => return Ok(val),
                    // Medium 4 (`H6`): if a retry after an already-transmitted request receives
                    // `InvalidOrReplayedTicket` (e.g. initial call still in flight), surface
                    // `Uncertain { op_id }` instead of claiming definite failure!
                    Err(err)
                        if attempt > 0
                            && err.code
                                == callyard_protocol::ErrorCode::InvalidOrReplayedTicket
                            && let Some(ref oid) = op_id =>
                    {
                        return Err(ClientError::Uncertain {
                            op_id: oid.clone(),
                            detail: format!(
                                "retry received InvalidOrReplayedTicket after initial send ({})",
                                err.message
                            ),
                        });
                    }
                    Err(err) => return Err(ClientError::Broker(err)),
                },
                Err(err) => {
                    if attempt + 1 < attempts && is_transient_frame(&err) {
                        thread::sleep(Duration::from_millis(80));
                        continue;
                    }
                    if let Some(ref oid) = op_id {
                        return Err(ClientError::Uncertain {
                            op_id: oid.clone(),
                            detail: err.to_string(),
                        });
                    }
                    return Err(ClientError::TransportBeforeSend(err.to_string()));
                }
            }
        }

        unreachable!("loop always returns")
    }

    /// Opens an authorized operator live event stream (`RpcMethod::StreamEvents`, `M2b-05`),
    /// forwarding both the initial catch-up events and subsequent live [`EventStreamPacket`] frames
    /// to `on_packet` until EOF, shutdown, or `on_packet` returns `false`.
    pub fn stream_events<F>(
        &self,
        caller: CallerClaim,
        after_seq: i64,
        mut on_packet: F,
    ) -> Result<(), ClientError>
    where
        F: FnMut(EventStreamPacket) -> bool,
    {
        verify_client_endpoint(&self.sock_path).map_err(|e| classify_endpoint_err(&e))?;
        let mut stream =
            UnixStream::connect(&self.sock_path).map_err(|e| classify_connect_err(&e))?;
        let _ = stream.set_write_timeout(Some(DEFAULT_RPC_TIMEOUT));
        let _ = stream.set_read_timeout(Some(DEFAULT_RPC_TIMEOUT));

        let req = RpcRequest::new(None, caller, RpcMethod::StreamEvents { after_seq });
        write_frame(&mut stream, &req)
            .map_err(|e| ClientError::TransportBeforeSend(e.to_string()))?;

        let init: RpcResponse =
            read_frame(&mut stream).map_err(|e| ClientError::TransportBeforeSend(e.to_string()))?;
        let init_res = init.into_result().map_err(ClientError::Broker)?;
        if let RpcResult::EventPollResult {
            events,
            gap_dropped,
            ..
        } = init_res
        {
            if gap_dropped > 0 {
                let first_missed = after_seq.saturating_add(1);
                let last_missed = first_missed
                    .saturating_add(i64::try_from(gap_dropped).unwrap_or(0))
                    .saturating_sub(1);
                if !on_packet(EventStreamPacket::Gap {
                    dropped_count: gap_dropped,
                    first_missed_seq: first_missed,
                    last_missed_seq: last_missed,
                }) {
                    return Ok(());
                }
            }
            for ev in events {
                if !on_packet(EventStreamPacket::Event(ev)) {
                    return Ok(());
                }
            }
        }

        // Live stream stays open indefinitely (server sends keepalives every ~5s).
        let _ = stream.set_read_timeout(None);
        loop {
            match read_frame::<_, EventStreamPacket>(&mut stream) {
                Ok(pkt) => {
                    if !on_packet(pkt) {
                        return Ok(());
                    }
                }
                Err(FrameError::Io(ref io_err))
                    if matches!(
                        io_err.kind(),
                        io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
                    ) =>
                {
                    return Ok(());
                }
                Err(err) => return Err(ClientError::TransportBeforeSend(err.to_string())),
            }
        }
    }
}

fn classify_endpoint_err(err: &io::Error) -> ClientError {
    if err.kind() == io::ErrorKind::NotFound {
        ClientError::ConnectBeforeSend(err.to_string())
    } else {
        ClientError::EndpointInvalid(err.to_string())
    }
}

fn classify_connect_err(err: &io::Error) -> ClientError {
    if matches!(
        err.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
    ) {
        ClientError::ConnectBeforeSend(err.to_string())
    } else {
        ClientError::TransportBeforeSend(err.to_string())
    }
}

fn post_write_err(req: &RpcRequest, detail: &str) -> ClientError {
    if let Some(ref oid) = req.op_id {
        ClientError::Uncertain {
            op_id: oid.clone(),
            detail: detail.to_string(),
        }
    } else {
        ClientError::TransportBeforeSend(format!("read failed after write: {detail}"))
    }
}

fn is_transient_io(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::UnexpectedEof
            | io::ErrorKind::TimedOut
            | io::ErrorKind::Interrupted
            | io::ErrorKind::WouldBlock
    )
}

fn is_transient_frame(err: &FrameError) -> bool {
    match err {
        FrameError::Io(io_err) => is_transient_io(io_err),
        _ => false,
    }
}

/// Polls a single file descriptor until `events` becomes ready or absolute `deadline` elapses (`R4-H1`).
#[allow(unsafe_code)]
fn poll_fd_until(fd: RawFd, events: libc::c_short, deadline: Instant) -> io::Result<()> {
    loop {
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "RPC deadline exceeded",
            ));
        };
        if rem.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "RPC deadline exceeded",
            ));
        }
        let timeout_ms = i32::try_from(rem.as_millis()).unwrap_or(i32::MAX).max(1);
        let mut pfd = libc::pollfd {
            fd,
            events,
            revents: 0,
        };
        // SAFETY: `pfd` is a valid stack-allocated `pollfd` array of length 1.
        let rc = unsafe { libc::poll(&raw mut pfd, 1, timeout_ms) };
        if rc > 0 {
            if pfd.revents & libc::POLLNVAL != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "polled invalid socket fd",
                ));
            }
            return Ok(());
        }
        if rc == 0 {
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "RPC deadline exceeded",
                ));
            }
            continue;
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }
}

/// Connects a non-blocking `AF_UNIX` stream socket strictly bounded by absolute `deadline` (`R4-H1`).
#[allow(unsafe_code)]
fn connect_unix_with_deadline(path: &Path, deadline: Instant) -> io::Result<UnixStream> {
    if Instant::now() >= deadline {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "RPC deadline exceeded before connect",
        ));
    }
    let path_bytes = path.as_os_str().as_bytes();
    if path_bytes.is_empty() || path_bytes.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid Unix socket path",
        ));
    }

    // SAFETY: `sockaddr_un` is a POD C struct; zero-initialization is valid.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if path_bytes.len() >= addr.sun_path.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Unix socket path exceeds sun_path capacity",
        ));
    }
    addr.sun_family = libc::sa_family_t::try_from(libc::AF_UNIX)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "AF_UNIX family overflow"))?;
    for (idx, &b) in path_bytes.iter().enumerate() {
        #[allow(clippy::cast_possible_wrap)]
        {
            addr.sun_path[idx] = b as libc::c_char;
        }
    }
    let addr_len_usize = std::mem::offset_of!(libc::sockaddr_un, sun_path) + path_bytes.len() + 1;
    let addr_len = libc::socklen_t::try_from(addr_len_usize).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "socket address length overflow",
        )
    })?;
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        addr.sun_len = u8::try_from(addr_len_usize).unwrap_or(0);
    }

    // SAFETY: creating a standard local stream socket; wrapped in `OwnedFd` immediately below.
    let raw_fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
    if raw_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw_fd >= 0` is a freshly created owned descriptor.
    let owned_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let fd = owned_fd.as_raw_fd();

    // SAFETY: `fd` is a valid open socket descriptor.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a valid open socket descriptor.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a valid open socket descriptor.
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }

    // SAFETY: `addr` is properly initialized for `AF_UNIX` with valid `addr_len`.
    let rc = unsafe { libc::connect(fd, (&raw const addr).cast::<libc::sockaddr>(), addr_len) };
    if rc < 0 {
        let err = io::Error::last_os_error();
        let raw = err.raw_os_error();
        if raw == Some(libc::EINPROGRESS) || raw == Some(libc::EINTR) || raw == Some(libc::EAGAIN) {
            poll_fd_until(fd, libc::POLLOUT, deadline)?;
            let mut so_err: libc::c_int = 0;
            let mut opt_len =
                libc::socklen_t::try_from(std::mem::size_of::<libc::c_int>()).unwrap_or(4);
            // SAFETY: `so_err` and `opt_len` are valid stack variables matching `SO_ERROR`.
            let grc = unsafe {
                libc::getsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_ERROR,
                    (&raw mut so_err).cast::<libc::c_void>(),
                    &raw mut opt_len,
                )
            };
            if grc < 0 {
                return Err(io::Error::last_os_error());
            }
            if so_err != 0 {
                return Err(io::Error::from_raw_os_error(so_err));
            }
        } else {
            return Err(err);
        }
    }

    Ok(UnixStream::from(owned_fd))
}

fn write_all_until(
    stream: &mut UnixStream,
    mut buf: &[u8],
    deadline: Instant,
    wrote_any_byte: &mut bool,
) -> io::Result<()> {
    let fd = stream.as_raw_fd();
    while !buf.is_empty() {
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "RPC deadline exceeded during write",
            ));
        }
        match stream.write(buf) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write frame bytes to broker socket",
                ));
            }
            Ok(n) => {
                *wrote_any_byte = true;
                buf = &buf[n..];
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                poll_fd_until(fd, libc::POLLOUT, deadline)?;
            }
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

fn write_frame_until<T: Serialize>(
    stream: &mut UnixStream,
    value: &T,
    deadline: Instant,
    wrote_any_byte: &mut bool,
) -> Result<(), FrameError> {
    let payload = serde_json::to_vec(value)?;
    if payload.is_empty() {
        return Err(FrameError::EmptyFrame);
    }
    if payload.len() > MAX_FRAME_BYTES {
        return Err(FrameError::FrameTooLarge {
            actual: payload.len(),
        });
    }
    let len = u32::try_from(payload.len()).map_err(|_| FrameError::FrameTooLarge {
        actual: payload.len(),
    })?;
    let mut framed = Vec::with_capacity(4 + payload.len());
    framed.extend_from_slice(&len.to_be_bytes());
    framed.extend_from_slice(&payload);
    write_all_until(stream, &framed, deadline, wrote_any_byte)?;
    Ok(())
}

fn read_exact_until(
    stream: &mut UnixStream,
    mut buf: &mut [u8],
    deadline: Instant,
) -> io::Result<()> {
    let fd = stream.as_raw_fd();
    while !buf.is_empty() {
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "RPC deadline exceeded during read",
            ));
        }
        match stream.read(buf) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF while reading broker frame",
                ));
            }
            Ok(n) => {
                buf = &mut buf[n..];
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                poll_fd_until(fd, libc::POLLIN, deadline)?;
            }
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

fn read_frame_until<T: DeserializeOwned>(
    stream: &mut UnixStream,
    deadline: Instant,
) -> Result<T, FrameError> {
    let mut len_buf = [0u8; 4];
    read_exact_until(stream, &mut len_buf, deadline)?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 {
        return Err(FrameError::EmptyFrame);
    }
    if len > MAX_FRAME_BYTES {
        return Err(FrameError::FrameTooLarge { actual: len });
    }
    let mut payload = vec![0u8; len];
    read_exact_until(stream, &mut payload, deadline)?;
    let decoded = serde_json::from_slice(&payload)?;
    Ok(decoded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;

    fn make_verified_listener() -> (tempfile::TempDir, PathBuf, UnixListener) {
        let tmp = tempfile::tempdir().expect("tempdir");
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700))
            .expect("chmod 0700");
        let sock = tmp.path().join("hook.sock");
        let listener = UnixListener::bind(&sock).expect("bind");
        std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600))
            .expect("chmod sock 0600");
        (tmp, sock, listener)
    }

    #[test]
    fn call_within_deadline_bounds_delayed_header_plus_stalled_payload() {
        // R4-H1 regression: server delays 70 ms, sends 4-byte length header, then stalls forever.
        // Total wall time MUST stay strictly bounded by the single 150 ms deadline (not 220-300 ms!).
        let (_tmp, sock, listener) = make_verified_listener();
        let server = thread::spawn(move || {
            let (mut conn, _) = listener.accept().expect("accept");
            let _: RpcRequest = read_frame(&mut conn).expect("read req");
            thread::sleep(Duration::from_millis(70));
            let _ = conn.write_all(&128u32.to_be_bytes());
            let _ = conn.flush();
            thread::sleep(Duration::from_secs(2));
        });

        let client = BrokerClient::new(sock);
        let req = RpcRequest::new(None, CallerClaim::default(), RpcMethod::Ping);
        let started = Instant::now();
        let deadline = started + Duration::from_millis(150);
        let err = client
            .call_within_deadline(&req, deadline)
            .expect_err("delayed header + stalled payload must time out at deadline");
        let elapsed = started.elapsed();

        assert!(
            matches!(err, ClientError::TransportBeforeSend(_)),
            "expected TransportBeforeSend for non-mutating timeout, got {err:?}"
        );
        assert!(
            elapsed < Duration::from_millis(210),
            "total RPC elapsed {} ms exceeded single 150 ms deadline budget!",
            elapsed.as_millis()
        );
        drop(server);
    }

    #[test]
    fn call_within_deadline_bounds_trickled_partial_frame() {
        // R4-H1 regression: server sends header + trickles 1 byte every 25 ms forever.
        // With per-syscall SO_RCVTIMEO each byte would reset the timeout; with a single absolute
        // deadline total wall time MUST stop at ~150 ms and return Uncertain for mutating op_id!
        let (_tmp, sock, listener) = make_verified_listener();
        let server = thread::spawn(move || {
            let (mut conn, _) = listener.accept().expect("accept");
            let _: RpcRequest = read_frame(&mut conn).expect("read req");
            let _ = conn.write_all(&64u32.to_be_bytes());
            for _ in 0..40 {
                if conn.write_all(b"{").is_err() {
                    break;
                }
                let _ = conn.flush();
                thread::sleep(Duration::from_millis(25));
            }
        });

        let client = BrokerClient::new(sock);
        let req = RpcRequest::new(
            Some("op-trickle-1".to_string()),
            CallerClaim::default(),
            RpcMethod::Ping,
        );
        let started = Instant::now();
        let deadline = started + Duration::from_millis(150);
        let err = client
            .call_within_deadline(&req, deadline)
            .expect_err("trickled partial frame must time out at deadline");
        let elapsed = started.elapsed();

        assert!(
            matches!(err, ClientError::Uncertain { ref op_id, .. } if op_id == "op-trickle-1"),
            "expected Uncertain preserving op_id after partial read timeout, got {err:?}"
        );
        assert!(
            elapsed < Duration::from_millis(210),
            "trickled partial frame elapsed {} ms exceeded single 150 ms deadline!",
            elapsed.as_millis()
        );
        drop(server);
    }
}
