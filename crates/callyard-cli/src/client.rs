//! UDS JSON-RPC client with mandatory endpoint verification (`ADR-0005`, `ADR-0008`),
//! explicit pre-send vs post-send error classification (`H5`, `M16`), tight total deadlines
//! (`M10`), and automatic transient-failure retry reusing the exact same client `op_id` (`ADR-0004`).

use std::env;
use std::io;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

use callyard_daemon::{
    BROKER_SOCK_NAME, HOOK_SOCK_NAME, default_runtime_dir, verify_client_endpoint,
};
use callyard_protocol::{
    CallerClaim, FrameError, RpcError, RpcMethod, RpcRequest, RpcResponse, RpcResult, read_frame,
    write_frame,
};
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
    /// Claude's outside-sandbox `PreToolUse` hook (`ADR-0008`).
    pub fn caller_claim_from_env() -> CallerClaim {
        CallerClaim {
            call_ticket: env::var("CALLYARD_CALL_TICKET")
                .ok()
                .filter(|s| !s.is_empty()),
            ..CallerClaim::default()
        }
    }

    /// Executes a single RPC call strictly bounded by total wall-clock `deadline` (used by
    /// fast-path `hook` handlers enforcing the `150 ms` total round-trip budget per `ADR-0004`, `M10`).
    ///
    /// Recomputes remaining budget before BOTH write and read, and surfaces [`ClientError::Uncertain`]
    /// with `op_id` whenever a mutating request fails AFTER writing the frame (`H5`).
    pub fn call_within_deadline(
        &self,
        req: &RpcRequest,
        deadline: Instant,
    ) -> Result<RpcResult, ClientError> {
        let Some(write_rem) = deadline.checked_duration_since(Instant::now()) else {
            return Err(ClientError::TransportBeforeSend(
                "hook budget exceeded before connect".to_string(),
            ));
        };
        verify_client_endpoint(&self.sock_path).map_err(|e| classify_endpoint_err(&e))?;
        let mut stream =
            UnixStream::connect(&self.sock_path).map_err(|e| classify_connect_err(&e))?;
        stream
            .set_write_timeout(Some(write_rem))
            .map_err(|e| ClientError::TransportBeforeSend(e.to_string()))?;

        write_frame(&mut stream, req)
            .map_err(|e| ClientError::TransportBeforeSend(e.to_string()))?;

        // Recompute remaining wall-clock budget strictly BEFORE reading the response (`M10`).
        let Some(read_rem) = deadline.checked_duration_since(Instant::now()) else {
            return Err(post_write_err(
                req,
                "hook budget exceeded after request write",
            ));
        };
        if let Err(e) = stream.set_read_timeout(Some(read_rem)) {
            return Err(post_write_err(req, &e.to_string()));
        }

        let resp: RpcResponse =
            read_frame(&mut stream).map_err(|e| post_write_err(req, &e.to_string()))?;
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
