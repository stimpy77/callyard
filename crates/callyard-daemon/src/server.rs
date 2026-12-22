//! Multi-threaded UDS daemon server (`broker.sock` + `hook.sock` + `plugin.sock`),
//! dual-lane background delivery workers (`operator_priority` + `peer`), startup + periodic
//! retention sweep, Codex `Unknown` reconciliation, and `/tmp` runtime-directory recovery
//! (`ADR-0004`, `ADR-0005`, `ADR-0006`).
//!
//! Strictly ZERO TCP listening ports in v1 (`M0`–`M6`).

use std::collections::HashMap;
use std::fs::{self, File};
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use callyard_harnesses::codex::CodexDeliverer;
use callyard_harnesses::{DeliveryAttemptOutcome, DeliveryDispatch, HarnessDeliverer};
use callyard_protocol::{ErrorCode, RpcError, RpcRequest, RpcResponse, read_frame, write_frame};
use callyard_store::{DeliveryLane, Store};

use crate::broker::{Broker, BrokerConfig, SocketChannel};
use crate::plugin_http::{PluginHub, handle_plugin_http_connection};
use crate::sys::{
    DirIdentity, acquire_daemon_lock, ensure_socket_dir, peer_credentials, prepare_socket_path,
    restrict_socket_permissions, verify_dir_identity,
};
use crate::worker::{DeliveryWorker, StepOutcome};

/// Runtime file names placed inside the `0700` runtime directory (`/tmp/callyard-<uid>/`).
pub const BROKER_SOCK_NAME: &str = "broker.sock";
/// Outside-sandbox hook channel socket (NEVER listed in Claude `allowUnixSockets` or reachable from Codex sandbox).
pub const HOOK_SOCK_NAME: &str = "hook.sock";
/// Claude Code `in-session-plugin` HTTP-over-UDS socket (NEVER listed in Claude `allowUnixSockets`).
pub const PLUGIN_SOCK_NAME: &str = "plugin.sock";
/// Single-instance `flock` lock file placed in persistent `state_dir` (`M7`).
pub const LOCK_FILE_NAME: &str = "daemon.lock";
/// Persistent SQLite state DB file name inside `state_dir`.
pub const DB_FILE_NAME: &str = "callyard.db";

/// Server launch configuration.
pub struct ServerConfig {
    pub runtime_dir: PathBuf,
    pub state_dir: PathBuf,
    pub broker_config: BrokerConfig,
    pub deliverer: Option<Arc<dyn HarnessDeliverer>>,
    pub worker_poll_interval: Duration,
    pub retention_sweep_interval: Duration,
}

impl ServerConfig {
    pub fn with_dirs(runtime_dir: PathBuf, state_dir: PathBuf) -> Self {
        Self {
            runtime_dir,
            state_dir,
            broker_config: BrokerConfig::default(),
            deliverer: None,
            worker_poll_interval: Duration::from_millis(50),
            retention_sweep_interval: Duration::from_secs(3600),
        }
    }
}

/// Running daemon server handle; dropping or calling [`DaemonServer::shutdown`] cleanly stops
/// all listener, worker, and housekeeping threads.
pub struct DaemonServer {
    runtime_dir: PathBuf,
    broker_sock: PathBuf,
    hook_sock: PathBuf,
    plugin_sock: PathBuf,
    broker: Arc<Broker>,
    plugin_hub: Arc<PluginHub>,
    shutdown: Arc<AtomicBool>,
    _lock_file: File,
    threads: Vec<JoinHandle<()>>,
}

impl DaemonServer {
    /// Starts the broker daemon over `broker.sock` (sandbox-allowlisted CLI/ticket RPC),
    /// `hook.sock` (outside-sandbox hook RPC), and `plugin.sock` (Claude `in-session-plugin`
    /// HTTP-over-UDS).
    #[allow(clippy::too_many_lines)]
    pub fn start(cfg: ServerConfig) -> io::Result<Self> {
        let dir_id = ensure_socket_dir(&cfg.runtime_dir)?;

        // Keep `daemon.lock` in persistent `state_dir` (NOT `/tmp` runtime_dir) so `/tmp`
        // deletion/recreation can never allow a second daemon on the same database (`M7`).
        fs::create_dir_all(&cfg.state_dir)?;
        let _ = fs::set_permissions(&cfg.state_dir, fs::Permissions::from_mode(0o700));
        let lock_path = cfg.state_dir.join(LOCK_FILE_NAME);
        let lock_file = acquire_daemon_lock(&lock_path)?;

        let db_path = cfg.state_dir.join(DB_FILE_NAME);
        let store = Arc::new(
            Store::open(&db_path)
                .map_err(|e| io::Error::other(format!("store open failed: {e}")))?,
        );
        let broker = Arc::new(
            Broker::new(Arc::clone(&store), cfg.broker_config)
                .map_err(|e| io::Error::other(format!("broker init failed: {e}")))?,
        );

        // Run retention sweep once immediately on startup (`L1`).
        let _ = broker.store().sweep_retention(broker.now_secs());

        let plugin_hub = Arc::new(PluginHub::default());
        let shutdown = Arc::new(AtomicBool::new(false));

        let broker_sock = cfg.runtime_dir.join(BROKER_SOCK_NAME);
        let hook_sock = cfg.runtime_dir.join(HOOK_SOCK_NAME);
        let plugin_sock = cfg.runtime_dir.join(PLUGIN_SOCK_NAME);

        let rpc_listener = bind_restricted_listener(&broker_sock)?;
        let hook_listener = bind_restricted_listener(&hook_sock)?;
        let plugin_listener = bind_restricted_listener(&plugin_sock)?;

        let mut threads = Vec::new();

        // Thread 1: `broker.sock` JSON-RPC listener + `/tmp` runtime-dir deletion recovery (`ADR-0005`).
        {
            let rt_dir = cfg.runtime_dir.clone();
            let sock_path = broker_sock.clone();
            let broker_c = Arc::clone(&broker);
            let shut = Arc::clone(&shutdown);
            threads.push(thread::spawn(move || {
                run_rpc_accept_loop(
                    rpc_listener,
                    SocketChannel::Broker,
                    &rt_dir,
                    &sock_path,
                    dir_id,
                    &broker_c,
                    &shut,
                );
            }));
        }

        // Thread 2: `hook.sock` outside-sandbox hook JSON-RPC listener (`H1`).
        {
            let rt_dir = cfg.runtime_dir.clone();
            let sock_path = hook_sock.clone();
            let broker_c = Arc::clone(&broker);
            let shut = Arc::clone(&shutdown);
            threads.push(thread::spawn(move || {
                run_rpc_accept_loop(
                    hook_listener,
                    SocketChannel::Hook,
                    &rt_dir,
                    &sock_path,
                    dir_id,
                    &broker_c,
                    &shut,
                );
            }));
        }

        // Thread 3: `plugin.sock` HTTP-over-UDS listener for Claude `in-session-plugin` (`ADR-0006`).
        {
            let rt_dir = cfg.runtime_dir.clone();
            let sock_path = plugin_sock.clone();
            let broker_c = Arc::clone(&broker);
            let hub_c = Arc::clone(&plugin_hub);
            let shut = Arc::clone(&shutdown);
            threads.push(thread::spawn(move || {
                run_plugin_accept_loop(
                    plugin_listener,
                    &rt_dir,
                    &sock_path,
                    dir_id,
                    &broker_c,
                    &hub_c,
                    &shut,
                );
            }));
        }

        let deliverer: Arc<dyn HarnessDeliverer> = cfg.deliverer.unwrap_or_else(|| {
            Arc::new(CompositeDeliverer {
                claude: Arc::clone(&plugin_hub),
                codex: CodexDeliverer::default(),
            })
        });

        // Thread 4: Dedicated `operator_priority` (Type-5) worker (`H3` — never blocked by peer mail!).
        {
            let worker = DeliveryWorker::new(
                Arc::clone(broker.store()),
                Arc::clone(broker.barrier()),
                Arc::clone(&deliverer),
                format!("daemon-priority-worker-{}", broker.daemon_gen()),
                broker.daemon_gen(),
            )
            .with_clock(Arc::clone(broker.clock()))
            .with_probe(Arc::clone(broker.probe()))
            .with_lane_filter(Some(DeliveryLane::OperatorPriority));
            let broker_c = Arc::clone(&broker);
            let shut = Arc::clone(&shutdown);
            let poll = cfg.worker_poll_interval;
            threads.push(thread::spawn(move || {
                while !shut.load(Ordering::SeqCst) {
                    let now = broker_c.now_secs();
                    match worker.step_once(now) {
                        Ok(StepOutcome::Idle) | Err(_) => thread::sleep(poll),
                        Ok(_) => {}
                    }
                }
            }));
        }

        // Thread 5: `peer` lane worker + periodic retention sweep (`H3`, `H-B` — NEVER runs Codex reconcile!).
        {
            let worker = DeliveryWorker::new(
                Arc::clone(broker.store()),
                Arc::clone(broker.barrier()),
                deliverer,
                format!("daemon-peer-worker-{}", broker.daemon_gen()),
                broker.daemon_gen(),
            )
            .with_clock(Arc::clone(broker.clock()))
            .with_probe(Arc::clone(broker.probe()))
            .with_lane_filter(Some(DeliveryLane::Peer));
            let broker_c = Arc::clone(&broker);
            let shut = Arc::clone(&shutdown);
            let poll = cfg.worker_poll_interval;
            let sweep_every = cfg.retention_sweep_interval;
            threads.push(thread::spawn(move || {
                let mut last_sweep = Instant::now();
                while !shut.load(Ordering::SeqCst) {
                    let now = broker_c.now_secs();
                    match worker.step_once(now) {
                        Ok(StepOutcome::Idle) | Err(_) => thread::sleep(poll),
                        Ok(_) => {}
                    }
                    if last_sweep.elapsed() >= sweep_every {
                        let _ = broker_c.store().sweep_retention(broker_c.now_secs());
                        last_sweep = Instant::now();
                    }
                }
            }));
        }

        // Thread 6: Dedicated Codex `Unknown` reconciliation thread with per-delivery exponential
        // backoff, hard attempt cap, and 1 WS connection per session (`H-B`).
        {
            let broker_c = Arc::clone(&broker);
            let shut = Arc::clone(&shutdown);
            threads.push(thread::spawn(move || {
                run_codex_reconcile_loop(&broker_c, &shut);
            }));
        }

        Ok(Self {
            runtime_dir: cfg.runtime_dir,
            broker_sock,
            hook_sock,
            plugin_sock,
            broker,
            plugin_hub,
            shutdown,
            _lock_file: lock_file,
            threads,
        })
    }

    pub fn runtime_dir(&self) -> &Path {
        &self.runtime_dir
    }

    pub fn broker_sock(&self) -> &Path {
        &self.broker_sock
    }

    pub fn hook_sock(&self) -> &Path {
        &self.hook_sock
    }

    pub fn plugin_sock(&self) -> &Path {
        &self.plugin_sock
    }

    pub fn broker(&self) -> &Arc<Broker> {
        &self.broker
    }

    pub fn plugin_hub(&self) -> &Arc<PluginHub> {
        &self.plugin_hub
    }

    /// Signals shutdown, joins background threads, and removes socket files cleanly.
    pub fn shutdown(mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        self.plugin_hub.signal_shutdown();
        for handle in self.threads.drain(..) {
            let _ = handle.join();
        }
        let _ = fs::remove_file(&self.broker_sock);
        let _ = fs::remove_file(&self.hook_sock);
        let _ = fs::remove_file(&self.plugin_sock);
    }
}

impl Drop for DaemonServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        self.plugin_hub.signal_shutdown();
        for handle in self.threads.drain(..) {
            let _ = handle.join();
        }
        let _ = fs::remove_file(&self.broker_sock);
        let _ = fs::remove_file(&self.hook_sock);
        let _ = fs::remove_file(&self.plugin_sock);
    }
}

struct CompositeDeliverer {
    claude: Arc<PluginHub>,
    codex: CodexDeliverer,
}

impl HarnessDeliverer for CompositeDeliverer {
    fn deliver(&self, dispatch: &DeliveryDispatch) -> DeliveryAttemptOutcome {
        self.deliver_with_handoff(dispatch, Box::new(|| {}))
    }

    fn deliver_with_handoff(
        &self,
        dispatch: &DeliveryDispatch,
        on_handoff_initiated: Box<dyn FnOnce() + Send>,
    ) -> DeliveryAttemptOutcome {
        match dispatch.harness.as_str() {
            "claude" => self
                .claude
                .deliver_with_handoff(dispatch, on_handoff_initiated),
            "codex" => self
                .codex
                .deliver_with_handoff(dispatch, on_handoff_initiated),
            other => {
                on_handoff_initiated();
                DeliveryAttemptOutcome::RetryableError {
                    reason: format!("no native deliverer registered for harness `{other}` in M2a"),
                    retry_after_secs: 10,
                }
            }
        }
    }
}

/// Maximum bounded reconciliation probes per `Unknown` Codex delivery before giving up (`H-B`).
const MAX_RECONCILE_ATTEMPTS: u32 = 8;

/// Dedicated background loop reconciling `Unknown` Codex deliveries against active `app-server`
/// sockets with ONE WebSocket connection per session and exponential backoff (`5s..120s`, cap `8`)
/// so a hung Codex app-server can NEVER stall peer or operator-priority delivery workers (`H-B`, `H12`).
#[allow(clippy::too_many_lines)]
fn run_codex_reconcile_loop(broker: &Arc<Broker>, shutdown: &Arc<AtomicBool>) {
    let mut backoff_state: HashMap<String, (u32, Instant)> = HashMap::new();
    let codex_deliverer = CodexDeliverer::default();
    let mut last_tick = Instant::now();

    while !shutdown.load(Ordering::SeqCst) {
        if last_tick.elapsed() < Duration::from_secs(5) {
            thread::sleep(Duration::from_millis(200));
            continue;
        }
        last_tick = Instant::now();

        let Ok(members) = broker.store().list_members() else {
            continue;
        };
        let now_inst = Instant::now();
        let mut active_unknown_ids = Vec::new();

        for m in members {
            if shutdown.load(Ordering::SeqCst) {
                break;
            }
            if m.harness != "codex" {
                continue;
            }
            let Ok(unknowns) = broker
                .store()
                .list_unknown_deliveries_for_conversation(&m.conversation_id)
            else {
                continue;
            };
            if unknowns.is_empty() {
                continue;
            }
            let Ok(Some(att)) = broker
                .store()
                .get_active_attachment_by_native("codex", &m.native_session_id)
            else {
                continue;
            };
            let Some(sock) = att
                .endpoint_meta
                .get("app_server_sock")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
            else {
                continue;
            };

            let mut due_targets: Vec<(String, String)> = Vec::new();
            let mut by_id: HashMap<String, callyard_store::DeliveryRecord> = HashMap::new();
            for dlv in unknowns {
                active_unknown_ids.push(dlv.delivery_id.clone());
                let entry = backoff_state
                    .entry(dlv.delivery_id.clone())
                    .or_insert((0, now_inst));
                if entry.0 >= MAX_RECONCILE_ATTEMPTS || now_inst < entry.1 {
                    continue;
                }
                let Some(attempt_id) = dlv
                    .uncertain_attempt_id
                    .as_deref()
                    .or(dlv.attempt_id.as_deref())
                else {
                    continue;
                };
                if dlv.rendered_envelope_sha256.is_none() {
                    continue;
                }
                // Advance attempt counter & exponential backoff BEFORE network I/O.
                entry.0 += 1;
                let delay_secs = (5u64 << (entry.0.saturating_sub(1).min(5))).min(120);
                entry.1 = now_inst + Duration::from_secs(delay_secs);
                due_targets.push((dlv.delivery_id.clone(), attempt_id.to_string()));
                by_id.insert(dlv.delivery_id.clone(), dlv);
            }

            if due_targets.is_empty() {
                continue;
            }

            // ONE WebSocket connection per Codex session for all due unknowns (`H-B`).
            if let Ok(matches) = codex_deliverer.reconcile_session_unknowns(
                Path::new(sock),
                &m.native_session_id,
                &due_targets,
            ) {
                for (delivery_id, attempt_id, corr) in matches {
                    if let Some(dlv) = by_id.get(&delivery_id)
                        && let Some(ref env_sha) = dlv.rendered_envelope_sha256
                        && broker
                            .store()
                            .observe_delivery_attempt(
                                &delivery_id,
                                &attempt_id,
                                &m.conversation_id,
                                dlv.recipient_epoch,
                                &corr,
                                env_sha,
                                broker.now_secs(),
                            )
                            .is_ok()
                    {
                        backoff_state.remove(&delivery_id);
                    }
                }
            }
        }

        // Prune backoff entries for deliveries that are no longer `Unknown`.
        backoff_state.retain(|id, _| active_unknown_ids.contains(id));
    }
}

fn bind_restricted_listener(sock_path: &Path) -> io::Result<UnixListener> {
    prepare_socket_path(sock_path)?;
    let listener = UnixListener::bind(sock_path)?;
    restrict_socket_permissions(sock_path)?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}

#[allow(clippy::too_many_arguments)]
fn run_rpc_accept_loop(
    mut listener: UnixListener,
    channel: SocketChannel,
    rt_dir: &Path,
    sock_path: &Path,
    mut dir_id: DirIdentity,
    broker: &Arc<Broker>,
    shutdown: &Arc<AtomicBool>,
) {
    let mut last_dir_check = Instant::now();
    while !shutdown.load(Ordering::SeqCst) {
        if last_dir_check.elapsed() >= Duration::from_secs(2) {
            last_dir_check = Instant::now();
            if (!verify_dir_identity(rt_dir, dir_id) || !sock_path.exists())
                && let Ok(new_id) = ensure_socket_dir(rt_dir)
                && let Ok(new_listener) = bind_restricted_listener(sock_path)
            {
                listener = new_listener;
                dir_id = new_id;
            }
        }

        match listener.accept() {
            Ok((stream, _)) => {
                let broker_c = Arc::clone(broker);
                thread::spawn(move || {
                    handle_rpc_connection(stream, channel, &broker_c);
                });
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(20));
            }
            Err(_) => {
                thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

fn run_plugin_accept_loop(
    mut listener: UnixListener,
    rt_dir: &Path,
    sock_path: &Path,
    mut dir_id: DirIdentity,
    broker: &Arc<Broker>,
    hub: &Arc<PluginHub>,
    shutdown: &Arc<AtomicBool>,
) {
    let mut last_dir_check = Instant::now();
    while !shutdown.load(Ordering::SeqCst) {
        if last_dir_check.elapsed() >= Duration::from_secs(2) {
            last_dir_check = Instant::now();
            if (!verify_dir_identity(rt_dir, dir_id) || !sock_path.exists())
                && let Ok(new_id) = ensure_socket_dir(rt_dir)
                && let Ok(new_listener) = bind_restricted_listener(sock_path)
            {
                listener = new_listener;
                dir_id = new_id;
            }
        }

        match listener.accept() {
            Ok((stream, _)) => {
                let broker_c = Arc::clone(broker);
                let hub_c = Arc::clone(hub);
                let shut_c = Arc::clone(shutdown);
                thread::spawn(move || {
                    handle_plugin_http_connection(stream, &broker_c, &hub_c, &shut_c);
                });
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(20));
            }
            Err(_) => {
                thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

fn handle_rpc_connection(mut stream: UnixStream, channel: SocketChannel, broker: &Arc<Broker>) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

    let Ok(peer) = peer_credentials(&stream) else {
        return;
    };

    let req: RpcRequest = match read_frame(&mut stream) {
        Ok(r) => r,
        Err(err) => {
            let resp = RpcResponse::failure(
                None,
                RpcError::new(ErrorCode::BadRequest, format!("invalid RPC frame: {err}")),
            );
            let _ = write_frame(&mut stream, &resp);
            return;
        }
    };

    let resp = broker.handle_request_on(channel, peer, &req);
    let _ = write_frame(&mut stream, &resp);
}
