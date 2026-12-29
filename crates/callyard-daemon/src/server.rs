//! Multi-threaded UDS daemon server (`broker.sock` + `hook.sock` + `plugin.sock`),
//! dual-lane background delivery workers (`operator_priority` + `peer`), startup + periodic
//! retention sweep, Codex `Unknown` reconciliation, and `/tmp` runtime-directory recovery
//! (`ADR-0004`, `ADR-0005`, `ADR-0006`).
//!
//! Strictly ZERO TCP listening ports in v1 (`M0`–`M6`).

use std::collections::HashMap;
use std::env;
use std::fs::{self, File};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use callyard_harnesses::agy::AgyDeliverer;
use callyard_harnesses::codex::CodexDeliverer;
use callyard_harnesses::devin::DevinDeliverer;
use callyard_harnesses::{DeliveryAttemptOutcome, DeliveryDispatch, HarnessDeliverer};
use callyard_hosts::CommandRunner;
use callyard_notify::{
    AlertSoundPolicy, MacOsOsFallbackOnlyNotifier, MacOsSwiftNotifier, NotifierBackend,
};
use callyard_protocol::{
    ErrorCode, EventStreamPacket, RpcError, RpcMethod, RpcRequest, RpcResponse, RpcResult,
    read_frame, write_frame,
};
use callyard_store::{DeliveryLane, Store};

use crate::broker::{Broker, BrokerConfig, SocketChannel};
use crate::event_runner::{
    DEFAULT_EVENT_STREAM_CAPACITY, EventCommandRunner, EventStreamHub, MAX_CONCURRENT_EVENT_CMDS,
};
use crate::plugin_http::{PluginHub, handle_plugin_http_connection};
use crate::restarts::RestartEngine;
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
    pub notifier: Option<Arc<dyn NotifierBackend>>,
    pub restart_engine: Option<Arc<RestartEngine>>,
    pub host_runner: Option<Arc<dyn CommandRunner>>,
    pub event_stream_capacity: usize,
    pub worker_poll_interval: Duration,
    pub retention_sweep_interval: Duration,
    pub restart_poll_interval: Duration,
}

impl ServerConfig {
    pub fn with_dirs(runtime_dir: PathBuf, state_dir: PathBuf) -> Self {
        Self {
            runtime_dir,
            state_dir,
            broker_config: BrokerConfig::default(),
            deliverer: None,
            notifier: None,
            restart_engine: None,
            host_runner: None,
            event_stream_capacity: DEFAULT_EVENT_STREAM_CAPACITY,
            worker_poll_interval: Duration::from_millis(50),
            retention_sweep_interval: Duration::from_secs(3600),
            restart_poll_interval: Duration::from_secs(1),
        }
    }
}

/// Running daemon server handle; dropping or calling [`DaemonServer::shutdown`] cleanly stops
/// all listener, worker, event-command, and housekeeping threads.
pub struct DaemonServer {
    runtime_dir: PathBuf,
    broker_sock: PathBuf,
    hook_sock: PathBuf,
    plugin_sock: PathBuf,
    broker: Arc<Broker>,
    plugin_hub: Arc<PluginHub>,
    event_runner: Arc<EventCommandRunner>,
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
        let event_hub = Arc::new(EventStreamHub::with_capacity(cfg.event_stream_capacity));
        let event_runner = EventCommandRunner::start(
            Arc::clone(&store),
            Arc::clone(&event_hub),
            MAX_CONCURRENT_EVENT_CMDS,
        );
        let mut broker_raw = Broker::new(Arc::clone(&store), cfg.broker_config)
            .map_err(|e| io::Error::other(format!("broker init failed: {e}")))?
            .with_event_hub(event_hub)
            .with_event_runner(Arc::clone(&event_runner))
            .with_focus_context(env::current_exe().ok(), Some(cfg.runtime_dir.clone()))
            .with_state_dir(Some(cfg.state_dir.clone()));

        if let Some(notifier) = cfg.notifier {
            broker_raw = broker_raw.with_notifier(notifier);
        } else {
            let discovered_app = env::var("CALLYARD_NOTIFIER_APP")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
                .or_else(|| {
                    env::var("HOME")
                        .ok()
                        .map(|h| {
                            PathBuf::from(h).join(".local/share/callyard/CallyardNotifier.app")
                        })
                        .filter(|p| p.exists())
                });
            if let Some(app_path) = discovered_app {
                let sound_policy = env::var("CALLYARD_URGENT_SOUND")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                    .map(|raw| AlertSoundPolicy::parse(&raw))
                    .or_else(|| {
                        store
                            .get_alert_config(broker_raw.now_secs())
                            .ok()
                            .map(|ac| AlertSoundPolicy::parse(&ac.urgent_sound))
                    })
                    .unwrap_or_default();
                if let Ok(swift_notifier) = MacOsSwiftNotifier::new(app_path, sound_policy) {
                    broker_raw = broker_raw.with_notifier(Arc::new(swift_notifier));
                } else if cfg!(target_os = "macos") {
                    broker_raw = broker_raw.with_notifier(Arc::new(MacOsOsFallbackOnlyNotifier));
                }
            } else if cfg!(target_os = "macos") {
                broker_raw = broker_raw.with_notifier(Arc::new(MacOsOsFallbackOnlyNotifier));
            }
        }
        if let Some(engine) = cfg.restart_engine {
            broker_raw = broker_raw.with_restart_engine(engine);
        }
        if let Some(runner) = cfg.host_runner {
            broker_raw = broker_raw.with_host_runner(runner);
        }

        let broker = Arc::new(broker_raw);

        // Bind sockets FIRST so potentially slow/wedged terminal hosts NEVER delay daemon
        // readiness (`M12`). Fast pure-SQLite boot-ID & stale-`--then` startup analysis runs
        // synchronously (<1 ms) immediately after sockets are bound; host-CLI probes and retention
        // sweeps run in the background watchdog thread!
        let plugin_hub = Arc::new(PluginHub::default());
        let shutdown = Arc::new(AtomicBool::new(false));

        let broker_sock = cfg.runtime_dir.join(BROKER_SOCK_NAME);
        let hook_sock = cfg.runtime_dir.join(HOOK_SOCK_NAME);
        let plugin_sock = cfg.runtime_dir.join(PLUGIN_SOCK_NAME);

        let rpc_listener = bind_restricted_listener(&broker_sock)?;
        let hook_listener = bind_restricted_listener(&hook_sock)?;
        let plugin_listener = bind_restricted_listener(&plugin_sock)?;

        let _ = broker.restart_engine().on_daemon_start_fast(&broker);
        // Drain any crash-recovery alert/delivery events committed during `Store::open` / startup (`M5`).
        broker.drain_committed_events();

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
            let hub_check = Arc::clone(&plugin_hub);
            let broker_for_agy = Arc::clone(&broker);
            let probe_for_agy = Arc::clone(broker.probe());
            let agy_deliverer = AgyDeliverer::with_sidecar_and_vault(
                Arc::clone(&plugin_hub) as Arc<dyn HarnessDeliverer>,
                Arc::new(move |conv_id, att_id| {
                    broker_for_agy.resolve_agy_bridge_key(conv_id, att_id, |key| {
                        hub_check.connected_stream_count(key) > 0
                    })
                }),
                broker.agy_creds(),
                Arc::new(move |pid| probe_for_agy.is_pid_alive(pid)),
            );
            Arc::new(CompositeDeliverer {
                plugin_hub: Arc::clone(&plugin_hub),
                codex: CodexDeliverer::default(),
                agy: agy_deliverer,
                devin: DevinDeliverer::default(),
            })
        });

        // Thread 4: Dedicated `operator_priority` (Type-5) worker (`H3`, `H4` — never blocked by
        // peer mail and reconciles sleep offsets before any expiry/claim/commit!).
        {
            let broker_rec = Arc::clone(&broker);
            let broker_ev = Arc::clone(&broker);
            let worker = DeliveryWorker::new(
                Arc::clone(broker.store()),
                Arc::clone(broker.barrier()),
                Arc::clone(&deliverer),
                format!("daemon-priority-worker-{}", broker.daemon_gen()),
                broker.daemon_gen(),
            )
            .with_clock(Arc::clone(broker.clock()))
            .with_probe(Arc::clone(broker.probe()))
            .with_sleep_reconciler(Arc::new(move || {
                broker_rec.ensure_sleep_reconciled().map(|_| ())
            }))
            .with_event_notifier(Arc::new(move || {
                broker_ev.drain_committed_events();
            }))
            .with_lane_filter(Some(DeliveryLane::OperatorPriority));
            let broker_c = Arc::clone(&broker);
            let shut = Arc::clone(&shutdown);
            let poll = cfg.worker_poll_interval;
            threads.push(thread::spawn(move || {
                while !shut.load(Ordering::SeqCst) {
                    let now = broker_c.now_secs();
                    match worker.step_once(now) {
                        Ok(StepOutcome::Idle) | Err(_) => sleep_interruptible(&shut, poll),
                        Ok(_) => {}
                    }
                }
            }));
        }

        // Thread 5: `peer` lane worker + periodic retention sweep (`H3`, `H4`, `H-B`).
        {
            let broker_rec = Arc::clone(&broker);
            let broker_ev = Arc::clone(&broker);
            let worker = DeliveryWorker::new(
                Arc::clone(broker.store()),
                Arc::clone(broker.barrier()),
                deliverer,
                format!("daemon-peer-worker-{}", broker.daemon_gen()),
                broker.daemon_gen(),
            )
            .with_clock(Arc::clone(broker.clock()))
            .with_probe(Arc::clone(broker.probe()))
            .with_sleep_reconciler(Arc::new(move || {
                broker_rec.ensure_sleep_reconciled().map(|_| ())
            }))
            .with_event_notifier(Arc::new(move || {
                broker_ev.drain_committed_events();
            }))
            .with_lane_filter(Some(DeliveryLane::Peer));
            let broker_c = Arc::clone(&broker);
            let shut = Arc::clone(&shutdown);
            let poll = cfg.worker_poll_interval;
            let sweep_every = cfg.retention_sweep_interval;
            let sweep_state_dir = cfg.state_dir.clone();
            threads.push(thread::spawn(move || {
                let mut last_sweep = Instant::now();
                while !shut.load(Ordering::SeqCst) {
                    let now = broker_c.now_secs();
                    match worker.step_once(now) {
                        Ok(StepOutcome::Idle) | Err(_) => sleep_interruptible(&shut, poll),
                        Ok(_) => {}
                    }
                    if last_sweep.elapsed() >= sweep_every
                        && broker_c.ensure_sleep_reconciled().is_ok()
                    {
                        let sweep_now = broker_c.now_secs();
                        if let Ok(summary) = broker_c.store().sweep_retention(sweep_now) {
                            let _ = Store::sweep_old_log_files(
                                &sweep_state_dir,
                                summary.retention_days,
                                sweep_now,
                            );
                        }
                        let _ = broker_c.store().sweep_gone_members(sweep_now);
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

        // Thread 7: Post-bind startup host/retention sweep + sleep-aware clock, terminal host
        // lifecycle (`cmux2`/`rex`/`tmux`), and post-boot 10-minute `brb` watchdog (`M3-02`, `M12`).
        {
            let broker_c = Arc::clone(&broker);
            let shut = Arc::clone(&shutdown);
            let poll = cfg.restart_poll_interval.max(Duration::from_millis(50));
            let startup_state_dir = cfg.state_dir.clone();
            threads.push(thread::spawn(move || {
                if !shut.load(Ordering::SeqCst) {
                    let _ = broker_c.restart_engine().probe_now(&broker_c);
                }
                let startup_now = broker_c.now_secs();
                if let Ok(summary) = broker_c.store().sweep_retention(startup_now) {
                    let _ = Store::sweep_old_log_files(
                        &startup_state_dir,
                        summary.retention_days,
                        startup_now,
                    );
                }
                let _ = broker_c.store().sweep_gone_members(startup_now);
                let mut last_tick = Instant::now();
                let mut last_event_drain = Instant::now();
                while !shut.load(Ordering::SeqCst) {
                    if last_event_drain.elapsed() >= Duration::from_millis(250) {
                        last_event_drain = Instant::now();
                        broker_c.drain_committed_events();
                    }
                    if last_tick.elapsed() >= poll {
                        last_tick = Instant::now();
                        let tick_now = broker_c.now_secs();
                        // Periodically settle stale `agy-preinv-fallback` `attempting` rows (>90s)
                        // independently of future harness turns (`Astra H2`, `Opus H2`) and prune
                        // dead-PID RAM-only Antigravity LS credentials (`Opus M2`, `Astra M6`).
                        let _ = broker_c
                            .store()
                            .settle_stale_agy_fallback_deliveries(tick_now);
                        let _ = broker_c.prune_dead_agy_credentials();
                        let _ = broker_c.restart_engine().tick(&broker_c);
                    } else {
                        thread::sleep(Duration::from_millis(50));
                    }
                }
            }));
        }

        // Start durable alert dispatcher so any recovered `'queued'` alerts left by a prior crash
        // are dispatched automatically with the production notifier/host runner (`Add-H2`).
        broker.start_alert_dispatcher();

        Ok(Self {
            runtime_dir: cfg.runtime_dir,
            broker_sock,
            hook_sock,
            plugin_sock,
            broker,
            plugin_hub,
            event_runner,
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

    /// Signals shutdown, joins RPC/worker producers FIRST (stopping new alert admission), then
    /// drains the durable alert dispatcher cleanly before removing socket files (`Add-H2`).
    pub fn shutdown(mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        self.plugin_hub.signal_shutdown();
        self.broker.event_hub().signal_shutdown();
        for handle in self.threads.drain(..) {
            let _ = handle.join();
        }
        self.broker
            .shutdown_alert_dispatches(Duration::from_secs(5));
        self.event_runner.shutdown();
        let _ = fs::remove_file(&self.broker_sock);
        let _ = fs::remove_file(&self.hook_sock);
        let _ = fs::remove_file(&self.plugin_sock);
    }
}

impl Drop for DaemonServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        self.plugin_hub.signal_shutdown();
        self.broker.event_hub().signal_shutdown();
        for handle in self.threads.drain(..) {
            let _ = handle.join();
        }
        self.broker
            .shutdown_alert_dispatches(Duration::from_secs(5));
        self.event_runner.shutdown();
        let _ = fs::remove_file(&self.broker_sock);
        let _ = fs::remove_file(&self.hook_sock);
        let _ = fs::remove_file(&self.plugin_sock);
    }
}

struct CompositeDeliverer {
    plugin_hub: Arc<PluginHub>,
    codex: CodexDeliverer,
    agy: AgyDeliverer,
    devin: DevinDeliverer,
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
            "claude" | "pi" | "omp" | "opencode" => self
                .plugin_hub
                .deliver_with_handoff(dispatch, on_handoff_initiated),
            "codex" => self
                .codex
                .deliver_with_handoff(dispatch, on_handoff_initiated),
            "agy" => self
                .agy
                .deliver_with_handoff(dispatch, on_handoff_initiated),
            "devin" => self
                .devin
                .deliver_with_handoff(dispatch, on_handoff_initiated),
            other => {
                on_handoff_initiated();
                DeliveryAttemptOutcome::RetryableError {
                    reason: format!("no native deliverer registered for harness `{other}`"),
                    retry_after_secs: 10,
                }
            }
        }
    }
}

fn sleep_interruptible(shutdown: &AtomicBool, duration: Duration) {
    let deadline = Instant::now() + duration;
    while !shutdown.load(Ordering::SeqCst) {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        thread::sleep((deadline - now).min(Duration::from_millis(50)));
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
                        broker.drain_committed_events();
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

/// Blocks until `listener` has a pending connection or `timeout_ms` elapses using `libc::poll`,
/// delivering sub-millisecond RPC/hook accept latency (immune to macOS background timer coalescing)
/// while reducing idle daemon wakeups vs fixed-sleep polling.
#[allow(unsafe_code)]
fn poll_listener_readable(listener: &UnixListener, timeout_ms: libc::c_int) {
    let mut pfd = libc::pollfd {
        fd: listener.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: `pfd` is a valid stack-allocated `pollfd` array of length 1 for `listener`.
    let rc = unsafe { libc::poll(&raw mut pfd, 1, timeout_ms) };
    if rc < 0 && io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
        thread::sleep(Duration::from_millis(20));
    }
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
                let shut_c = Arc::clone(shutdown);
                thread::spawn(move || {
                    handle_rpc_connection(stream, channel, &broker_c, &shut_c);
                });
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                poll_listener_readable(&listener, 100);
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
                poll_listener_readable(&listener, 100);
            }
            Err(_) => {
                thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

#[allow(clippy::too_many_lines)]
fn handle_rpc_connection(
    mut stream: UnixStream,
    channel: SocketChannel,
    broker: &Arc<Broker>,
    shutdown: &Arc<AtomicBool>,
) {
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

    // Authorized operator live event stream (`M2b-05`): strictly `broker.sock` + outside operator.
    if matches!(req.method, RpcMethod::StreamEvents { .. }) {
        if channel != SocketChannel::Broker {
            let resp = RpcResponse::failure(
                req.op_id.clone(),
                RpcError::new(
                    ErrorCode::Forbidden,
                    "StreamEvents is only permitted on broker.sock from verified outside operators",
                ),
            );
            let _ = write_frame(&mut stream, &resp);
            return;
        }
        let stream_principal = match broker.authorize_operator_event_stream(peer, &req) {
            Ok(p) => p,
            Err(err) => {
                let resp = RpcResponse::failure(req.op_id.clone(), err);
                let _ = write_frame(&mut stream, &resp);
                return;
            }
        };
        let RpcMethod::StreamEvents { after_seq } = req.method else {
            unreachable!();
        };

        // Subscribe to the live hub BEFORE reading the catch-up window so zero events are missed
        // across the catch-up -> live tail transition (`M4`). Tag Companion streams so revoking
        // Companion trust immediately terminates active streams (`ADR-0012` §4, `B1`).
        let sub = broker
            .event_hub()
            .subscribe_with_kind(stream_principal.is_companion());

        // `H4` revocation TOCTOU guard: re-verify enrolled Companion trust generation AFTER
        // registering the subscription so a revoke/rotation that raced between auth and subscribe
        // can NEVER leave a live stream surviving!
        if let Some(auth_gen) = stream_principal.companion_trust_generation()
            && !broker.is_companion_trust_still_valid(auth_gen)
        {
            let resp = RpcResponse::failure(
                req.op_id.clone(),
                RpcError::new(
                    ErrorCode::Forbidden,
                    "Companion trust was revoked or rotated before stream subscription completed",
                ),
            );
            let _ = write_frame(&mut stream, &resp);
            return;
        }

        let (first_page, latest_seq, gap_dropped) =
            match broker.store().poll_event_log(after_seq, 100) {
                Ok(v) => v,
                Err(err) => {
                    let resp = RpcResponse::failure(
                        req.op_id.clone(),
                        RpcError::new(ErrorCode::Internal, err.to_string()),
                    );
                    let _ = write_frame(&mut stream, &resp);
                    return;
                }
            };

        // Send a lightweight initial `EventPollResult` (empty `events` array so the initial
        // handshake can NEVER exceed `MAX_FRAME_BYTES`, `M5`), then page ALL catch-up events
        // individually as `EventStreamPacket` frames until fully caught up (`M4`)!
        let init_resp = RpcResponse::success(
            req.op_id.clone(),
            RpcResult::EventPollResult {
                events: Vec::new(),
                latest_seq,
                gap_dropped: 0,
            },
        );
        if write_frame(&mut stream, &init_resp).is_err() {
            return;
        }

        // Allow a 30s write window on live event streams so transiently paused subscribers
        // observe their bounded ring-buffer `Gap` packet instead of dropping at 5s (`R2-L8`).
        let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
        let mut last_sent_seq = after_seq;

        if gap_dropped > 0 {
            if sub.is_closed() || shutdown.load(Ordering::SeqCst) {
                return;
            }
            let first_missed = after_seq.saturating_add(1);
            let last_missed = first_page
                .first()
                .map_or(latest_seq, |e| e.seq.saturating_sub(1));
            let gap_pkt = EventStreamPacket::Gap {
                dropped_count: gap_dropped,
                first_missed_seq: first_missed,
                last_missed_seq: last_missed.max(first_missed),
            };
            if write_frame(&mut stream, &gap_pkt).is_err() {
                return;
            }
            if last_missed > last_sent_seq {
                last_sent_seq = last_missed;
            }
        }

        // Page through the entire persisted catch-up backlog in bounded chunks of 100 (`M4`, `M5`, `H4`).
        let mut page = first_page;
        loop {
            if page.is_empty() || shutdown.load(Ordering::SeqCst) || sub.is_closed() {
                break;
            }
            for ev in page {
                if sub.is_closed() || shutdown.load(Ordering::SeqCst) {
                    return;
                }
                if ev.seq > last_sent_seq {
                    last_sent_seq = ev.seq;
                    if write_frame(&mut stream, &EventStreamPacket::Event(ev)).is_err() {
                        return;
                    }
                }
            }
            if last_sent_seq >= latest_seq || sub.is_closed() {
                break;
            }
            match broker.store().poll_event_log(last_sent_seq, 100) {
                Ok((next_page, _, _)) => page = next_page,
                Err(_) => return,
            }
        }
        let mut last_keepalive = Instant::now();
        while !shutdown.load(Ordering::SeqCst) && !sub.is_closed() {
            if let Some(pkt) = sub.recv_timeout(Duration::from_millis(250)) {
                if sub.is_closed() {
                    return;
                }
                let to_send = match pkt {
                    EventStreamPacket::Event(ev) => {
                        if ev.seq <= last_sent_seq {
                            None
                        } else {
                            last_sent_seq = ev.seq;
                            Some(EventStreamPacket::Event(ev))
                        }
                    }
                    EventStreamPacket::Gap {
                        dropped_count,
                        first_missed_seq,
                        last_missed_seq,
                    } => {
                        // Trim any gap overlap already delivered during SQLite catch-up (`R3-L3`).
                        if last_missed_seq <= last_sent_seq {
                            None
                        } else if first_missed_seq <= last_sent_seq {
                            let adj_first = last_sent_seq.saturating_add(1);
                            let adj_dropped =
                                usize::try_from(last_missed_seq - last_sent_seq).unwrap_or(1);
                            last_sent_seq = last_missed_seq;
                            Some(EventStreamPacket::Gap {
                                dropped_count: adj_dropped,
                                first_missed_seq: adj_first,
                                last_missed_seq,
                            })
                        } else {
                            last_sent_seq = last_missed_seq;
                            Some(EventStreamPacket::Gap {
                                dropped_count,
                                first_missed_seq,
                                last_missed_seq,
                            })
                        }
                    }
                    EventStreamPacket::Keepalive { latest_seq } => {
                        Some(EventStreamPacket::Keepalive { latest_seq })
                    }
                };
                if let Some(outbound) = to_send {
                    if write_frame(&mut stream, &outbound).is_err() {
                        return;
                    }
                    last_keepalive = Instant::now();
                }
            } else if sub.is_closed() {
                return;
            } else if last_keepalive.elapsed() >= Duration::from_secs(5) {
                let ka = EventStreamPacket::Keepalive {
                    latest_seq: last_sent_seq,
                };
                if write_frame(&mut stream, &ka).is_err() {
                    return;
                }
                last_keepalive = Instant::now();
            }
        }
        return;
    }

    let (resp, handoff_permit) = broker.handle_request_with_handoff_on(channel, peer, &req);
    if handoff_permit.is_some() {
        // Bound write duration strictly while holding the dispatch barrier (`Astra H1`).
        let _ = stream.set_write_timeout(Some(Duration::from_millis(50)));
    }
    let write_res = write_frame(&mut stream, &resp);
    drop(handoff_permit);
    if let Err(err) = write_res {
        let fallback = RpcResponse::failure(
            req.op_id.clone(),
            RpcError::new(
                ErrorCode::Internal,
                format!("response framing failed ({err}); try a smaller page limit"),
            ),
        );
        let _ = write_frame(&mut stream, &fallback);
    }
}
