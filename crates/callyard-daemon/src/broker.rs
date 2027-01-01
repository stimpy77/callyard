//! Core broker business logic: speaking-session auth, strict 3-socket channel separation
//! (`broker.sock` vs `hook.sock` vs `plugin.sock`), per-principal ACLs, idempotent mutations,
//! outside-terminal `confirm`, `joinas`/`leave`/`list`/`send`/`reply`/`show`/`op`/`inbox`/`config`,
//! and retention sweeping (`ADR-0004`, `ADR-0007`, `ADR-0008`, `ADR-0009`).

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use callyard_harnesses::STANDING_GUIDANCE;
use callyard_hosts::{
    CommandRunner, FocusOutcome, HostSurfaceLocation, OsCommandRunner, SurfaceValidity,
    TerminalHost, host_for_kind_with_runner,
};
use callyard_notify::{
    AlertSoundPolicy, AlertUrgency, ConfirmationNotice, NoopNotifier, NotifierBackend,
    QuietHoursSpec, RoutedAlertRequest, local_tz_offset_mins, route_human_alert,
};
use callyard_protocol::{
    BrbInitiatorKind, CompanionTrustView, ConfirmationDecisionKind, ErrorCode, EventCmdPolicy,
    FocusedWindowHint, GuardrailMode, PROTOCOL_VERSION, RecipientPreviewView, RecipientTarget,
    ResolvedRecipientSummary, RpcError, RpcMethod, RpcRequest, RpcResponse, RpcResult,
    WatchSnapshot, canonical_request_digest, classify_isolation, parse_recipient_token,
    parse_short_id, sanitize_inline_text, sha256_hex, validate_group_name, validate_member_name,
};
use callyard_store::{
    AttachmentRecord, BrbReplyParams, BrbStartParams, CreateMessageParams, DEFAULT_BRB_WAIT_SECS,
    DEFAULT_BROADCAST_TTL_SECS, DEFAULT_CALL_TICKET_TTL_SECS, DEFAULT_CONFIRMATION_TTL_SECS,
    DEFAULT_IDEMPOTENCY_TTL_SECS, MAX_OWED_RESPONSE_BYTES, MembershipRecord, OwedQueryScope,
    PendingAlertDispatch, PlanAlertParams, RateLimitPolicy, RegisterSessionParams, SenderPrincipal,
    Store, StoreError, TicketConsumeResult, check_rate_limits_for_principal_tx,
    resolve_recipients_with_groups_tx,
};

use crate::auth::{
    ActionClass, AuthDecision, GuardrailState, OperatorSurface, Principal,
    authorize_control_action, companion_rpc_allowed,
};
use crate::companion_auth::{EnrolledCompanionTrust, default_companion_bundle_path};
use crate::event_runner::{EventCommandRunner, EventStreamHub, validate_event_command_spec};
use crate::restarts::{RestartEngine, RestartProbeSummary, host_surface_from_attachment};
use crate::sys::{
    OperatorProbe, OsOperatorProbe, PeerCreds, current_euid, now_epoch_secs, os_awake_uptime_secs,
    os_boot_epoch_secs, os_boot_id,
};
use crate::worker::DispatchBarrier;

/// Unix socket listener channel on which an RPC request arrived (`C2`, `C3`, `H1`).
///
/// - [`SocketChannel::Broker`] (`broker.sock`): allowlisted inside Claude's sandbox; accepts ONLY
///   verified outside operator terminals OR single-use `PreToolUse` call tickets (never `hook_token`,
///   never `origin_kind: "composer"`, never `RegisterSession`/`AuthorizeCall`).
/// - [`SocketChannel::Hook`] (`hook.sock`): NEVER allowlisted inside either sandbox; accepts ONLY
///   outside-sandbox `callyard hook` invocations (`is_self_callyard_binary`) for session registration,
///   ticket minting, lifecycle hooks, and single-use `tool_use_id` Codex relay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocketChannel {
    Broker,
    Hook,
}

/// Injectable wall & sleep-aware OS clock for deterministic TTL, sleep/wake, and reboot tests.
pub trait Clock: Send + Sync {
    fn now_secs(&self) -> i64;

    /// Awake monotonic uptime in seconds since OS boot (pauses across macOS sleep; `M3-02`).
    fn awake_secs(&self) -> i64 {
        self.now_secs()
    }

    /// Kernel boot session UUID (`kern.bootsessionuuid` on macOS; `M3-02`).
    fn boot_id(&self) -> String {
        "default-boot-id".to_string()
    }

    /// OS boot wall-clock epoch timestamp (`kern.boottime` on macOS; distinguishes delayed login!).
    fn boot_epoch_secs(&self) -> i64 {
        0
    }
}

/// Real macOS/POSIX system clock backed by wall clock, `CLOCK_UPTIME_RAW`, `kern.bootsessionuuid`,
/// and `kern.boottime`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_secs(&self) -> i64 {
        now_epoch_secs()
    }

    fn awake_secs(&self) -> i64 {
        os_awake_uptime_secs()
    }

    fn boot_id(&self) -> String {
        os_boot_id()
    }

    fn boot_epoch_secs(&self) -> i64 {
        os_boot_epoch_secs()
    }
}

/// Configuration for initializing a [`Broker`].
pub struct BrokerConfig {
    pub dangerously_skip_guardrails: bool,
    pub operator_probe: Arc<dyn OperatorProbe>,
    pub clock: Arc<dyn Clock>,
}

impl Default for BrokerConfig {
    fn default() -> Self {
        Self {
            dangerously_skip_guardrails: false,
            operator_probe: Arc::new(OsOperatorProbe),
            clock: Arc::new(SystemClock),
        }
    }
}

/// Internal authentication outcome indicating whether a consumed ticket may ONLY serve a
/// read-only cached `idempotency_ops` replay (`H6`).
enum AuthOutcome {
    Ready(Principal),
    ReplayOnly {
        principal: Principal,
        request_digest: String,
    },
}

/// Maximum concurrent GUI OOB confirmation notifier subprocesses (`M7`).
const MAX_INFLIGHT_NOTIFIER_PROMPTS: usize = 4;

/// Maximum characters kept in single-line event-log message previews (`M5`).
const MAX_EVENT_BODY_PREVIEW_CHARS: usize = 256;

fn sanitize_single_line_bounded(raw: &str, max_chars: usize) -> String {
    let clean = sanitize_inline_text(raw);
    let mut out = String::with_capacity(clean.len().min(max_chars + 3));
    let mut truncated = false;
    for (count, ch) in clean.chars().enumerate() {
        if count >= max_chars {
            truncated = true;
            break;
        }
        if ch == '\n' || ch == '\r' || ch == '\t' {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    if truncated {
        out.push_str("...");
    }
    out
}

#[derive(Clone)]
struct AlertDispatcherCtx {
    store: Arc<Store>,
    notifier: Arc<dyn NotifierBackend>,
    host_runner: Arc<dyn CommandRunner>,
    event_hub: Arc<EventStreamHub>,
    clock: Arc<dyn Clock>,
    focus_bin: Option<PathBuf>,
    runtime_dir: Option<PathBuf>,
}

#[derive(Default)]
struct AlertDispatchState {
    pending_signal: bool,
    busy: bool,
    shutting_down: bool,
}

/// Durable SQLite-backed asynchronous alert dispatcher (`H6`, `Add-H2`, `Add-H3`):
/// - All alert admission commits durably to `alerts (route_taken = 'queued')` inside the RPC's
///   idempotent transaction; the dispatcher drains queued rows from SQLite in FIFO order.
/// - Immediately before each external OS/host dispatch, re-reads LIVE mute, quiet hours, sound,
///   and paired-audio config from SQLite (`Add-H3`) and commits `route_taken = 'dispatching'`
///   BEFORE any I/O (`Add-H2`).
/// - On daemon crash/restart, `recover_alerts_on_startup` marks crashed `'dispatching'` rows
///   `'dispatch_uncertain'` (never auto-replayed!) while never-started `'queued'` rows are drained.
struct AlertDispatchPool {
    state: Arc<(Mutex<AlertDispatchState>, Condvar)>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

fn dispatch_claimed_alert(
    ctx: &AlertDispatcherCtx,
    pending: &PendingAlertDispatch,
    live_ac: &callyard_store::AlertConfig,
) {
    const RETRY_MS: [u64; 3] = [15, 45, 100];
    let dispatch_now = ctx.clock.now_secs();
    let tz_off = live_ac
        .quiet_hours_tz_offset_mins
        .unwrap_or_else(|| local_tz_offset_mins(dispatch_now));
    let quiet_hours_active = live_ac
        .quiet_hours_spec
        .as_deref()
        .and_then(|s| QuietHoursSpec::parse(s).ok())
        .is_some_and(|qh| qh.is_active_at(dispatch_now, tz_off));

    let sound_policy = AlertSoundPolicy::parse(&live_ac.urgent_sound);
    let title = if pending.urgent && !quiet_hours_active {
        format!("Callyard URGENT @{}", pending.sender_name)
    } else {
        format!("Callyard @{}", pending.sender_name)
    };

    let live_att = pending.sender_conv_id.as_deref().and_then(|cid| {
        ctx.store
            .get_active_host_attachment_for_conv(cid)
            .ok()
            .flatten()
    });
    let (host_surface, host_box) = match live_att.as_ref() {
        Some(att) => {
            let surf = host_surface_from_attachment(att);
            let h = host_for_kind_with_runner(surf.host_kind, Arc::clone(&ctx.host_runner));
            (Some(surf), Some(h))
        }
        None => (None, None),
    };

    let routed_req = RoutedAlertRequest {
        alert_id: pending.alert_id.clone(),
        sender_name: pending.sender_name.clone(),
        title,
        body: pending.clean_body.clone(),
        urgency: if pending.urgent {
            AlertUrgency::Urgent
        } else {
            AlertUrgency::Normal
        },
        configured_urgent_sound: sound_policy,
        paired_audio_fallback_opt_in: live_ac.paired_audio_fallback,
        quiet_hours_active,
        focus_bin: ctx.focus_bin.clone(),
        focus_runtime_dir: ctx.runtime_dir.clone(),
        resume_cmd: pending.target_resume_cmd.clone(),
        host_surface,
    };

    let outcome = route_human_alert(&routed_req, host_box.as_deref(), ctx.notifier.as_ref());
    let done_now = ctx.clock.now_secs();

    let payload = serde_json::json!({
        "alert_id": pending.alert_id,
        "sender": pending.sender_name,
        "sender_conv_id": pending.sender_conv_id,
        "urgent": pending.urgent,
        "delivered": outcome.delivered,
        "uncertain": outcome.uncertain,
        "route": outcome.route_taken,
        "suppressed_reason": outcome.suppressed_reason,
        "quiet_hours_silenced": outcome.quiet_hours_silenced,
        "paired_audio_fallback_used": outcome.paired_audio_fallback_used,
        "fallback_reason": outcome.fallback_reason,
        "preview": sanitize_single_line_bounded(&pending.clean_body, 120),
    });

    // Atomically persist terminal alert route AND `alert_delivery_completed` in ONE transaction
    // with bounded retries — NEVER publish completion if persistence failed or 0 rows updated (`Add-H2`, `H5`, `M5`)!
    let mut persisted = false;
    for (idx, delay_ms) in RETRY_MS.iter().enumerate() {
        match ctx.store.update_alert_route_with_event(
            &pending.alert_id,
            &outcome.route_taken,
            outcome.suppressed_reason.as_deref(),
            &payload,
            done_now,
        ) {
            Ok(updated) => {
                persisted = updated;
                break;
            }
            Err(err) => {
                if idx + 1 < RETRY_MS.len() {
                    std::thread::sleep(Duration::from_millis(*delay_ms));
                } else {
                    eprintln!(
                        "callyard alert dispatcher failed persisting route `{}` for alert `{}`: {err}",
                        outcome.route_taken, pending.alert_id
                    );
                }
            }
        }
    }
    if persisted {
        let _ = ctx.event_hub.drain_committed_events(&ctx.store);
    }
}

impl AlertDispatchPool {
    fn new() -> Self {
        Self {
            state: Arc::new((Mutex::new(AlertDispatchState::default()), Condvar::new())),
            worker: Mutex::new(None),
        }
    }

    fn ensure_started(&self, ctx: AlertDispatcherCtx) {
        let mut worker_guard = self
            .worker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if worker_guard.is_some() {
            return;
        }
        let state_c = Arc::clone(&self.state);
        if let Ok(handle) = std::thread::Builder::new()
            .name("callyard-alert-dispatch".to_string())
            .spawn(move || {
                loop {
                    {
                        let (lock, cv) = &*state_c;
                        let mut st = lock
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        while !st.pending_signal && !st.shutting_down {
                            st = cv
                                .wait(st)
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                        }
                        if !st.pending_signal && st.shutting_down {
                            break;
                        }
                        st.pending_signal = false;
                        st.busy = true;
                    }

                    let mut claim_retries = 0u8;
                    let mut should_reschedule = false;
                    loop {
                        let claim_now = ctx.clock.now_secs();
                        match ctx.store.claim_next_queued_alert(claim_now) {
                            Ok(Some((pending, live_ac))) => {
                                // Drain any late-mute `alert_suppressed` events committed while
                                // skipping muted rows before claiming this alert (`M5`).
                                let _ = ctx.event_hub.drain_committed_events(&ctx.store);
                                claim_retries = 0;
                                dispatch_claimed_alert(&ctx, &pending, &live_ac);
                            }
                            Ok(None) => {
                                let _ = ctx.event_hub.drain_committed_events(&ctx.store);
                                break;
                            }
                            Err(err) => {
                                eprintln!("callyard alert dispatcher claim error: {err}");
                                claim_retries = claim_retries.saturating_add(1);
                                let backoff_ms = match claim_retries {
                                    1 => 25,
                                    2 => 75,
                                    _ => 150,
                                };
                                std::thread::sleep(Duration::from_millis(backoff_ms));
                                if claim_retries >= 3 {
                                    // Re-arm signal on exit from this burst so a transient DB
                                    // lock never strands queued alerts until the next send or
                                    // restart (`Round 4 LOW`).
                                    should_reschedule = true;
                                    break;
                                }
                            }
                        }
                    }

                    let (lock, cv) = &*state_c;
                    let mut st = lock
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if should_reschedule && !st.shutting_down {
                        st.pending_signal = true;
                    }
                    st.busy = false;
                    cv.notify_all();
                    if st.shutting_down && !st.pending_signal {
                        break;
                    }
                    if should_reschedule && !st.shutting_down {
                        drop(st);
                        std::thread::sleep(Duration::from_millis(200));
                    }
                }
            })
        {
            *worker_guard = Some(handle);
        }
    }

    fn notify(&self, ctx: AlertDispatcherCtx) {
        self.ensure_started(ctx);
        let (lock, cv) = &*self.state;
        let mut st = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        st.pending_signal = true;
        cv.notify_all();
    }

    fn flush(&self) {
        let (lock, cv) = &*self.state;
        let mut st = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while st.pending_signal || st.busy {
            st = cv
                .wait(st)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }

    /// Signals orderly shutdown AFTER producers have stopped, drains remaining queued alerts up to
    /// `timeout`, and joins the background thread cleanly (`Add-H2`).
    fn shutdown_bounded(&self, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        let (lock, cv) = &*self.state;
        {
            let mut st = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            st.shutting_down = true;
            cv.notify_all();
            while st.pending_signal || st.busy {
                let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                    break;
                };
                if rem.is_zero() {
                    break;
                }
                let (next, res) = cv
                    .wait_timeout(st, rem)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                st = next;
                if res.timed_out() {
                    break;
                }
            }
        }
        let idle = {
            let st = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            !st.busy && !st.pending_signal
        };
        if idle
            && let Some(handle) = self
                .worker
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take()
        {
            let _ = handle.join();
        }
    }
}

impl Drop for AlertDispatchPool {
    fn drop(&mut self) {
        self.shutdown_bounded(Duration::from_secs(5));
        if let Some(handle) = self
            .worker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            let _ = handle.join();
        }
    }
}

/// Canonical sorted per-surface lock table (`ADR-0012` §8.1, `M10`).
///
/// Always acquires the table mutex briefly to clone/insert per-surface `Arc<Mutex<()>>` entries,
/// releases the table mutex immediately, and locks entries in strictly sorted key order BEFORE
/// `DispatchBarrier` so a slow `FocusMember` on surface A NEVER blocks hook registration on surface B!
#[derive(Default)]
struct SurfaceLockTable {
    entries: Mutex<HashMap<String, Arc<Mutex<()>>>>,
}

impl SurfaceLockTable {
    fn canonical_key(
        host_kind: Option<&str>,
        host_instance: Option<&str>,
        host_surface: Option<&str>,
        fallback: &str,
    ) -> String {
        match (host_kind, host_instance, host_surface) {
            (Some(k), Some(i), Some(s)) if !k.is_empty() && !i.is_empty() && !s.is_empty() => {
                format!("{k}:{i}:{s}")
            }
            _ => format!("fallback:{fallback}"),
        }
    }

    fn sorted_mutexes(&self, raw_keys: &[String]) -> Vec<Arc<Mutex<()>>> {
        let mut keys: Vec<&str> = raw_keys.iter().map(String::as_str).collect();
        keys.sort_unstable();
        keys.dedup();
        let mut map = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if map.len() > 256 {
            map.retain(|_, v| Arc::strong_count(v) > 1);
        }
        keys.into_iter()
            .map(|k| {
                Arc::clone(
                    map.entry(k.to_string())
                        .or_insert_with(|| Arc::new(Mutex::new(()))),
                )
            })
            .collect()
    }
}

/// In-memory authentication record for a live LS-level `agy` sidecar bridge (`Astra B2`).
/// Stored strictly in daemon RAM (zero fake conversation rows or credentials in SQLite!).
#[derive(Debug, Clone)]
pub struct AgyBridgeAuth {
    pub bridge_id: String,
    pub root_pid: u32,
    pub peer_pid: u32,
    pub token_hash: String,
    pub harness_version: String,
}

/// Thread-safe Callyard broker core shared by the UDS JSON-RPC servers (`broker.sock` +
/// `hook.sock`), the Claude HTTP-over-UDS server (`plugin.sock`), the background delivery workers,
/// the `execve` event command runner, the authorized operator event stream hub, and tests.
pub struct Broker {
    store: Arc<Store>,
    barrier: Arc<DispatchBarrier>,
    guardrails: Mutex<GuardrailState>,
    probe: Arc<dyn OperatorProbe>,
    clock: Arc<dyn Clock>,
    rate_limits: RateLimitPolicy,
    event_hub: Arc<EventStreamHub>,
    event_runner: Option<Arc<EventCommandRunner>>,
    notifier: Arc<dyn NotifierBackend>,
    restart_engine: Arc<RestartEngine>,
    host_runner: Arc<dyn CommandRunner>,
    focus_bin: Option<PathBuf>,
    runtime_dir: Option<PathBuf>,
    state_dir: Option<PathBuf>,
    /// Optional outbound-only `OTel` exporter (`M6-04`: strictly off by default, operator-gated).
    telemetry: std::sync::RwLock<callyard_telemetry::TelemetryExporter>,
    inflight_notifiers: Arc<AtomicUsize>,
    /// Tracks confirmation IDs with an actively waiting, approve-capable OS notification banner
    /// so same-surface terminal approval is refused while the banner is live, yet automatically
    /// unblocks if the banner returns `Unavailable`, `TimedOut`, or was dropped (`R3-Medium2`).
    active_notifier_banners: Arc<Mutex<std::collections::HashSet<String>>>,
    alert_pool: AlertDispatchPool,
    /// Per-surface lock table serializing host-surface registration, async enrichment, and
    /// click-to-focus validation/handoff in canonical sorted key order BEFORE `barrier` (`ADR-0012` §8.1, `M10`).
    surface_locks: Arc<SurfaceLockTable>,
    /// RAM-only vault holding transient `(ANTIGRAVITY_LS_ADDRESS, ANTIGRAVITY_CSRF_TOKEN, root_pid)`
    /// entries strictly in daemon memory — NEVER written to SQLite `callyard.db` (`O-M5`, `Opus M2`).
    agy_creds: callyard_harnesses::agy::AgyCredentialVault,
    /// RAM-only registry of live LS-level `agy` sidecar bridges keyed by `bridge_id` (`Astra B2`).
    agy_bridges: std::sync::RwLock<HashMap<String, AgyBridgeAuth>>,
    daemon_gen: i64,
    expected_uid: u32,
}

/// Verified pending confirmation tuple to be consumed atomically inside the mutation's SQLite tx.
type PendingConsume = (String, String, String);

impl Broker {
    /// Initializes a broker over `store`, bumping `daemon_gen`, running startup crash recovery
    /// (`claimed -> stored`, `attempting -> unknown`), and validating cold-start guardrails.
    pub fn new(store: Arc<Store>, cfg: BrokerConfig) -> Result<Self, StoreError> {
        let now = cfg.clock.now_secs();
        let awake = cfg.clock.awake_secs();
        let daemon_gen = store.bump_daemon_gen()?;
        let _recovery = store.recover_on_startup(daemon_gen, now)?;
        let guardrails = GuardrailState::initialize(
            &store,
            cfg.dangerously_skip_guardrails,
            cfg.operator_probe.as_ref(),
        )?;
        let event_hub = Arc::new(EventStreamHub::default());
        event_hub.seed_from_store(&store);
        let initial_telemetry_policy: callyard_telemetry::TelemetryPolicy = store
            .get_meta_value("telemetry_policy_json")
            .ok()
            .flatten()
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_default();
        let telemetry_exporter =
            callyard_telemetry::TelemetryExporter::from_policy(initial_telemetry_policy)
                .unwrap_or_else(|_| callyard_telemetry::TelemetryExporter::disabled());
        Ok(Self {
            store,
            barrier: Arc::new(DispatchBarrier::new()),
            guardrails: Mutex::new(guardrails),
            probe: cfg.operator_probe,
            clock: cfg.clock,
            rate_limits: RateLimitPolicy::default(),
            event_hub,
            event_runner: None,
            notifier: Arc::new(NoopNotifier),
            restart_engine: Arc::new(RestartEngine::new(now, awake)),
            host_runner: Arc::new(OsCommandRunner),
            focus_bin: None,
            runtime_dir: None,
            state_dir: None,
            telemetry: std::sync::RwLock::new(telemetry_exporter),
            inflight_notifiers: Arc::new(AtomicUsize::new(0)),
            active_notifier_banners: Arc::new(Mutex::new(std::collections::HashSet::new())),
            alert_pool: AlertDispatchPool::new(),
            surface_locks: Arc::new(SurfaceLockTable::default()),
            agy_creds: callyard_harnesses::agy::AgyCredentialVault::new(),
            agy_bridges: std::sync::RwLock::new(HashMap::new()),
            daemon_gen,
            expected_uid: current_euid(),
        })
    }

    fn alert_dispatcher_ctx(&self) -> AlertDispatcherCtx {
        AlertDispatcherCtx {
            store: Arc::clone(&self.store),
            notifier: Arc::clone(&self.notifier),
            host_runner: Arc::clone(&self.host_runner),
            event_hub: Arc::clone(&self.event_hub),
            clock: Arc::clone(&self.clock),
            focus_bin: self.focus_bin.clone(),
            runtime_dir: self.runtime_dir.clone(),
        }
    }

    /// Starts the durable alert dispatcher and wakes it to drain any recovered `'queued'` alerts
    /// left by a prior crash (`Add-H2`).
    pub fn start_alert_dispatcher(&self) {
        self.alert_pool.notify(self.alert_dispatcher_ctx());
    }

    /// Blocks until all background asynchronous alert dispatches have finished updating SQLite
    /// and emitting completion events (used by deterministic tests, `H6`).
    pub fn flush_alert_dispatches(&self) {
        self.alert_pool.flush();
    }

    /// Orderly bounded drain & thread join for the durable alert dispatcher, called AFTER all RPC
    /// producers have exited (`Add-H2`).
    pub fn shutdown_alert_dispatches(&self, timeout: Duration) {
        self.alert_pool.shutdown_bounded(timeout);
    }

    /// Serialized laptop sleep/wake clock reconciliation boundary invoked before deadline-sensitive
    /// reads, writes, expiry, and worker dispatch (`H4`).
    pub fn ensure_sleep_reconciled(&self) -> Result<i64, StoreError> {
        self.restart_engine.reconcile_sleep_if_needed(self)
    }

    #[must_use]
    pub const fn with_rate_limits(mut self, rate_limits: RateLimitPolicy) -> Self {
        self.rate_limits = rate_limits;
        self
    }

    #[must_use]
    pub fn with_event_hub(mut self, event_hub: Arc<EventStreamHub>) -> Self {
        event_hub.seed_from_store(&self.store);
        self.event_hub = event_hub;
        self
    }

    #[must_use]
    pub fn with_event_runner(mut self, event_runner: Arc<EventCommandRunner>) -> Self {
        self.event_runner = Some(event_runner);
        self
    }

    #[must_use]
    pub fn with_notifier(mut self, notifier: Arc<dyn NotifierBackend>) -> Self {
        self.notifier = notifier;
        self
    }

    #[must_use]
    pub fn with_restart_engine(mut self, engine: Arc<RestartEngine>) -> Self {
        self.restart_engine = engine;
        self
    }

    #[must_use]
    pub fn with_host_runner(mut self, runner: Arc<dyn CommandRunner>) -> Self {
        self.host_runner = runner;
        self
    }

    #[must_use]
    pub fn with_focus_context(
        mut self,
        focus_bin: Option<PathBuf>,
        runtime_dir: Option<PathBuf>,
    ) -> Self {
        self.focus_bin = focus_bin;
        self.runtime_dir = runtime_dir;
        self
    }

    #[must_use]
    pub fn with_state_dir(mut self, state_dir: Option<PathBuf>) -> Self {
        self.state_dir = state_dir;
        self
    }

    /// Emits an optional allowlisted telemetry span (zero-cost no-op when disabled, `M6-04`).
    pub fn emit_telemetry(&self, event: &callyard_telemetry::TelemetryEvent) {
        if let Ok(guard) = self.telemetry.read() {
            guard.record(event);
        }
    }

    pub fn notifier(&self) -> &Arc<dyn NotifierBackend> {
        &self.notifier
    }

    pub fn restart_engine(&self) -> &Arc<RestartEngine> {
        &self.restart_engine
    }

    /// Runs cold-start OS boot-ID, stale `--then`, same-boot PID, and post-boot monitor analysis.
    pub fn run_startup_restart_probe(&self) -> RestartProbeSummary {
        self.restart_engine.on_daemon_start(self)
    }

    pub fn store(&self) -> &Arc<Store> {
        &self.store
    }

    pub fn barrier(&self) -> &Arc<DispatchBarrier> {
        &self.barrier
    }

    pub fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    pub fn probe(&self) -> &Arc<dyn OperatorProbe> {
        &self.probe
    }

    pub fn event_hub(&self) -> &Arc<EventStreamHub> {
        &self.event_hub
    }

    /// Returns a handle to the daemon's RAM-only Antigravity LS credential vault (`O-M5`).
    pub fn agy_creds(&self) -> callyard_harnesses::agy::AgyCredentialVault {
        self.agy_creds.clone()
    }

    /// Actively prunes RAM-only Antigravity LS credentials whose owner root PID has exited
    /// (`Opus M2`, `Astra M6`).
    pub fn prune_dead_agy_credentials(&self) -> usize {
        self.agy_creds
            .prune_dead(|pid| self.probe.is_pid_alive(pid))
    }

    /// Drains all committed `event_log` rows newer than the hub's monotonic cursor, publishes
    /// them to live subscribers in strictly ascending `seq` order, and dispatches any matching
    /// operator event commands via `EventStreamHub`'s single post-lock dispatcher (`ADR-0012` §8, `B8`).
    pub fn drain_committed_events(&self) {
        let _ = self.event_hub.drain_committed_events(&self.store);
    }

    /// Atomically drains prior committed events, appends a monotonic `event_log` entry, and
    /// publishes/dispatches everything in strictly monotonic `seq` order (`M4`, `M2b-05`, `B8`).
    pub fn emit_event(
        &self,
        event_kind: &str,
        payload: serde_json::Value,
        now: i64,
    ) -> Option<i64> {
        self.event_hub
            .append_and_publish(&self.store, event_kind, payload, now)
            .map(|entry| entry.seq)
    }

    /// Immediately cancels any waiting `CallyardNotifier` confirmation subprocess (`M8`) and
    /// asynchronously withdraws the delivered OS banner once resolved in Companion or terminal
    /// (`ADR-0012` §5, `I1`).
    fn spawn_withdraw_notification(&self, id: &str) {
        if id.trim().is_empty() {
            return;
        }
        self.notifier.cancel_confirmation(id);
        let notifier = Arc::clone(&self.notifier);
        let id_owned = id.to_string();
        std::thread::spawn(move || {
            notifier.withdraw_notification(&id_owned);
        });
    }

    /// Authorizes a live `StreamEvents` connection for verified outside operators OR an enrolled,
    /// kernel-verified Companion process (`M2b-05`, `ADR-0012` §4).
    pub fn authorize_operator_event_stream(
        &self,
        peer: PeerCreds,
        req: &RpcRequest,
    ) -> Result<Principal, RpcError> {
        if req.protocol_version != PROTOCOL_VERSION {
            return Err(RpcError::new(
                ErrorCode::ProtocolVersionMismatch,
                format!(
                    "unsupported protocol version {}; broker serves v{PROTOCOL_VERSION}",
                    req.protocol_version
                ),
            ));
        }
        if peer.uid != self.expected_uid {
            return Err(RpcError::new(
                ErrorCode::Unauthorized,
                "peer UID does not match broker owner",
            ));
        }
        let principal = self.require_ready_caller(SocketChannel::Broker, peer, req)?;
        if !principal.is_watch_operator() {
            return Err(RpcError::new(
                ErrorCode::NotOperatorTerminal,
                "operator event stream requires a verified outside operator terminal or enrolled Companion (`ADR-0004`, `ADR-0012`)",
            ));
        }
        Ok(principal)
    }

    pub const fn daemon_gen(&self) -> i64 {
        self.daemon_gen
    }

    pub fn now_secs(&self) -> i64 {
        self.clock.now_secs()
    }

    /// Returns the effective guardrail mode, persisted mode, and whether process-only YOLO is active.
    pub fn guardrail_snapshot(&self) -> (GuardrailMode, GuardrailMode, bool, Option<String>) {
        let g = self
            .guardrails
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (
            g.effective_mode(),
            g.persisted_mode(),
            g.process_yolo_override(),
            g.startup_warning().map(ToString::to_string),
        )
    }

    /// Registers a harness plugin/extension/sidecar attachment on `plugin.sock` (`claude`, `pi`,
    /// `omp`, `opencode`, `agy`), verifying:
    /// - `peer.uid == expected_uid`
    /// - verified harness binary (or genuine `callyard` sidecar binary for `agy`) (`C2`, `M5`)
    /// - No unauthorized takeover of a different still-alive `root_pid` (`C2`)
    pub fn register_plugin_session_verified(
        &self,
        peer: PeerCreds,
        params: &RegisterSessionParams,
    ) -> Result<callyard_store::RegisteredAttachment, RpcError> {
        self.register_plugin_session_verified_with_observer(peer, params)
            .map_err(|(err, _)| err)
    }

    /// Like [`Self::register_plugin_session_verified`], but when a live Window 2 takeover is
    /// refused, also returns the newly recorded detachable `(observer_id, observer_token)` so
    /// Window 2 can explicitly detach on session switch (`Astra H8`).
    #[allow(clippy::too_many_lines)]
    pub fn register_plugin_session_verified_with_observer(
        &self,
        peer: PeerCreds,
        params: &RegisterSessionParams,
    ) -> Result<callyard_store::RegisteredAttachment, (RpcError, Option<(String, String)>)> {
        const SUPPORTED_PLUGIN_HARNESSES: &[&str] = &["claude", "pi", "omp", "opencode", "agy"];
        if peer.uid != self.expected_uid {
            return Err((
                RpcError::new(
                    ErrorCode::Unauthorized,
                    "peer UID does not match broker owner",
                ),
                None,
            ));
        }
        let harness_lower = params.harness.to_ascii_lowercase();
        if !SUPPORTED_PLUGIN_HARNESSES.contains(&harness_lower.as_str()) {
            return Err((
                RpcError::new(
                    ErrorCode::Forbidden,
                    format!("plugin /hello refused: unsupported harness `{harness_lower}`"),
                ),
                None,
            ));
        }
        if harness_lower == "agy" {
            let direct_agy = self.probe.verify_harness_executable(peer.pid, "agy");
            let self_sidecar = self.probe.is_self_callyard_binary(peer.pid);
            // Strictly require EITHER direct `agy` binary OR genuine `callyard` sidecar with a
            // verified live `agy` ancestor (`params.root_pid != peer.pid`, `O-H1`). Never let an
            // orphan `callyard hook agy sidecar` register as its own root!
            let sidecar_with_agy_root = self_sidecar
                && params.root_pid > 0
                && params.root_pid != peer.pid
                && self.probe.verify_harness_executable(params.root_pid, "agy")
                && self.probe.is_pid_descendant_of(params.root_pid, peer.pid);
            if !direct_agy && !sidecar_with_agy_root {
                return Err((
                    RpcError::new(
                        ErrorCode::Forbidden,
                        format!(
                            "plugin /hello refused: agy sidecar peer PID {} lacks a verified live `agy` ancestor root (root_pid={})",
                            peer.pid, params.root_pid
                        ),
                    ),
                    None,
                ));
            }
        } else if !self
            .probe
            .verify_harness_executable(peer.pid, &harness_lower)
        {
            return Err((
                RpcError::new(
                    ErrorCode::Forbidden,
                    format!(
                        "plugin /hello refused: peer PID {} is not a verified `{harness_lower}` executable",
                        peer.pid
                    ),
                ),
                None,
            ));
        }
        if !self.restart_engine.ensure_boot_transition_recorded(self) {
            return Err((
                RpcError::new(
                    ErrorCode::Internal,
                    "daemon startup boot transition still pending; retry registration shortly",
                ),
                None,
            ));
        }
        let mut normalized = params.clone();
        normalized.harness = harness_lower;
        // Strip secrets (`csrf_token`, `ls_address`) and untrusted `agentapi_bin` before any SQLite write (`O-M4`, `O-M5`, `Opus LOW`).
        if let Some(obj) = normalized.endpoint_meta.as_object_mut() {
            obj.remove("csrf_token");
            obj.remove("ls_address");
            obj.remove("agentapi_bin");
        }
        let existing = self
            .store
            .get_active_attachment_by_native(&normalized.harness, &normalized.native_session_id)
            .map_err(|e| (store_to_rpc_err(e), None))?;
        let allow_takeover = match existing.as_ref() {
            None => true,
            Some(old) => {
                old.root_pid == normalized.root_pid
                    || !self.probe.is_pid_alive(old.root_pid)
                    || !self
                        .probe
                        .verify_harness_executable(old.root_pid, &old.harness)
            }
        };
        let (reg_res, recorded_observer) = if let Some(old) = existing {
            let _permit = self.barrier.acquire(&old.conversation_id);
            let recorded_observer = if allow_takeover {
                None
            } else {
                // Record live Window 2 presence as a detachable non-delivering observer BEFORE
                // rejecting takeover so `ADR-0010` `--reclaim` tracks Window 2 liveness even if
                // Window 1 runs `/new`, while allowing clean detachment on session switch (`A-H7`, `Astra H8`)!
                let start_time = self.probe.pid_start_time(normalized.root_pid);
                self.store
                    .record_live_window_observer(
                        &old.conversation_id,
                        normalized.root_pid,
                        start_time,
                        &normalized.harness,
                        normalized.now,
                    )
                    .ok()
                    .flatten()
            };
            (
                self.store
                    .register_plugin_session(&normalized, allow_takeover)
                    .map_err(store_to_rpc_err),
                recorded_observer,
            )
        } else {
            (
                self.store
                    .register_plugin_session(&normalized, allow_takeover)
                    .map_err(store_to_rpc_err),
                None,
            )
        };
        let mut reg = match reg_res {
            Ok(r) => r,
            Err(err) => return Err((err, recorded_observer)),
        };
        // Suppress reclaim offer while any live secondary observer window still holds the predecessor (`A-H7`).
        if let Some(ref cand) = reg.reclaim_candidate {
            let live_obs = self
                .prune_and_check_live_observers(&cand.old_conversation_id, normalized.now)
                .map_err(|e| (e, None))?;
            if live_obs {
                reg.reclaim_candidate = None;
            }
        }
        self.spawn_async_host_enrichment(
            &reg.attachment_id,
            reg.location_rev,
            normalized.root_pid,
            &normalized.cwd,
            &normalized.endpoint_meta,
        );
        let _ = self
            .restart_engine
            .on_session_reconnected(self, &reg.conversation_id);
        self.spawn_async_version_and_selfcheck(
            &normalized.harness,
            Some(&reg.attachment_id),
            normalized.root_pid,
            &normalized.harness_version,
            normalized.now,
        );
        Ok(reg)
    }

    /// `M6-02` / `H7` / `L9`: Resolves unknown harness versions off the 150 ms hook path (cached
    /// by executable path + mtime), updates `attachments.harness_version`, and triggers the
    /// non-disruptive local self-check asynchronously on first session start after restart or on
    /// harness version change (raising an operator alert only if broken).
    fn spawn_async_version_and_selfcheck(
        &self,
        harness: &str,
        attachment_id: Option<&str>,
        root_pid: u32,
        reported_version: &str,
        now: i64,
    ) {
        let store = Arc::clone(&self.store);
        let daemon_gen = self.daemon_gen;
        let rt = self
            .runtime_dir
            .clone()
            .unwrap_or_else(crate::sys::default_runtime_dir);
        let st = self
            .state_dir
            .clone()
            .unwrap_or_else(crate::sys::default_state_dir);
        let telemetry_enabled = self.telemetry.read().is_ok_and(|g| g.policy().enabled);
        let eff_mode = self
            .guardrails
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .effective_mode();
        self.alert_pool.ensure_started(self.alert_dispatcher_ctx());
        let alert_state = Arc::clone(&self.alert_pool.state);
        let harness_owned = harness.to_string();
        let att_id_owned = attachment_id.map(ToString::to_string);
        let version_owned = reported_version.to_string();

        let _ = std::thread::Builder::new()
            .name("callyard-selfcheck".to_string())
            .spawn(move || {
                let effective_ver = if version_owned.trim().is_empty()
                    || version_owned.eq_ignore_ascii_case("unknown")
                {
                    if let Some(resolved) =
                        crate::selfcheck::resolve_harness_version_cached(&harness_owned, root_pid)
                    {
                        if let Some(ref aid) = att_id_owned {
                            let _ = store.update_attachment_harness_version(aid, &resolved, now);
                        }
                        resolved
                    } else {
                        version_owned
                    }
                } else {
                    version_owned
                };

                if let Some(trigger) = crate::selfcheck::should_auto_trigger_self_check(
                    &store,
                    daemon_gen,
                    &harness_owned,
                    &effective_ver,
                ) {
                    let paths = crate::selfcheck::SelfCheckPaths::from_env(rt, st);
                    let report = crate::selfcheck::run_non_disruptive_self_check(
                        &store,
                        &paths,
                        eff_mode,
                        telemetry_enabled,
                        &trigger,
                        now,
                    );
                    if report.overall_status == "broken" {
                        let summary = sanitize_single_line_bounded(
                            &format!(
                                "Callyard self-check ({trigger}) detected broken setup: {}",
                                report.broken_reasons.join("; ")
                            ),
                            400,
                        );
                        let plan = callyard_store::PlanAlertParams {
                            sender_conv_id: None,
                            sender_epoch: None,
                            sender_name: "callyard".to_string(),
                            is_operator: true,
                            urgent: false,
                            message: summary,
                            quiet_hours_active: false,
                            now,
                        };
                        if let Ok(out) = store.plan_and_record_alert(&plan)
                            && out.should_deliver
                        {
                            let (lock, cv) = &*alert_state;
                            let mut st = lock
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            st.pending_signal = true;
                            cv.notify_all();
                        }
                    }
                }
            });
    }

    /// Authenticates a plugin/extension/sidecar HTTP-over-UDS caller strictly against
    /// `plugin_cap_hash` + verified PID/ancestry + verified executable (`C3`, `ADR-0008`, `ADR-0009`).
    pub fn authenticate_plugin_token(
        &self,
        peer: PeerCreds,
        native_session_id: &str,
        attachment_id: &str,
        plugin_token: &str,
    ) -> Result<AttachmentRecord, RpcError> {
        const SUPPORTED_PLUGIN_HARNESSES: &[&str] = &["claude", "pi", "omp", "opencode", "agy"];
        if peer.uid != self.expected_uid {
            return Err(RpcError::new(
                ErrorCode::Unauthorized,
                "peer UID does not match broker owner",
            ));
        }
        let att = self
            .store
            .get_attachment(attachment_id)
            .map_err(store_to_rpc_err)?
            .ok_or_else(|| {
                RpcError::new(
                    ErrorCode::StaleAttachment,
                    format!("unknown attachment `{attachment_id}`"),
                )
            })?;
        if !att.active {
            return Err(RpcError::new(
                ErrorCode::StaleAttachment,
                format!("attachment `{attachment_id}` has been superseded"),
            ));
        }
        if !SUPPORTED_PLUGIN_HARNESSES.contains(&att.harness.as_str())
            || att.native_session_id != native_session_id
        {
            return Err(RpcError::new(
                ErrorCode::Forbidden,
                "session ID or harness does not match authenticated plugin attachment",
            ));
        }
        let peer_ok = if att.harness == "agy" {
            let direct_agy =
                peer.pid == att.root_pid && self.probe.verify_harness_executable(peer.pid, "agy");
            let sidecar_ok = self.probe.is_self_callyard_binary(peer.pid)
                && att.root_pid > 0
                && peer.pid != att.root_pid
                && self.probe.verify_harness_executable(att.root_pid, "agy")
                && self.probe.is_pid_descendant_of(att.root_pid, peer.pid);
            direct_agy || sidecar_ok
        } else {
            peer.pid == att.root_pid && self.probe.verify_harness_executable(peer.pid, &att.harness)
        };
        if !peer_ok {
            return Err(RpcError::new(
                ErrorCode::PeerPidMismatch,
                format!(
                    "plugin peer PID {} does not match verified {} root_pid {}",
                    peer.pid, att.harness, att.root_pid
                ),
            ));
        }
        let provided_hash = sha256_hex(plugin_token.as_bytes());
        let matches_plugin = att
            .plugin_cap_hash
            .as_deref()
            .filter(|h| !h.is_empty())
            .is_some_and(|h| constant_time_eq(provided_hash.as_bytes(), h.as_bytes()));
        if !matches_plugin {
            return Err(RpcError::new(
                ErrorCode::Unauthorized,
                "invalid plugin channel token",
            ));
        }
        Ok(att)
    }

    /// Mints a single-use call ticket for an authenticated `plugin.sock` root attachment
    /// (`pi`, `omp`, `opencode`, `ADR-0008`, `ADR-0009`).
    pub fn authorize_call_for_plugin(
        &self,
        att: &AttachmentRecord,
        tool_use_id: &str,
        command_sha256: &str,
    ) -> Result<(String, i64), RpcError> {
        let now = self.now_secs();
        self.store
            .mint_call_ticket(
                &att.conversation_id,
                &att.attachment_id,
                tool_use_id,
                command_sha256,
                now,
                60,
            )
            .map_err(store_to_rpc_err)
    }

    /// Increments `compaction_epoch` for an authenticated `plugin.sock` attachment (`ADR-0009`),
    /// optionally deduplicating on a persistent `compaction_marker` across restarts (`O-M9`, `A-H3`).
    /// Returns [`callyard_store::CompactionMarkerOutcome`] preserving each marker's ORIGINAL epoch
    /// and current `guidance_delivered_epoch` (`Astra R5-H3`, `Astra R8-H1`, `Astra R8-H4`).
    pub fn record_compaction_for_plugin_with_marker(
        &self,
        att: &AttachmentRecord,
        marker: Option<&str>,
    ) -> Result<callyard_store::CompactionMarkerOutcome, RpcError> {
        self.record_compaction_for_plugin_with_marker_and_offset(att, marker, None, None, None)
    }

    pub fn record_compaction_for_plugin_with_marker_and_offset(
        &self,
        att: &AttachmentRecord,
        marker: Option<&str>,
        line_end_offset: Option<u64>,
        transcript_gen: Option<&str>,
        transcript_size: Option<u64>,
    ) -> Result<callyard_store::CompactionMarkerOutcome, RpcError> {
        self.store
            .record_compaction_with_marker_and_offset_and_size(
                &att.conversation_id,
                marker,
                line_end_offset,
                transcript_gen,
                transcript_size,
            )
            .map_err(store_to_rpc_err)
    }

    /// Increments `compaction_epoch` for an authenticated `plugin.sock` attachment (`ADR-0009`).
    pub fn record_compaction_for_plugin(&self, att: &AttachmentRecord) -> Result<i64, RpcError> {
        self.store
            .record_compaction(&att.conversation_id)
            .map_err(store_to_rpc_err)
    }

    /// Explicitly detaches a secondary observer by authenticated `(observer_id, observer_token)`
    /// (`Astra H8`: Window 2 switched sessions or closed while staying alive).
    pub fn detach_observer_for_plugin(
        &self,
        peer: PeerCreds,
        observer_id: &str,
        observer_token: &str,
    ) -> Result<bool, RpcError> {
        if peer.uid != self.expected_uid {
            return Err(RpcError::new(
                ErrorCode::Unauthorized,
                "peer UID does not match broker owner",
            ));
        }
        self.store
            .detach_observer_by_token(observer_id, observer_token, peer.pid, self.now_secs())
            .map_err(store_to_rpc_err)
    }

    /// Registers a live LS-level `agy` sidecar bridge strictly in daemon RAM (`Astra B2`, `O-H1`):
    /// requires the genuine `callyard` binary AND a verified live `agy` ancestor (`root_pid != peer.pid`).
    pub fn register_agy_sidecar_bridge(
        &self,
        peer: PeerCreds,
        root_pid: u32,
        harness_version: &str,
    ) -> Result<(String, String), RpcError> {
        if peer.uid != self.expected_uid {
            return Err(RpcError::new(
                ErrorCode::Unauthorized,
                "peer UID does not match broker owner",
            ));
        }
        let valid_sidecar = self.probe.is_self_callyard_binary(peer.pid)
            && root_pid > 0
            && root_pid != peer.pid
            && self.probe.verify_harness_executable(root_pid, "agy")
            && self.probe.is_pid_descendant_of(root_pid, peer.pid);
        if !valid_sidecar {
            return Err(RpcError::new(
                ErrorCode::Forbidden,
                format!(
                    "agy bridge registration refused: peer PID {} lacks verified `agy` ancestor root_pid={root_pid}",
                    peer.pid
                ),
            ));
        }
        let bridge_id = format!("agy-bridge-{}", uuid::Uuid::now_v7().simple());
        let token = format!(
            "agyb_{}{}",
            uuid::Uuid::now_v7().simple(),
            uuid::Uuid::now_v7().simple()
        );
        let auth = AgyBridgeAuth {
            bridge_id: bridge_id.clone(),
            root_pid,
            peer_pid: peer.pid,
            token_hash: sha256_hex(token.as_bytes()),
            harness_version: harness_version.to_string(),
        };
        if let Ok(mut map) = self.agy_bridges.write() {
            map.retain(|_, b| {
                self.probe.is_pid_alive(b.root_pid) && self.probe.is_pid_alive(b.peer_pid)
            });
            map.insert(bridge_id.clone(), auth);
        }
        // `H7`: Trigger automatic self-check for `agy` bridge registration with its known version.
        self.spawn_async_version_and_selfcheck(
            "agy",
            None,
            root_pid,
            harness_version,
            self.now_secs(),
        );
        Ok((bridge_id, token))
    }

    /// Authenticates an LS-level `agy` sidecar bridge on `/agy-bridge/events` or `/agy-bridge/ack`.
    pub fn authenticate_agy_sidecar_bridge(
        &self,
        peer: PeerCreds,
        bridge_id: &str,
        token: &str,
    ) -> Result<AgyBridgeAuth, RpcError> {
        if peer.uid != self.expected_uid {
            return Err(RpcError::new(
                ErrorCode::Unauthorized,
                "peer UID does not match broker owner",
            ));
        }
        if !self.probe.is_self_callyard_binary(peer.pid) {
            return Err(RpcError::new(
                ErrorCode::Forbidden,
                "agy bridge requires genuine callyard sidecar binary",
            ));
        }
        let auth = self
            .agy_bridges
            .read()
            .ok()
            .and_then(|m| m.get(bridge_id).cloned())
            .ok_or_else(|| RpcError::new(ErrorCode::Unauthorized, "unknown agy sidecar bridge"))?;
        if auth.peer_pid != peer.pid
            || auth.token_hash != sha256_hex(token.as_bytes())
            || !self.probe.is_pid_alive(auth.root_pid)
        {
            return Err(RpcError::new(
                ErrorCode::Forbidden,
                "agy sidecar bridge credentials or ancestor invalid",
            ));
        }
        Ok(auth)
    }

    /// Resolves a connected `PluginHub` key for an `agy` conversation: first checks per-attachment
    /// sidecar streams, then checks live LS-level `agy` sidecar bridges matching the attachment's
    /// `root_pid` (`Astra B2`).
    pub fn resolve_agy_bridge_key<F>(
        &self,
        conversation_id: &str,
        attachment_id: &str,
        is_connected: F,
    ) -> Option<String>
    where
        F: Fn(&str) -> bool,
    {
        if is_connected(attachment_id) {
            return Some(attachment_id.to_string());
        }
        let att = self.store.get_attachment(attachment_id).ok().flatten()?;
        if att.conversation_id != conversation_id || !att.harness.eq_ignore_ascii_case("agy") {
            return None;
        }
        let guard = self.agy_bridges.read().ok()?;
        guard
            .values()
            .find(|b| b.root_pid == att.root_pid && is_connected(&b.bridge_id))
            .map(|b| b.bridge_id.clone())
    }

    /// Checks tracked secondary window observers on `conversation_id`, pruning any whose `root_pid`
    /// has exited OR whose OS process start time changed (PID-reuse guard, `A-H7`, `Opus LOW`),
    /// returning `true` iff at least one verified secondary window is still active.
    fn prune_and_check_live_observers(
        &self,
        conversation_id: &str,
        now: i64,
    ) -> Result<bool, RpcError> {
        let obs_rows = self
            .store
            .list_live_window_observers(conversation_id)
            .map_err(store_to_rpc_err)?;
        let mut dead = Vec::new();
        let mut any_live = false;
        for (aid, pid, expected_start) in obs_rows {
            let alive = self.probe.is_pid_alive(pid);
            let start_ok = match (expected_start, self.probe.pid_start_time(pid)) {
                (Some(exp), Some(cur)) => exp == cur,
                _ => true,
            };
            if alive && start_ok {
                any_live = true;
            } else {
                dead.push(aid);
            }
        }
        if !dead.is_empty() {
            let _ = self
                .store
                .detach_dead_observers(conversation_id, &dead, now)
                .map_err(store_to_rpc_err)?;
        }
        Ok(any_live)
    }

    /// Correlates a native incoming mail envelope observed inside an authenticated `plugin.sock`
    /// extension/plugin (`pi`, `omp`, `opencode`) directly by `(conversation_id, short_id, sha256)`
    /// WITHOUT `LIMIT 64` truncation (`ADR-0009`, `Astra M1`).
    pub fn observe_prompt_for_plugin(
        &self,
        att: &AttachmentRecord,
        short_id: &str,
        envelope_sha256: &str,
        native_corr_id: &str,
    ) -> Result<Option<callyard_protocol::DeliveryStatus>, RpcError> {
        let now = self.now_secs();
        let normalized_short = parse_short_id(short_id)
            .map_err(|e| RpcError::new(ErrorCode::BadRequest, e.to_string()))?;
        let Some(dlv) = self
            .store
            .find_observable_delivery_by_short_id_and_sha(
                &att.conversation_id,
                &normalized_short,
                envelope_sha256,
            )
            .map_err(store_to_rpc_err)?
        else {
            return Ok(None);
        };
        let Some(attempt_id) = dlv
            .uncertain_attempt_id
            .as_deref()
            .or(dlv.attempt_id.as_deref())
        else {
            return Ok(None);
        };
        let (status, _) = self
            .store
            .observe_delivery_attempt(
                &dlv.delivery_id,
                attempt_id,
                &att.conversation_id,
                dlv.recipient_epoch,
                native_corr_id,
                envelope_sha256,
                now,
            )
            .map_err(store_to_rpc_err)?;
        self.drain_committed_events();
        Ok(Some(status))
    }

    /// Detaches an authenticated `plugin.sock` attachment cleanly on shutdown or `/new` (`ADR-0010`),
    /// and triggers the post-`SessionEnd` terminal host-quit check on non-`/clear`/`/new` shutdowns
    /// so `SIGHUP` host quits (`cmux 2`/`rex`/`tmux`) on `pi`/`omp`/`opencode` are classified as
    /// `host_quit` and preserve `brb` resume notes just like `claude`/`codex` (`M3-02`, `M5`).
    pub fn session_end_for_plugin(
        &self,
        att: &AttachmentRecord,
        reason: &str,
    ) -> Result<callyard_store::SessionEndOutcome, RpcError> {
        let now = self.now_secs();
        let _permit = self.barrier.acquire(&att.conversation_id);
        let detached_host_rec = self
            .store
            .list_active_host_attachments()
            .ok()
            .and_then(|list| {
                list.into_iter()
                    .find(|r| r.attachment_id == att.attachment_id)
            });
        let outcome = self
            .store
            .record_session_end(
                &att.harness,
                &att.native_session_id,
                reason,
                att.root_pid,
                now,
            )
            .map_err(store_to_rpc_err)?;
        if outcome.detached_attachments > 0 && att.harness == "agy" {
            self.agy_creds.remove(&outcome.conversation_id);
        }
        if outcome.detached_attachments > 0 {
            self.emit_event(
                "session_ended",
                serde_json::json!({
                    "conversation_id": outcome.conversation_id,
                    "harness": att.harness,
                    "reason": reason,
                    "clear_lineage_recorded": outcome.clear_lineage_recorded,
                }),
                now,
            );
            if reason != "clear"
                && reason != "new"
                && let Some(host_rec) = detached_host_rec
            {
                self.spawn_post_session_end_host_quit_check(host_rec);
            }
        }
        self.drain_committed_events();
        Ok(outcome)
    }

    /// Updates execution state (`working`/`idle`/`waiting_approval`) for an authenticated
    /// `plugin.sock` attachment (`H3`).
    pub fn report_state_for_plugin(
        &self,
        att: &AttachmentRecord,
        state: &str,
    ) -> Result<usize, RpcError> {
        self.report_state_with_tool_correlation_for_plugin(att, state, None, None)
    }

    /// Updates attachment state and optionally records a correlated `tool_call_completed`
    /// event when a post-tool hook (`tool_result` / `execute.after`) reports a completed
    /// outgoing `tool_use_id` (`A-M7`).
    pub fn report_state_with_tool_correlation_for_plugin(
        &self,
        att: &AttachmentRecord,
        state: &str,
        tool_use_id: Option<&str>,
        tool_outcome: Option<&str>,
    ) -> Result<usize, RpcError> {
        let now = self.now_secs();
        let state_update = self
            .store
            .update_attachment_state_and_arm_reminders(&att.attachment_id, state, now)
            .map_err(store_to_rpc_err)?;
        if state_update.state_changed || state_update.armed_owed_reminders > 0 {
            self.emit_event(
                "attachment_state_changed",
                serde_json::json!({
                    "conversation_id": att.conversation_id,
                    "attachment_id": att.attachment_id,
                    "state": state,
                    "armed_owed_reminders": state_update.armed_owed_reminders,
                }),
                now,
            );
        }
        if let Some(tid) = tool_use_id.map(str::trim).filter(|s| !s.is_empty()) {
            let (ticket_matched, ticket_consumed, command_sha256) = self
                .store
                .lookup_tool_call_correlation(&att.attachment_id, tid)
                .map_err(store_to_rpc_err)?;
            self.emit_event(
                "tool_call_completed",
                serde_json::json!({
                    "conversation_id": att.conversation_id,
                    "attachment_id": att.attachment_id,
                    "harness": att.harness,
                    "tool_use_id": tid,
                    "outcome": tool_outcome.unwrap_or("ok"),
                    "ticket_matched": ticket_matched,
                    "ticket_consumed": ticket_consumed,
                    "command_sha256": command_sha256,
                }),
                now,
            );
        }
        Ok(state_update.armed_owed_reminders)
    }

    /// Executes a slash command arriving exclusively over `plugin.sock` (`C3`).
    ///
    /// This is the ONLY code path that can grant [`OperatorSurface::ClaudeComposer`], and ONLY
    /// for verified `claude` attachments (`att.harness == "claude" && is_composer_origin`).
    /// Non-Claude harnesses (`pi`, `omp`, `opencode`) ALWAYS execute as `Principal::Agent` (`ADR-0007`).
    #[allow(clippy::too_many_lines)]
    pub fn handle_plugin_composer_cmd(
        &self,
        peer: PeerCreds,
        att: &AttachmentRecord,
        is_composer_origin: bool,
        op_id: Option<String>,
        method: &RpcMethod,
    ) -> RpcResponse {
        // Reconcile any laptop sleep/wake jump BEFORE executing composer commands (`H4`)!
        if let Err(err) = self.ensure_sleep_reconciled().map_err(store_to_rpc_err) {
            return RpcResponse::failure(op_id, err);
        }
        let now = self.now_secs();
        let principal = if is_composer_origin && att.harness == "claude" {
            Principal::Operator {
                pid: peer.pid,
                surface: OperatorSurface::ClaudeComposer {
                    conversation_id: att.conversation_id.clone(),
                    attachment_id: att.attachment_id.clone(),
                },
            }
        } else {
            match self.principal_for_attachment(att) {
                Ok(p) => p,
                Err(err) => return RpcResponse::failure(op_id, err),
            }
        };

        let result = match method {
            RpcMethod::JoinAs {
                name,
                target_session,
                reclaim,
                description,
                confirmation_id,
            } => self.handle_join_as(
                &principal,
                op_id.as_deref(),
                method,
                name.as_deref(),
                target_session.as_deref(),
                *reclaim,
                description,
                confirmation_id.as_deref(),
                now,
            ),
            RpcMethod::Leave {
                for_member,
                confirmation_id,
            } => self.handle_leave(
                &principal,
                op_id.as_deref(),
                method,
                for_member.as_deref(),
                confirmation_id.as_deref(),
                now,
            ),
            RpcMethod::Rename {
                new_name,
                for_member,
                confirmation_id,
            } => self.handle_rename(
                &principal,
                op_id.as_deref(),
                method,
                new_name,
                for_member.as_deref(),
                confirmation_id.as_deref(),
                now,
            ),
            RpcMethod::Describe {
                description,
                for_member,
                confirmation_id,
            } => self.handle_describe(
                &principal,
                op_id.as_deref(),
                method,
                description,
                for_member.as_deref(),
                confirmation_id.as_deref(),
                now,
            ),
            RpcMethod::Subscribe {
                event_kind,
                for_member,
                confirmation_id,
            } => self.handle_subscribe(
                &principal,
                op_id.as_deref(),
                method,
                event_kind,
                for_member.as_deref(),
                confirmation_id.as_deref(),
                now,
            ),
            RpcMethod::Unsubscribe {
                event_kind,
                for_member,
                confirmation_id,
            } => self.handle_unsubscribe(
                &principal,
                op_id.as_deref(),
                method,
                event_kind,
                for_member.as_deref(),
                confirmation_id.as_deref(),
                now,
            ),
            RpcMethod::Pause {
                reason,
                confirmation_id,
            } => self.handle_pause(
                &principal,
                op_id.as_deref(),
                method,
                reason.as_deref(),
                confirmation_id.as_deref(),
                now,
            ),
            RpcMethod::Resume {
                drop_held,
                include_dnd,
                confirmation_id,
            } => self.handle_resume(
                &principal,
                op_id.as_deref(),
                method,
                *drop_held,
                *include_dnd,
                confirmation_id.as_deref(),
                now,
            ),
            RpcMethod::List => {
                if matches!(
                    principal,
                    Principal::UnjoinedRoot { .. } | Principal::Hook { .. }
                ) {
                    Err(RpcError::new(
                        ErrorCode::Forbidden,
                        "unjoined sessions cannot list yard members (`ADR-0004`)",
                    ))
                } else {
                    let (eff, _, _, _) = self.guardrail_snapshot();
                    self.store
                        .list_members()
                        .map_err(store_to_rpc_err)
                        .map(|members| RpcResult::MemberList {
                            guardrails_mode: eff,
                            members,
                        })
                }
            }
            RpcMethod::Find { term } => self.handle_find(&principal, term),
            RpcMethod::Inbox { cursor } => self.handle_inbox(&principal, cursor.as_deref(), now),
            RpcMethod::Show { short_id } => self.handle_show(&principal, short_id),
            RpcMethod::BrbStart {
                reason,
                wait_secs,
                then_cmd,
                client_id,
                confirmation_id,
            } => self.handle_brb_start(
                &principal,
                op_id.as_deref(),
                method,
                reason,
                *wait_secs,
                then_cmd.as_deref(),
                client_id.as_deref(),
                confirmation_id.as_deref(),
                now,
            ),
            RpcMethod::BrbStatus { run_id } => {
                self.handle_brb_status(&principal, run_id.as_deref(), now)
            }
            RpcMethod::BrbCancel { run_id } => {
                self.handle_brb_cancel(&principal, op_id.as_deref(), method, run_id.as_deref(), now)
            }
            RpcMethod::OpLookup { op_id } => self.handle_op_lookup(&principal, op_id, now),
            RpcMethod::FocusMember {
                member_name,
                expected_conversation_id,
                expected_membership_epoch,
                expected_attachment_gen,
            } => self.handle_focus_member(
                &principal,
                member_name,
                expected_conversation_id.as_deref(),
                *expected_membership_epoch,
                *expected_attachment_gen,
            ),
            _ => Err(RpcError::new(
                ErrorCode::Forbidden,
                "method not permitted on /callyard plugin command surface",
            )),
        };

        match result {
            Ok(res) => RpcResponse::success(op_id, res),
            Err(err) => RpcResponse::failure(op_id, err),
        }
    }

    /// Dispatches a versioned JSON-RPC request arriving on `broker.sock`.
    pub fn handle_request(&self, peer: PeerCreds, req: &RpcRequest) -> RpcResponse {
        self.handle_request_on(SocketChannel::Broker, peer, req)
    }

    /// Dispatches a versioned JSON-RPC request arriving on an explicit [`SocketChannel`].
    pub fn handle_request_on(
        &self,
        channel: SocketChannel,
        peer: PeerCreds,
        req: &RpcRequest,
    ) -> RpcResponse {
        self.handle_request_with_handoff_on(channel, peer, req).0
    }

    /// Dispatches a versioned JSON-RPC request arriving on an explicit [`SocketChannel`],
    /// optionally returning a [`crate::worker::PeerDispatchPermit`] that the socket server MUST
    /// hold across the bounded UDS response write (e.g., `CheckPendingFallbackMail` handoff
    /// serialization against `pause`/`leave`/`reclaim`/attachment replacement, `Astra H1`).
    pub fn handle_request_with_handoff_on(
        &self,
        channel: SocketChannel,
        peer: PeerCreds,
        req: &RpcRequest,
    ) -> (RpcResponse, Option<crate::worker::PeerDispatchPermit>) {
        let op_id = req.op_id.clone();
        if req.protocol_version != PROTOCOL_VERSION {
            return (
                RpcResponse::failure(
                    op_id,
                    RpcError::new(
                        ErrorCode::ProtocolVersionMismatch,
                        format!(
                            "unsupported protocol version {}; broker serves v{PROTOCOL_VERSION}",
                            req.protocol_version
                        ),
                    ),
                ),
                None,
            );
        }
        if peer.uid != self.expected_uid {
            return (
                RpcResponse::failure(
                    op_id,
                    RpcError::new(
                        ErrorCode::Unauthorized,
                        format!(
                            "peer UID {} does not match broker UID {}",
                            peer.uid, self.expected_uid
                        ),
                    ),
                ),
                None,
            );
        }

        // Fast-path fallback claim holds the peer dispatch barrier (`global_pause` + per-conv)
        // continuously across `claim_next_agy_fallback_delivery` AND through `server.rs`'s
        // bounded UDS response write (`ADR-0004`, `Astra H1`).
        if let RpcMethod::CheckPendingFallbackMail {
            harness,
            native_session_id,
        } = &req.method
        {
            return match self.handle_check_pending_fallback_mail(
                channel,
                peer,
                harness,
                native_session_id,
                &req.caller,
            ) {
                Ok((result, permit)) => (RpcResponse::success(op_id, result), permit),
                Err(err) => (RpcResponse::failure(op_id, err), None),
            };
        }

        let started = std::time::Instant::now();
        let res = self.dispatch_method(channel, peer, req);
        self.record_rpc_telemetry(&req.method, &res, started.elapsed());
        match res {
            Ok(result) => (RpcResponse::success(op_id, result), None),
            Err(err) => (RpcResponse::failure(op_id, err), None),
        }
    }

    /// Emits opt-in outbound `OTel` spans for real broker activity (deliveries/sends, replies,
    /// registrations, descriptions, purges, and RPC errors) through the strict field allowlist &
    /// redactor (`M6-04`, `H8`). Zero-cost no-op whenever telemetry is disabled (the default).
    #[allow(clippy::too_many_lines)]
    fn record_rpc_telemetry(
        &self,
        method: &RpcMethod,
        res: &Result<RpcResult, RpcError>,
        elapsed: std::time::Duration,
    ) {
        let enabled = self.telemetry.read().is_ok_and(|g| g.policy().enabled);
        if !enabled {
            return;
        }
        let latency_ms = i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX);
        let eff_mode = self
            .guardrails
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .effective_mode();

        let mut ev = callyard_telemetry::TelemetryEvent::default();
        ev.structural.insert(
            "callyard.guardrail_mode".to_string(),
            callyard_telemetry::TelemetryAttrValue::String(eff_mode.as_str().to_string()),
        );
        ev.structural.insert(
            "callyard.latency_ms".to_string(),
            callyard_telemetry::TelemetryAttrValue::Int(latency_ms),
        );

        if let Err(err) = res {
            ev.span_name = "callyard.rpc.error".to_string();
            ev.structural.insert(
                "callyard.event_kind".to_string(),
                callyard_telemetry::TelemetryAttrValue::String("rpc_error".to_string()),
            );
            ev.structural.insert(
                "callyard.error_code".to_string(),
                callyard_telemetry::TelemetryAttrValue::String(format!("{:?}", err.code)),
            );
            ev.free_text_error = Some(err.message.clone());
            self.emit_telemetry(&ev);
        } else {
            match method {
                RpcMethod::Send { msg_type, body, .. }
                | RpcMethod::SendValidated { msg_type, body, .. } => {
                    ev.span_name = "callyard.message.send".to_string();
                    ev.structural.insert(
                        "callyard.event_kind".to_string(),
                        callyard_telemetry::TelemetryAttrValue::String("message_sent".to_string()),
                    );
                    ev.structural.insert(
                        "callyard.msg_type".to_string(),
                        callyard_telemetry::TelemetryAttrValue::Int(i64::from(msg_type.as_u8())),
                    );
                    ev.message_body = Some(body.clone());
                }
                RpcMethod::Reply { body, note, .. } => {
                    ev.span_name = "callyard.message.reply".to_string();
                    ev.structural.insert(
                        "callyard.event_kind".to_string(),
                        callyard_telemetry::TelemetryAttrValue::String(
                            "message_replied".to_string(),
                        ),
                    );
                    ev.message_body = Some(body.clone());
                    ev.resume_note.clone_from(note);
                }
                RpcMethod::Describe { description, .. } => {
                    ev.span_name = "callyard.member.describe".to_string();
                    ev.structural.insert(
                        "callyard.event_kind".to_string(),
                        callyard_telemetry::TelemetryAttrValue::String(
                            "member_described".to_string(),
                        ),
                    );
                    ev.member_description = Some(description.clone());
                }
                RpcMethod::JoinAs { description, .. } => {
                    ev.span_name = "callyard.member.join".to_string();
                    ev.structural.insert(
                        "callyard.event_kind".to_string(),
                        callyard_telemetry::TelemetryAttrValue::String("member_joined".to_string()),
                    );
                    ev.member_description = Some(description.clone());
                }
                RpcMethod::RegisterSession { harness, .. } => {
                    ev.span_name = "callyard.session.register".to_string();
                    ev.structural.insert(
                        "callyard.event_kind".to_string(),
                        callyard_telemetry::TelemetryAttrValue::String(
                            "session_registered".to_string(),
                        ),
                    );
                    ev.structural.insert(
                        "callyard.harness".to_string(),
                        callyard_telemetry::TelemetryAttrValue::String(harness.clone()),
                    );
                }
                RpcMethod::Purge { .. } => {
                    ev.span_name = "callyard.history.purge".to_string();
                    ev.structural.insert(
                        "callyard.event_kind".to_string(),
                        callyard_telemetry::TelemetryAttrValue::String(
                            "history_purged".to_string(),
                        ),
                    );
                }
                _ => return,
            }
            self.emit_telemetry(&ev);
        }
    }

    fn handle_check_pending_fallback_mail(
        &self,
        channel: SocketChannel,
        peer: PeerCreds,
        harness: &str,
        native_session_id: &str,
        claim: &callyard_protocol::CallerClaim,
    ) -> Result<(RpcResult, Option<crate::worker::PeerDispatchPermit>), RpcError> {
        self.ensure_sleep_reconciled().map_err(store_to_rpc_err)?;
        require_hook_channel(channel, "CheckPendingFallbackMail")?;
        if !harness.eq_ignore_ascii_case("agy") {
            return Err(RpcError::new(
                ErrorCode::Forbidden,
                "CheckPendingFallbackMail is restricted to `agy` hooks",
            ));
        }
        let now = self.now_secs();
        let att =
            self.authenticate_hook_attachment(peer, harness, native_session_id, None, claim, now)?;
        // Acquire BOTH the shared global-pause permit AND per-conversation exclusive permit
        // (`ADR-0004`, `Astra H1`) before revalidating attachment_id/attachment_gen and committing
        // `status = 'attempting'`, holding the permit until `server.rs` completes the bounded write!
        let permit = self.barrier.acquire_peer_dispatch(&att.conversation_id);
        let item = self
            .store
            .claim_next_agy_fallback_delivery(
                &att.conversation_id,
                &att.attachment_id,
                att.attachment_gen,
                self.daemon_gen,
                now,
            )
            .map_err(store_to_rpc_err)?;
        let held_permit = item.is_some().then_some(permit);
        Ok((
            RpcResult::PendingFallbackMail {
                items: item.into_iter().collect(),
            },
            held_permit,
        ))
    }

    #[allow(clippy::too_many_lines)]
    fn dispatch_method(
        &self,
        channel: SocketChannel,
        peer: PeerCreds,
        req: &RpcRequest,
    ) -> Result<RpcResult, RpcError> {
        // Reconcile any laptop sleep/wake clock jump BEFORE any deadline-sensitive RPC (including
        // config/status reads and composer commands) so messages, DND timers, mute timers, owed
        // reminders, and brb deadlines can NEVER expire prematurely before wake extension completes (`H4`).
        if !matches!(req.method, RpcMethod::Ping) {
            self.ensure_sleep_reconciled().map_err(store_to_rpc_err)?;
        }
        let now = self.now_secs();
        match &req.method {
            RpcMethod::Ping => {
                let (eff, persisted, _, _) = self.guardrail_snapshot();
                Ok(RpcResult::Pong {
                    daemon_gen: self.daemon_gen,
                    guardrails_mode: eff,
                    persisted_guardrails_mode: persisted,
                    capabilities: vec![
                        "groups_v1".to_string(),
                        "operator_mailbox_v1".to_string(),
                        "companion_auth_v1".to_string(),
                        "confirm_decision_v1".to_string(),
                        "focus_expected_identity_v1".to_string(),
                        "event_log_ordered_v1".to_string(),
                        "owed_actions_v1".to_string(),
                    ],
                })
            }
            RpcMethod::DaemonStatus => self.handle_daemon_status(),
            RpcMethod::ConfigList | RpcMethod::ConfigGet { .. } => self.handle_config_read(),
            RpcMethod::ConfigSetGuardrails {
                mode,
                confirmation_id,
            } => {
                let principal = self.require_ready_caller(channel, peer, req)?;
                self.handle_set_guardrails(
                    &principal,
                    req.op_id.as_deref(),
                    &req.method,
                    *mode,
                    confirmation_id.as_deref(),
                    now,
                )
            }
            RpcMethod::ConfigSetRetentionDays {
                days,
                confirmation_id,
            } => {
                let principal = self.require_ready_caller(channel, peer, req)?;
                self.handle_set_retention(
                    &principal,
                    req.op_id.as_deref(),
                    &req.method,
                    *days,
                    confirmation_id.as_deref(),
                    now,
                )
            }
            RpcMethod::ConfigSetBangShellAuth {
                enabled,
                confirmation_id,
            } => {
                let principal = self.require_ready_caller(channel, peer, req)?;
                self.handle_set_bang_shell_auth(
                    &principal,
                    req.op_id.as_deref(),
                    &req.method,
                    *enabled,
                    confirmation_id.as_deref(),
                    now,
                )
            }
            RpcMethod::RegisterSession {
                harness,
                profile_ns,
                native_session_id,
                root_pid,
                harness_version,
                sandbox_mode,
                permission_mode,
                cwd,
                git_branch,
                model,
                endpoint_meta,
                agent_id,
                start_source,
                derived_from_session_id,
            } => {
                require_hook_channel(channel, "RegisterSession")?;
                if agent_id.as_deref().is_some_and(|s| !s.trim().is_empty()) {
                    return Err(RpcError::new(
                        ErrorCode::SubagentDenied,
                        "subagents cannot register or join Callyard sessions (`ADR-0009`)",
                    ));
                }
                if native_session_id.trim().is_empty() || harness.trim().is_empty() {
                    return Err(RpcError::new(
                        ErrorCode::BadRequest,
                        "harness and native_session_id must be non-empty",
                    ));
                }
                let is_self_hook = self.probe.is_self_callyard_binary(peer.pid);
                let is_outside_op =
                    !is_self_hook && self.probe.check_peer_pid(peer.pid).is_operator_terminal;
                if !is_self_hook && !is_outside_op {
                    return Err(RpcError::new(
                        ErrorCode::Forbidden,
                        "hook.sock RegisterSession requires the genuine `callyard` hook binary",
                    ));
                }
                if !self.probe.verify_harness_executable(*root_pid, harness) {
                    return Err(RpcError::new(
                        ErrorCode::Forbidden,
                        format!(
                            "RegisterSession refused: root_pid {root_pid} is not a verified `{harness}` executable"
                        ),
                    ));
                }
                let pid_ok = is_outside_op
                    || *root_pid == peer.pid
                    || self.probe.is_pid_descendant_of(*root_pid, peer.pid);
                if !pid_ok {
                    return Err(RpcError::new(
                        ErrorCode::PeerPidMismatch,
                        format!(
                            "peer PID {} is not root_pid {} or a descendant",
                            peer.pid, root_pid
                        ),
                    ));
                }
                if !self.restart_engine.ensure_boot_transition_recorded(self) {
                    return Err(RpcError::new(
                        ErrorCode::Internal,
                        "daemon startup boot transition still pending; retry registration shortly",
                    ));
                }
                let harness_lower = harness.to_ascii_lowercase();
                let existing = self
                    .store
                    .get_active_attachment_by_native(&harness_lower, native_session_id)
                    .map_err(store_to_rpc_err)?;
                // Refuse unauthorized takeover of a live attachment owned by a different still-alive
                // harness process (`C2`), while permitting resume if the old PID exited, was reused
                // by a non-harness process after reboot (`Medium 5`), or is a closed `devin` TUI
                // whose shared daemon now reports `held=false` (`M5.5 M1`).
                let allow_takeover = is_outside_op
                    || match existing.as_ref() {
                        None => true,
                        Some(old) => {
                            old.root_pid == *root_pid
                                || !self.probe.is_pid_alive(old.root_pid)
                                || !self
                                    .probe
                                    .verify_harness_executable(old.root_pid, &old.harness)
                                || (old.harness == "devin"
                                    && devin_attachment_not_held_by_daemon(old))
                        }
                    };
                let mut clean_meta = endpoint_meta.clone();
                if let Some(obj) = clean_meta.as_object_mut() {
                    obj.remove("csrf_token");
                    obj.remove("ls_address");
                    obj.remove("agentapi_bin");
                }
                if !allow_takeover && let Some(ref old) = existing {
                    let start_time = self.probe.pid_start_time(*root_pid);
                    let _ = self.store.record_live_window_observer(
                        &old.conversation_id,
                        *root_pid,
                        start_time,
                        &harness_lower,
                        now,
                    );
                }
                let reg = self.register_session_with_barrier(
                    &RegisterSessionParams {
                        harness: harness_lower,
                        profile_ns: if profile_ns.trim().is_empty() {
                            "default".to_string()
                        } else {
                            profile_ns.clone()
                        },
                        native_session_id: native_session_id.clone(),
                        root_pid: *root_pid,
                        harness_version: harness_version.clone(),
                        sandbox_mode: sandbox_mode.clone(),
                        permission_mode: permission_mode.clone(),
                        cwd: cwd.clone(),
                        git_branch: git_branch.clone(),
                        model: model.clone(),
                        endpoint_meta: clean_meta.clone(),
                        start_source: start_source.clone(),
                        derived_from_session_id: derived_from_session_id.clone(),
                        now,
                    },
                    allow_takeover,
                )?;
                if harness.eq_ignore_ascii_case("agy")
                    && (is_outside_op || self.probe.verify_agy_hook_parent(*root_pid, peer.pid))
                {
                    self.capture_agy_creds_and_nudge(
                        &reg.conversation_id,
                        *root_pid,
                        req.caller.agy_ls_address.as_deref(),
                        req.caller.agy_csrf_token.as_deref(),
                        now,
                    );
                }
                self.spawn_async_host_enrichment(
                    &reg.attachment_id,
                    reg.location_rev,
                    *root_pid,
                    cwd,
                    &clean_meta,
                );
                let _ = self
                    .restart_engine
                    .on_session_reconnected(self, &reg.conversation_id);
                self.spawn_async_version_and_selfcheck(
                    harness,
                    Some(&reg.attachment_id),
                    *root_pid,
                    harness_version,
                    now,
                );
                Ok(RpcResult::RegisteredSession {
                    conversation_id: reg.conversation_id,
                    attachment_id: reg.attachment_id,
                    attachment_gen: reg.attachment_gen,
                    hook_token: reg.hook_token,
                    already_joined_as: reg.already_joined_as,
                    reclaim_candidate: reg.reclaim_candidate,
                })
            }
            RpcMethod::SessionEnd {
                harness,
                native_session_id,
                reason,
                root_pid,
                agent_id,
            } => {
                require_hook_channel(channel, "SessionEnd")?;
                if agent_id.as_deref().is_some_and(|s| !s.trim().is_empty()) {
                    return Err(RpcError::new(
                        ErrorCode::SubagentDenied,
                        "subagent SessionEnd events are ignored (`ADR-0009`)",
                    ));
                }
                let is_self_hook = self.probe.is_self_callyard_binary(peer.pid);
                let is_outside_op =
                    !is_self_hook && self.probe.check_peer_pid(peer.pid).is_operator_terminal;
                if !is_self_hook && !is_outside_op {
                    return Err(RpcError::new(
                        ErrorCode::Forbidden,
                        "hook.sock SessionEnd requires the genuine `callyard` hook binary",
                    ));
                }
                if !self.restart_engine.ensure_boot_transition_recorded(self) {
                    return Err(RpcError::new(
                        ErrorCode::Internal,
                        "daemon startup boot transition still pending; retry registration shortly",
                    ));
                }
                let harness_lower = harness.to_ascii_lowercase();
                let att = self
                    .store
                    .get_active_attachment_by_native(&harness_lower, native_session_id)
                    .map_err(store_to_rpc_err)?;
                // Snapshot host attachment metadata BEFORE detaching so graceful `SIGHUP` host quits
                // (`cmux 2`, `rex`, `tmux`) can still be distinguished from normal tab closes!
                let detached_host_rec = att.as_ref().and_then(|a| {
                    self.store
                        .list_active_host_attachments()
                        .ok()
                        .and_then(|list| {
                            list.into_iter()
                                .find(|r| r.attachment_id == a.attachment_id)
                        })
                });
                let _permit = att
                    .as_ref()
                    .map(|a| self.barrier.acquire(&a.conversation_id));
                let pid_ok = is_outside_op
                    || *root_pid == peer.pid
                    || self.probe.is_pid_descendant_of(*root_pid, peer.pid);
                if !pid_ok {
                    return Err(RpcError::new(
                        ErrorCode::PeerPidMismatch,
                        "SessionEnd peer PID is not root_pid or a descendant",
                    ));
                }
                let out = self
                    .store
                    .record_session_end(&harness_lower, native_session_id, reason, *root_pid, now)
                    .map_err(store_to_rpc_err)?;
                if out.detached_attachments > 0 && harness_lower == "agy" {
                    self.agy_creds.remove(&out.conversation_id);
                }
                // Only emit `session_ended` when an attachment was actually detached (`R2-L2`).
                if out.detached_attachments > 0 {
                    self.emit_event(
                        "session_ended",
                        serde_json::json!({
                            "conversation_id": out.conversation_id,
                            "harness": harness_lower,
                            "reason": reason,
                            "clear_lineage_recorded": out.clear_lineage_recorded,
                        }),
                        now,
                    );
                    if reason != "clear"
                        && let Some(host_rec) = detached_host_rec
                    {
                        self.spawn_post_session_end_host_quit_check(host_rec);
                    }
                }
                Ok(RpcResult::SessionEnded {
                    conversation_id: out.conversation_id,
                    detached_attachments: out.detached_attachments,
                    clear_lineage_recorded: out.clear_lineage_recorded,
                })
            }
            RpcMethod::AuthorizeCall {
                harness,
                native_session_id,
                attachment_id,
                tool_use_id,
                command_sha256,
                agent_id,
                ttl_secs,
            } => {
                require_hook_channel(channel, "AuthorizeCall")?;
                if agent_id.as_deref().is_some_and(|s| !s.trim().is_empty()) {
                    return Err(RpcError::new(
                        ErrorCode::SubagentDenied,
                        "subagents are denied Callyard call authorization (`ADR-0009`)",
                    ));
                }
                self.handle_authorize_call(
                    peer,
                    harness,
                    native_session_id,
                    attachment_id.as_deref(),
                    tool_use_id,
                    command_sha256,
                    ttl_secs.unwrap_or(u64::try_from(DEFAULT_CALL_TICKET_TTL_SECS).unwrap_or(60)),
                    &req.caller,
                    now,
                )
            }
            RpcMethod::JoinAs {
                name,
                target_session,
                reclaim,
                description,
                confirmation_id,
            } => match self.authenticate_caller(channel, peer, req)? {
                AuthOutcome::ReplayOnly {
                    principal,
                    request_digest,
                } => {
                    self.serve_cached_replay(&principal, req.op_id.as_deref(), &request_digest, now)
                }
                AuthOutcome::Ready(principal) => self.handle_join_as(
                    &principal,
                    req.op_id.as_deref(),
                    &req.method,
                    name.as_deref(),
                    target_session.as_deref(),
                    *reclaim,
                    description,
                    confirmation_id.as_deref(),
                    now,
                ),
            },
            RpcMethod::Leave {
                for_member,
                confirmation_id,
            } => match self.authenticate_caller(channel, peer, req)? {
                AuthOutcome::ReplayOnly {
                    principal,
                    request_digest,
                } => {
                    self.serve_cached_replay(&principal, req.op_id.as_deref(), &request_digest, now)
                }
                AuthOutcome::Ready(principal) => self.handle_leave(
                    &principal,
                    req.op_id.as_deref(),
                    &req.method,
                    for_member.as_deref(),
                    confirmation_id.as_deref(),
                    now,
                ),
            },
            RpcMethod::Rename {
                new_name,
                for_member,
                confirmation_id,
            } => match self.authenticate_caller(channel, peer, req)? {
                AuthOutcome::ReplayOnly {
                    principal,
                    request_digest,
                } => {
                    self.serve_cached_replay(&principal, req.op_id.as_deref(), &request_digest, now)
                }
                AuthOutcome::Ready(principal) => self.handle_rename(
                    &principal,
                    req.op_id.as_deref(),
                    &req.method,
                    new_name,
                    for_member.as_deref(),
                    confirmation_id.as_deref(),
                    now,
                ),
            },
            RpcMethod::Describe {
                description,
                for_member,
                confirmation_id,
            } => match self.authenticate_caller(channel, peer, req)? {
                AuthOutcome::ReplayOnly {
                    principal,
                    request_digest,
                } => {
                    self.serve_cached_replay(&principal, req.op_id.as_deref(), &request_digest, now)
                }
                AuthOutcome::Ready(principal) => self.handle_describe(
                    &principal,
                    req.op_id.as_deref(),
                    &req.method,
                    description,
                    for_member.as_deref(),
                    confirmation_id.as_deref(),
                    now,
                ),
            },
            RpcMethod::List => {
                let principal = self.require_ready_caller(channel, peer, req)?;
                if matches!(
                    principal,
                    Principal::UnjoinedRoot { .. } | Principal::Hook { .. }
                ) {
                    return Err(RpcError::new(
                        ErrorCode::Forbidden,
                        "unjoined sessions cannot list yard members (`ADR-0004`)",
                    ));
                }
                let (eff, _, _, _) = self.guardrail_snapshot();
                let members = self.store.list_members().map_err(store_to_rpc_err)?;
                Ok(RpcResult::MemberList {
                    guardrails_mode: eff,
                    members,
                })
            }
            RpcMethod::Find { term } => {
                let principal = self.require_ready_caller(channel, peer, req)?;
                self.handle_find(&principal, term)
            }
            RpcMethod::Send {
                msg_type,
                recipients,
                body,
            } => match self.authenticate_caller(channel, peer, req)? {
                AuthOutcome::ReplayOnly {
                    principal,
                    request_digest,
                } => {
                    self.serve_cached_replay(&principal, req.op_id.as_deref(), &request_digest, now)
                }
                AuthOutcome::Ready(principal) => self.handle_send(
                    &principal,
                    req.op_id.as_deref(),
                    &req.method,
                    *msg_type,
                    recipients,
                    body,
                    now,
                ),
            },
            RpcMethod::Reply {
                target_short_id,
                body,
                note,
                extra_recipients,
            } => match self.authenticate_caller(channel, peer, req)? {
                AuthOutcome::ReplayOnly {
                    principal,
                    request_digest,
                } => {
                    self.serve_cached_replay(&principal, req.op_id.as_deref(), &request_digest, now)
                }
                AuthOutcome::Ready(principal) => self.handle_reply(
                    &principal,
                    req.op_id.as_deref(),
                    &req.method,
                    target_short_id,
                    body,
                    note.as_deref(),
                    extra_recipients,
                    None,
                    now,
                ),
            },
            RpcMethod::Subscribe {
                event_kind,
                for_member,
                confirmation_id,
            } => match self.authenticate_caller(channel, peer, req)? {
                AuthOutcome::ReplayOnly {
                    principal,
                    request_digest,
                } => {
                    self.serve_cached_replay(&principal, req.op_id.as_deref(), &request_digest, now)
                }
                AuthOutcome::Ready(principal) => self.handle_subscribe(
                    &principal,
                    req.op_id.as_deref(),
                    &req.method,
                    event_kind,
                    for_member.as_deref(),
                    confirmation_id.as_deref(),
                    now,
                ),
            },
            RpcMethod::Unsubscribe {
                event_kind,
                for_member,
                confirmation_id,
            } => match self.authenticate_caller(channel, peer, req)? {
                AuthOutcome::ReplayOnly {
                    principal,
                    request_digest,
                } => {
                    self.serve_cached_replay(&principal, req.op_id.as_deref(), &request_digest, now)
                }
                AuthOutcome::Ready(principal) => self.handle_unsubscribe(
                    &principal,
                    req.op_id.as_deref(),
                    &req.method,
                    event_kind,
                    for_member.as_deref(),
                    confirmation_id.as_deref(),
                    now,
                ),
            },
            RpcMethod::Pause {
                reason,
                confirmation_id,
            } => match self.authenticate_caller(channel, peer, req)? {
                AuthOutcome::ReplayOnly {
                    principal,
                    request_digest,
                } => {
                    self.serve_cached_replay(&principal, req.op_id.as_deref(), &request_digest, now)
                }
                AuthOutcome::Ready(principal) => self.handle_pause(
                    &principal,
                    req.op_id.as_deref(),
                    &req.method,
                    reason.as_deref(),
                    confirmation_id.as_deref(),
                    now,
                ),
            },
            RpcMethod::Resume {
                drop_held,
                include_dnd,
                confirmation_id,
            } => match self.authenticate_caller(channel, peer, req)? {
                AuthOutcome::ReplayOnly {
                    principal,
                    request_digest,
                } => {
                    self.serve_cached_replay(&principal, req.op_id.as_deref(), &request_digest, now)
                }
                AuthOutcome::Ready(principal) => self.handle_resume(
                    &principal,
                    req.op_id.as_deref(),
                    &req.method,
                    *drop_held,
                    *include_dnd,
                    confirmation_id.as_deref(),
                    now,
                ),
            },
            RpcMethod::EventCmdAdd {
                event_kind,
                executable,
                args,
                cwd,
                timeout_ms,
                max_output_bytes,
                policy,
                confirmation_id,
            } => {
                let principal = self.require_ready_caller(channel, peer, req)?;
                self.handle_event_cmd_add(
                    &principal,
                    req.op_id.as_deref(),
                    &req.method,
                    event_kind,
                    executable,
                    args,
                    cwd,
                    *timeout_ms,
                    *max_output_bytes,
                    *policy,
                    confirmation_id.as_deref(),
                    now,
                )
            }
            RpcMethod::EventCmdList => {
                let principal = self.require_ready_caller(channel, peer, req)?;
                if !principal.is_outside_operator() {
                    return Err(RpcError::new(
                        ErrorCode::NotOperatorTerminal,
                        "listing event commands requires a verified outside operator terminal",
                    ));
                }
                let commands = self.store.list_event_commands().map_err(store_to_rpc_err)?;
                Ok(RpcResult::EventCommandList { commands })
            }
            RpcMethod::EventCmdRemove {
                command_id,
                confirmation_id,
            } => {
                let principal = self.require_ready_caller(channel, peer, req)?;
                self.handle_event_cmd_remove(
                    &principal,
                    req.op_id.as_deref(),
                    &req.method,
                    command_id,
                    confirmation_id.as_deref(),
                    now,
                )
            }
            RpcMethod::PollEvents { after_seq, limit } => {
                let principal = self.require_ready_caller(channel, peer, req)?;
                if !principal.is_watch_operator() {
                    return Err(RpcError::new(
                        ErrorCode::NotOperatorTerminal,
                        "polling the operator event stream requires a verified outside operator terminal or enrolled Companion (`ADR-0004`, `ADR-0012`)",
                    ));
                }
                let (events, latest_seq, gap_dropped) = self
                    .store
                    .poll_event_log(*after_seq, limit.unwrap_or(100))
                    .map_err(store_to_rpc_err)?;
                Ok(RpcResult::EventPollResult {
                    events,
                    latest_seq,
                    gap_dropped,
                })
            }
            RpcMethod::StreamEvents { .. } => Err(RpcError::new(
                ErrorCode::BadRequest,
                "StreamEvents must be opened over the streaming UDS listener",
            )),
            RpcMethod::SweepGoneMembers => {
                let principal = self.require_ready_caller(channel, peer, req)?;
                if !principal.is_outside_operator() {
                    return Err(RpcError::new(
                        ErrorCode::NotOperatorTerminal,
                        "gone-member housekeeping requires a verified outside operator terminal",
                    ));
                }
                let marked_gone = self
                    .store
                    .sweep_gone_members(now)
                    .map_err(store_to_rpc_err)?;
                Ok(RpcResult::GoneSweepSummary { marked_gone })
            }
            RpcMethod::Show { short_id } => {
                let principal = self.require_ready_caller(channel, peer, req)?;
                self.handle_show(&principal, short_id)
            }
            RpcMethod::OpLookup { op_id } => {
                let principal = self.require_ready_caller(channel, peer, req)?;
                self.handle_op_lookup(&principal, op_id, now)
            }
            RpcMethod::Inbox { cursor } => {
                let principal = self.require_ready_caller(channel, peer, req)?;
                self.handle_inbox(&principal, cursor.as_deref(), now)
            }
            RpcMethod::Confirm { confirmation_id } => {
                let principal = self.require_ready_caller(channel, peer, req)?;
                if !principal.is_outside_operator() {
                    return Err(RpcError::new(
                        ErrorCode::NotOperatorTerminal,
                        "`callyard confirm` must be executed from a verified outside operator terminal",
                    ));
                }
                let digest = canonical_request_digest(&req.method)
                    .map_err(|e| RpcError::new(ErrorCode::Internal, e.to_string()))?;
                let detail_opt = self.store.get_confirmation_detail(confirmation_id).ok();
                if detail_opt
                    .as_ref()
                    .is_some_and(|d| d.action_kind == "companion_trust")
                {
                    return Err(RpcError::new(
                        ErrorCode::Forbidden,
                        "enrolling Companion requires explicit binding verification via `callyard confirm <id> --binding <sha256>` or interactive `callyard companion trust` ceremony (`ADR-0012` §5)",
                    ));
                }
                let companion_enrolled = self.load_enrolled_companion_trust()?.0.is_some();
                let banner_truncated = detail_opt.as_ref().is_none_or(|detail| {
                    detail.display_json.as_ref().is_none_or(|v| {
                        v.get("banner_truncated")
                            .and_then(serde_json::Value::as_bool)
                            .unwrap_or(false)
                    }) || matches!(detail.action_kind.as_str(), "brb_then" | "event_cmd_add")
                });
                let other_approver_available = companion_enrolled
                    || (!banner_truncated
                        && self.notifier.supports_interactive_confirmation()
                        && self.is_notifier_banner_active(confirmation_id));
                let summary_for_res = detail_opt.map(|d| d.display_summary).unwrap_or_default();
                let surface = principal.surface_name();
                let peer_pid = peer.pid;
                let outcome = self
                    .store
                    .execute_idempotent(
                        &principal.idempotency_key(),
                        req.op_id.as_deref(),
                        &digest,
                        now,
                        DEFAULT_IDEMPOTENCY_TTL_SECS,
                        |tx| {
                            let (action_kind, _, _) = Store::decide_confirmation_v5_tx(
                                tx,
                                confirmation_id,
                                None,
                                ConfirmationDecisionKind::Approve,
                                surface,
                                peer_pid,
                                !other_approver_available,
                                now,
                            )?;
                            Ok(RpcResult::Confirmed {
                                confirmation_id: confirmation_id.clone(),
                                action_kind,
                                summary: summary_for_res.clone(),
                            })
                        },
                    )
                    .map_err(store_to_rpc_err)?;
                if outcome.is_executed() {
                    self.clear_notifier_banner_active(confirmation_id);
                    self.spawn_withdraw_notification(confirmation_id);
                    self.drain_committed_events();
                }
                Ok(outcome.into_inner())
            }
            RpcMethod::RecordCompaction {
                harness,
                native_session_id,
                attachment_id,
                agent_id,
            } => {
                require_hook_channel(channel, "RecordCompaction")?;
                if agent_id.as_deref().is_some_and(|s| !s.trim().is_empty()) {
                    return Err(RpcError::new(
                        ErrorCode::SubagentDenied,
                        "subagent compaction events are ignored",
                    ));
                }
                let att = self.authenticate_hook_attachment(
                    peer,
                    harness,
                    native_session_id,
                    attachment_id.as_deref(),
                    &req.caller,
                    now,
                )?;
                let (epoch, mem_epoch) = self
                    .store
                    .record_compaction_with_membership(&att.conversation_id)
                    .map_err(store_to_rpc_err)?;
                Ok(RpcResult::CompactionRecorded {
                    conversation_id: att.conversation_id,
                    compaction_epoch: epoch,
                    membership_epoch: mem_epoch,
                })
            }
            RpcMethod::CheckGuidance {
                harness,
                native_session_id,
                attachment_id,
            } => {
                require_hook_channel(channel, "CheckGuidance")?;
                let aid = (!attachment_id.is_empty()).then_some(attachment_id.as_str());
                let att = self.authenticate_hook_attachment(
                    peer,
                    harness,
                    native_session_id,
                    aid,
                    &req.caller,
                    now,
                )?;
                let (restore, comp, delivered, mem_epoch, is_joined) = self
                    .store
                    .check_guidance_with_membership(&att.conversation_id)
                    .map_err(store_to_rpc_err)?;
                Ok(RpcResult::GuidanceCheck {
                    restore_guidance: restore,
                    compaction_epoch: comp,
                    guidance_delivered_epoch: delivered,
                    membership_epoch: mem_epoch,
                    is_joined,
                    guidance_text: restore.then(|| STANDING_GUIDANCE.to_string()),
                })
            }
            RpcMethod::AckGuidance {
                harness,
                native_session_id,
                attachment_id,
                epoch,
                membership_epoch,
            } => {
                require_hook_channel(channel, "AckGuidance")?;
                if *membership_epoch <= 0 {
                    return Err(RpcError::new(
                        ErrorCode::BadRequest,
                        "AckGuidance requires a positive originating membership_epoch",
                    ));
                }
                let aid = (!attachment_id.is_empty()).then_some(attachment_id.as_str());
                let att = self.authenticate_hook_attachment(
                    peer,
                    harness,
                    native_session_id,
                    aid,
                    &req.caller,
                    now,
                )?;
                let delivered = self
                    .store
                    .ack_guidance(&att.conversation_id, *membership_epoch, *epoch)
                    .map_err(store_to_rpc_err)?;
                Ok(RpcResult::GuidanceAcked {
                    conversation_id: att.conversation_id,
                    guidance_delivered_epoch: delivered,
                })
            }
            RpcMethod::ObserveDelivery {
                delivery_id,
                attempt_id,
                recipient_epoch,
                native_corr_id,
                envelope_sha256,
                harness,
                native_session_id,
                attachment_id,
            } => {
                require_hook_channel(channel, "ObserveDelivery")?;
                let aid = (!attachment_id.is_empty()).then_some(attachment_id.as_str());
                let att = self.authenticate_hook_attachment(
                    peer,
                    harness,
                    native_session_id,
                    aid,
                    &req.caller,
                    now,
                )?;
                let (status, preserved_uncertain) = self
                    .store
                    .observe_delivery_attempt(
                        delivery_id,
                        attempt_id,
                        &att.conversation_id,
                        *recipient_epoch,
                        native_corr_id,
                        envelope_sha256,
                        now,
                    )
                    .map_err(store_to_rpc_err)?;
                Ok(RpcResult::DeliveryObserved {
                    delivery_id: delivery_id.clone(),
                    status,
                    preserved_uncertain_attempt_id: preserved_uncertain,
                })
            }
            RpcMethod::ObservePrompt {
                harness,
                native_session_id,
                short_id,
                envelope_sha256,
                native_corr_id,
            } => {
                require_hook_channel(channel, "ObservePrompt")?;
                let att = self.authenticate_hook_attachment(
                    peer,
                    harness,
                    native_session_id,
                    None,
                    &req.caller,
                    now,
                )?;
                let normalized_short = parse_short_id(short_id)
                    .map_err(|e| RpcError::new(ErrorCode::BadRequest, e.to_string()))?;
                if let Some(dlv) = self
                    .store
                    .find_observable_delivery_by_short_id_and_sha(
                        &att.conversation_id,
                        &normalized_short,
                        envelope_sha256,
                    )
                    .map_err(store_to_rpc_err)?
                    && let Some(attempt_id) = dlv
                        .uncertain_attempt_id
                        .as_deref()
                        .or(dlv.attempt_id.as_deref())
                {
                    let (status, preserved) = self
                        .store
                        .observe_delivery_attempt(
                            &dlv.delivery_id,
                            attempt_id,
                            &att.conversation_id,
                            dlv.recipient_epoch,
                            native_corr_id,
                            envelope_sha256,
                            now,
                        )
                        .map_err(store_to_rpc_err)?;
                    return Ok(RpcResult::PromptObserved {
                        resolved_delivery_id: Some(dlv.delivery_id),
                        status: Some(status),
                        preserved_uncertain_attempt_id: preserved,
                    });
                }
                Ok(RpcResult::PromptObserved {
                    resolved_delivery_id: None,
                    status: None,
                    preserved_uncertain_attempt_id: None,
                })
            }
            RpcMethod::RecordExternalIntent {
                kind,
                target_paths,
                summary,
                confirmation_id,
            } => {
                let principal = self.require_ready_caller(channel, peer, req)?;
                let g = self
                    .guardrails
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let pending = self.prepare_control_with_confirmation_locked(
                    &g,
                    &principal,
                    ActionClass::HighImpactHostControl,
                    "external_intent",
                    &serde_json::json!({
                        "kind": kind,
                        "target_paths": target_paths,
                        "summary": summary
                    }),
                    summary,
                    confirmation_id.as_deref(),
                    now,
                )?;
                // Atomic single-tx confirmation consumption + external_intents insert (`B4` #5).
                let intent_id = self
                    .store
                    .record_external_intent_with_confirm(
                        kind,
                        target_paths,
                        summary,
                        pending
                            .as_ref()
                            .map(|(c, a, s)| (c.as_str(), a.as_str(), s.as_str())),
                        now,
                    )
                    .map_err(store_to_rpc_err)?;
                if pending.is_some() {
                    self.drain_committed_events();
                }
                Ok(RpcResult::ExternalIntentRecorded { intent_id })
            }
            RpcMethod::CompleteExternalIntent {
                intent_id,
                outcome,
                details,
            } => {
                let principal = self.require_ready_caller(channel, peer, req)?;
                if !principal.is_outside_operator() {
                    return Err(RpcError::new(
                        ErrorCode::NotOperatorTerminal,
                        "completing an external intent requires a verified outside operator terminal",
                    ));
                }
                self.store
                    .complete_external_intent(intent_id, outcome, details, now)
                    .map_err(store_to_rpc_err)?;
                Ok(RpcResult::ExternalIntentCompleted {
                    intent_id: intent_id.clone(),
                    outcome: outcome.clone(),
                })
            }
            RpcMethod::RunRetentionSweep => {
                let principal = self.require_ready_caller(channel, peer, req)?;
                if !principal.is_outside_operator() {
                    return Err(RpcError::new(
                        ErrorCode::NotOperatorTerminal,
                        "manual retention sweep requires a verified outside operator terminal",
                    ));
                }
                let mut summary = self.store.sweep_retention(now).map_err(store_to_rpc_err)?;
                if let Some(ref st_dir) = self.state_dir {
                    summary.log_files_pruned =
                        Store::sweep_old_log_files(st_dir, summary.retention_days, now);
                }
                Ok(RpcResult::RetentionSweep(summary))
            }
            RpcMethod::BrbStart {
                reason,
                wait_secs,
                then_cmd,
                client_id,
                confirmation_id,
            } => match self.authenticate_caller(channel, peer, req)? {
                AuthOutcome::ReplayOnly {
                    principal,
                    request_digest,
                } => {
                    self.serve_cached_replay(&principal, req.op_id.as_deref(), &request_digest, now)
                }
                AuthOutcome::Ready(principal) => self.handle_brb_start(
                    &principal,
                    req.op_id.as_deref(),
                    &req.method,
                    reason,
                    *wait_secs,
                    then_cmd.as_deref(),
                    client_id.as_deref(),
                    confirmation_id.as_deref(),
                    now,
                ),
            },
            RpcMethod::BrbStatus { run_id } => {
                let principal = self.require_ready_caller(channel, peer, req)?;
                self.handle_brb_status(&principal, run_id.as_deref(), now)
            }
            RpcMethod::BrbCancel { run_id } => {
                match self.authenticate_caller(channel, peer, req)? {
                    AuthOutcome::ReplayOnly {
                        principal,
                        request_digest,
                    } => self.serve_cached_replay(
                        &principal,
                        req.op_id.as_deref(),
                        &request_digest,
                        now,
                    ),
                    AuthOutcome::Ready(principal) => self.handle_brb_cancel(
                        &principal,
                        req.op_id.as_deref(),
                        &req.method,
                        run_id.as_deref(),
                        now,
                    ),
                }
            }
            RpcMethod::BrbProceed {
                run_id,
                client_id,
                expected_cmd_hash,
                expected_roster_revision,
            } => {
                let principal = self.require_ready_caller(channel, peer, req)?;
                self.handle_brb_proceed(
                    &principal,
                    peer.pid,
                    req.op_id.as_deref(),
                    &req.method,
                    run_id.as_deref(),
                    client_id.as_deref(),
                    expected_cmd_hash.as_deref(),
                    *expected_roster_revision,
                    now,
                )
            }
            RpcMethod::BrbClaimThenGrant {
                run_id,
                client_id,
                expected_cmd_hash,
                expected_roster_revision,
            } => {
                let principal = self.require_ready_caller(channel, peer, req)?;
                self.handle_brb_claim_then_grant(
                    &principal,
                    peer.pid,
                    run_id,
                    client_id,
                    expected_cmd_hash,
                    *expected_roster_revision,
                    now,
                )
            }
            RpcMethod::BrbReportThenOutcome {
                run_id,
                client_id,
                exit_code,
                uncertain,
                note,
            } => {
                let principal = self.require_ready_caller(channel, peer, req)?;
                self.handle_brb_report_then_outcome(
                    &principal, run_id, client_id, *exit_code, *uncertain, note, now,
                )
            }
            RpcMethod::FocusMember {
                member_name,
                expected_conversation_id,
                expected_membership_epoch,
                expected_attachment_gen,
            } => {
                let principal = self.require_ready_caller(channel, peer, req)?;
                self.handle_focus_member(
                    &principal,
                    member_name,
                    expected_conversation_id.as_deref(),
                    *expected_membership_epoch,
                    *expected_attachment_gen,
                )
            }
            RpcMethod::ProbeRestarts => {
                let principal = self.require_ready_caller(channel, peer, req)?;
                self.handle_probe_restarts(&principal)
            }
            RpcMethod::SendAlert { message, urgent } => {
                match self.authenticate_caller(channel, peer, req)? {
                    AuthOutcome::ReplayOnly {
                        principal,
                        request_digest,
                    } => self.serve_cached_replay(
                        &principal,
                        req.op_id.as_deref(),
                        &request_digest,
                        now,
                    ),
                    AuthOutcome::Ready(principal) => self.handle_send_alert(
                        &principal,
                        req.op_id.as_deref(),
                        &req.method,
                        message,
                        *urgent,
                        now,
                    ),
                }
            }
            RpcMethod::FocusAlert { alert_id } => {
                let authorized = match self.authenticate_caller(channel, peer, req) {
                    Ok(AuthOutcome::Ready(p)) => p.is_operator(),
                    _ => false,
                } || self.probe.is_notifier_callback(peer.pid);
                if !authorized {
                    return Err(RpcError::new(
                        ErrorCode::NotOperatorTerminal,
                        "`callyard focus-alert` requires a verified operator or CallyardNotifier callback",
                    ));
                }
                self.handle_focus_alert(alert_id)
            }
            RpcMethod::SetMute {
                muted,
                duration_secs,
            } => match self.authenticate_caller(channel, peer, req)? {
                AuthOutcome::ReplayOnly {
                    principal,
                    request_digest,
                } => {
                    self.serve_cached_replay(&principal, req.op_id.as_deref(), &request_digest, now)
                }
                AuthOutcome::Ready(principal) => self.handle_set_mute(
                    &principal,
                    req.op_id.as_deref(),
                    &req.method,
                    *muted,
                    *duration_secs,
                    None,
                    now,
                ),
            },
            RpcMethod::SetUrgentAllowed {
                member_name,
                allowed,
                confirmation_id,
            } => {
                let principal = self.require_ready_caller(channel, peer, req)?;
                self.handle_set_urgent_allowed(
                    &principal,
                    req.op_id.as_deref(),
                    &req.method,
                    member_name,
                    *allowed,
                    confirmation_id.as_deref(),
                    now,
                )
            }
            RpcMethod::SetQuietHours {
                spec,
                clear,
                tz_offset_mins,
            } => match self.authenticate_caller(channel, peer, req)? {
                AuthOutcome::ReplayOnly {
                    principal,
                    request_digest,
                } => {
                    self.serve_cached_replay(&principal, req.op_id.as_deref(), &request_digest, now)
                }
                AuthOutcome::Ready(principal) => self.handle_set_quiet_hours(
                    &principal,
                    req.op_id.as_deref(),
                    &req.method,
                    spec.as_deref(),
                    *clear,
                    *tz_offset_mins,
                    None,
                    now,
                ),
            },
            RpcMethod::SetAlertConfig {
                urgent_sound,
                paired_audio_fallback,
                owed_reminder_secs,
            } => match self.authenticate_caller(channel, peer, req)? {
                AuthOutcome::ReplayOnly {
                    principal,
                    request_digest,
                } => {
                    self.serve_cached_replay(&principal, req.op_id.as_deref(), &request_digest, now)
                }
                AuthOutcome::Ready(principal) => self.handle_set_alert_config(
                    &principal,
                    req.op_id.as_deref(),
                    &req.method,
                    urgent_sound.as_deref(),
                    *paired_audio_fallback,
                    *owed_reminder_secs,
                    now,
                ),
            },
            RpcMethod::SetDnd {
                for_member,
                duration_secs,
                indefinite,
                off,
            } => match self.authenticate_caller(channel, peer, req)? {
                AuthOutcome::ReplayOnly {
                    principal,
                    request_digest,
                } => {
                    self.serve_cached_replay(&principal, req.op_id.as_deref(), &request_digest, now)
                }
                AuthOutcome::Ready(principal) => self.handle_set_dnd(
                    &principal,
                    req.op_id.as_deref(),
                    &req.method,
                    for_member.as_deref(),
                    *duration_secs,
                    *indefinite,
                    *off,
                    None,
                    now,
                ),
            },
            RpcMethod::ListOwed { include_closed } => {
                let principal = self.require_ready_caller(channel, peer, req)?;
                self.handle_list_owed(&principal, *include_closed, now)
            }
            RpcMethod::WatchSnapshot => {
                let principal = self.require_ready_caller(channel, peer, req)?;
                self.handle_watch_snapshot(&principal, req.op_id.as_deref(), 50, 20, now)
            }
            RpcMethod::FireOwedReminders => {
                let principal = self.require_ready_caller(channel, peer, req)?;
                self.handle_fire_owed_reminders(&principal, now)
            }
            RpcMethod::ReportAttachmentState {
                harness,
                native_session_id,
                attachment_id,
                state,
                agent_id,
            } => {
                require_hook_channel(channel, "ReportAttachmentState")?;
                if agent_id.as_deref().is_some_and(|s| !s.trim().is_empty()) {
                    return Err(RpcError::new(
                        ErrorCode::SubagentDenied,
                        "subagent attachment state reports are ignored (`ADR-0009`)",
                    ));
                }
                let att = self.authenticate_hook_attachment(
                    peer,
                    harness,
                    native_session_id,
                    attachment_id.as_deref(),
                    &req.caller,
                    now,
                )?;
                let state_update = self
                    .store
                    .update_attachment_state_and_arm_reminders(&att.attachment_id, state, now)
                    .map_err(store_to_rpc_err)?;
                if state_update.state_changed || state_update.armed_owed_reminders > 0 {
                    self.emit_event(
                        "attachment_state_changed",
                        serde_json::json!({
                            "conversation_id": att.conversation_id,
                            "attachment_id": att.attachment_id,
                            "state": state,
                            "armed_owed_reminders": state_update.armed_owed_reminders,
                        }),
                        now,
                    );
                }
                Ok(RpcResult::AttachmentStateUpdated {
                    conversation_id: att.conversation_id,
                    attachment_id: att.attachment_id,
                    state: state.clone(),
                    armed_owed_reminders: state_update.armed_owed_reminders,
                })
            }
            RpcMethod::CorrelateToolResult {
                harness,
                native_session_id,
                attachment_id,
                tool_use_id,
                outcome,
                state,
                agent_id,
            } => {
                require_hook_channel(channel, "CorrelateToolResult")?;
                if agent_id.as_deref().is_some_and(|s| !s.trim().is_empty()) {
                    return Err(RpcError::new(
                        ErrorCode::SubagentDenied,
                        "subagent tool completion reports are ignored (`ADR-0009`)",
                    ));
                }
                let att = self.authenticate_hook_attachment(
                    peer,
                    harness,
                    native_session_id,
                    attachment_id.as_deref(),
                    &req.caller,
                    now,
                )?;
                let armed = self.report_state_with_tool_correlation_for_plugin(
                    &att,
                    state,
                    Some(tool_use_id),
                    Some(outcome),
                )?;
                Ok(RpcResult::AttachmentStateUpdated {
                    conversation_id: att.conversation_id,
                    attachment_id: att.attachment_id,
                    state: state.clone(),
                    armed_owed_reminders: armed,
                })
            }
            RpcMethod::CompanionTrust {
                bundle_path,
                revoke,
                confirmation_id,
            } => {
                let principal = self.require_ready_caller(channel, peer, req)?;
                self.handle_companion_trust(
                    &principal,
                    req.op_id.as_deref(),
                    &req.method,
                    bundle_path.as_deref(),
                    *revoke,
                    confirmation_id.as_deref(),
                    now,
                )
            }
            RpcMethod::CompanionTrustStatus => {
                let principal = self.require_ready_caller(channel, peer, req)?;
                self.handle_companion_trust_status(&principal)
            }
            RpcMethod::CreateGroup {
                name,
                parent_group_id,
                description,
            } => match self.authenticate_caller(channel, peer, req)? {
                AuthOutcome::ReplayOnly {
                    principal,
                    request_digest,
                } => {
                    self.serve_cached_replay(&principal, req.op_id.as_deref(), &request_digest, now)
                }
                AuthOutcome::Ready(principal) => self.handle_create_group(
                    &principal,
                    req.op_id.as_deref(),
                    &req.method,
                    name,
                    parent_group_id.as_deref(),
                    description,
                    now,
                ),
            },
            RpcMethod::UpdateGroup {
                group_id,
                name,
                parent_group_id,
                description,
                expected_revision,
            } => match self.authenticate_caller(channel, peer, req)? {
                AuthOutcome::ReplayOnly {
                    principal,
                    request_digest,
                } => {
                    self.serve_cached_replay(&principal, req.op_id.as_deref(), &request_digest, now)
                }
                AuthOutcome::Ready(principal) => self.handle_update_group(
                    &principal,
                    req.op_id.as_deref(),
                    &req.method,
                    group_id,
                    name.as_deref(),
                    parent_group_id.as_ref().map(|o| o.as_deref()),
                    description.as_deref(),
                    *expected_revision,
                    now,
                ),
            },
            RpcMethod::DeleteGroup {
                group_id,
                expected_revision,
            } => match self.authenticate_caller(channel, peer, req)? {
                AuthOutcome::ReplayOnly {
                    principal,
                    request_digest,
                } => {
                    self.serve_cached_replay(&principal, req.op_id.as_deref(), &request_digest, now)
                }
                AuthOutcome::Ready(principal) => self.handle_delete_group(
                    &principal,
                    req.op_id.as_deref(),
                    &req.method,
                    group_id,
                    *expected_revision,
                    now,
                ),
            },
            RpcMethod::SetGroupMembers {
                group_id,
                conversation_ids,
                expected_revision,
                expected_members,
                expected_source_group_revisions,
            } => match self.authenticate_caller(channel, peer, req)? {
                AuthOutcome::ReplayOnly {
                    principal,
                    request_digest,
                } => {
                    self.serve_cached_replay(&principal, req.op_id.as_deref(), &request_digest, now)
                }
                AuthOutcome::Ready(principal) => self.handle_set_group_members(
                    &principal,
                    req.op_id.as_deref(),
                    &req.method,
                    group_id,
                    conversation_ids,
                    *expected_revision,
                    expected_members,
                    expected_source_group_revisions,
                    now,
                ),
            },
            RpcMethod::ReorderGroups {
                group_orders,
                member_orders,
                expected_group_revisions,
            } => match self.authenticate_caller(channel, peer, req)? {
                AuthOutcome::ReplayOnly {
                    principal,
                    request_digest,
                } => {
                    self.serve_cached_replay(&principal, req.op_id.as_deref(), &request_digest, now)
                }
                AuthOutcome::Ready(principal) => self.handle_reorder_groups(
                    &principal,
                    req.op_id.as_deref(),
                    &req.method,
                    group_orders,
                    member_orders,
                    expected_group_revisions,
                    now,
                ),
            },
            RpcMethod::ListGroups => {
                let principal = self.require_ready_caller(channel, peer, req)?;
                self.handle_list_groups(&principal)
            }
            RpcMethod::PreviewRecipients { recipients } => {
                let principal = self.require_ready_caller(channel, peer, req)?;
                self.handle_preview_recipients(&principal, recipients)
            }
            RpcMethod::PreviewReply {
                target_short_id,
                extra_recipients,
            } => {
                let principal = self.require_ready_caller(channel, peer, req)?;
                self.handle_preview_reply(&principal, target_short_id, extra_recipients)
            }
            RpcMethod::SendValidated {
                msg_type,
                recipients,
                body,
                expected_recipient_digest,
            } => match self.authenticate_caller(channel, peer, req)? {
                AuthOutcome::ReplayOnly {
                    principal,
                    request_digest,
                } => {
                    self.serve_cached_replay(&principal, req.op_id.as_deref(), &request_digest, now)
                }
                AuthOutcome::Ready(principal) => self.handle_send_inner(
                    &principal,
                    req.op_id.as_deref(),
                    &req.method,
                    *msg_type,
                    recipients,
                    body,
                    expected_recipient_digest.as_deref(),
                    now,
                ),
            },
            RpcMethod::ReplyValidated {
                target_short_id,
                body,
                note,
                extra_recipients,
                expected_recipient_digest,
            } => match self.authenticate_caller(channel, peer, req)? {
                AuthOutcome::ReplayOnly {
                    principal,
                    request_digest,
                } => {
                    self.serve_cached_replay(&principal, req.op_id.as_deref(), &request_digest, now)
                }
                AuthOutcome::Ready(principal) => self.handle_reply(
                    &principal,
                    req.op_id.as_deref(),
                    &req.method,
                    target_short_id,
                    body,
                    note.as_deref(),
                    extra_recipients,
                    expected_recipient_digest.as_deref(),
                    now,
                ),
            },
            RpcMethod::ConfirmDecision {
                confirmation_id,
                binding_sha256,
                decision,
            } => {
                let principal = self.require_ready_caller(channel, peer, req)?;
                self.handle_confirm_decision(
                    &principal,
                    req.op_id.as_deref(),
                    &req.method,
                    peer.pid,
                    confirmation_id,
                    binding_sha256,
                    *decision,
                    now,
                )
            }
            RpcMethod::RevokeConfirmation { confirmation_id } => {
                let principal = self.require_ready_caller(channel, peer, req)?;
                self.handle_revoke_confirmation(
                    &principal,
                    req.op_id.as_deref(),
                    &req.method,
                    confirmation_id,
                    now,
                )
            }
            RpcMethod::GetConfirmationDetail { confirmation_id } => {
                let principal = self.require_ready_caller(channel, peer, req)?;
                self.handle_get_confirmation_detail(&principal, confirmation_id)
            }
            RpcMethod::DismissAlert { alert_id } => {
                let principal = self.require_ready_caller(channel, peer, req)?;
                self.handle_dismiss_alert(
                    &principal,
                    req.op_id.as_deref(),
                    &req.method,
                    alert_id,
                    now,
                )
            }
            RpcMethod::NagOwed {
                short_id,
                recipient,
            } => {
                let principal = self.require_ready_caller(channel, peer, req)?;
                self.handle_nag_owed(
                    &principal,
                    req.op_id.as_deref(),
                    &req.method,
                    short_id,
                    recipient.as_deref(),
                    now,
                )
            }
            RpcMethod::DismissOwed {
                short_id,
                recipient,
            } => {
                let principal = self.require_ready_caller(channel, peer, req)?;
                self.handle_dismiss_owed(
                    &principal,
                    req.op_id.as_deref(),
                    &req.method,
                    short_id,
                    recipient.as_deref(),
                    now,
                )
            }
            RpcMethod::MarkOperatorReplyRead { msg_id, dismiss } => {
                let principal = self.require_ready_caller(channel, peer, req)?;
                self.handle_mark_operator_reply_read(
                    &principal,
                    req.op_id.as_deref(),
                    &req.method,
                    msg_id,
                    *dismiss,
                    now,
                )
            }
            RpcMethod::CheckPendingFallbackMail {
                harness,
                native_session_id,
            } => {
                let (res, _permit) = self.handle_check_pending_fallback_mail(
                    channel,
                    peer,
                    harness,
                    native_session_id,
                    &req.caller,
                )?;
                Ok(res)
            }
            RpcMethod::ConfirmAgyFallback {
                harness,
                native_session_id,
                delivery_id,
                attempt_id,
            } => {
                require_hook_channel(channel, "ConfirmAgyFallback")?;
                if !harness.eq_ignore_ascii_case("agy") {
                    return Err(RpcError::new(
                        ErrorCode::Forbidden,
                        "ConfirmAgyFallback is restricted to `agy` hooks",
                    ));
                }
                let att = self.authenticate_hook_attachment(
                    peer,
                    harness,
                    native_session_id,
                    None,
                    &req.caller,
                    now,
                )?;
                let _permit = self.barrier.acquire(&att.conversation_id);
                let status = self
                    .store
                    .confirm_agy_fallback_delivery(
                        &att.conversation_id,
                        delivery_id,
                        attempt_id,
                        now,
                    )
                    .map_err(store_to_rpc_err)?;
                Ok(RpcResult::FallbackConfirmed {
                    delivery_id: delivery_id.clone(),
                    status,
                })
            }
            RpcMethod::Purge {
                older_than_days,
                include_gone,
                confirmation_id,
            } => {
                let principal = self.require_ready_caller(channel, peer, req)?;
                self.handle_purge(
                    &principal,
                    req.op_id.as_deref(),
                    &req.method,
                    *older_than_days,
                    *include_gone,
                    confirmation_id.as_deref(),
                    now,
                )
            }
            RpcMethod::GetTelemetryConfig => {
                let principal = self.require_ready_caller(channel, peer, req)?;
                self.handle_get_telemetry_config(&principal)
            }
            RpcMethod::SetTelemetryConfig {
                enabled,
                otlp_endpoint,
                allow_message_bodies,
                allow_descriptions,
                allow_resume_notes,
                allow_free_text_errors,
                confirmation_id,
            } => {
                let principal = self.require_ready_caller(channel, peer, req)?;
                self.handle_set_telemetry_config(
                    &principal,
                    req.op_id.as_deref(),
                    &req.method,
                    callyard_telemetry::TelemetryPolicy {
                        enabled: *enabled,
                        otlp_endpoint: otlp_endpoint.clone(),
                        allow_message_bodies: *allow_message_bodies,
                        allow_descriptions: *allow_descriptions,
                        allow_resume_notes: *allow_resume_notes,
                        allow_free_text_errors: *allow_free_text_errors,
                        ..callyard_telemetry::TelemetryPolicy::default()
                    },
                    confirmation_id.as_deref(),
                    now,
                )
            }
            RpcMethod::SelfCheckStatus => {
                let principal = self.require_ready_caller(channel, peer, req)?;
                if !principal.is_operator() {
                    return Err(RpcError::new(
                        ErrorCode::NotOperatorTerminal,
                        "`SelfCheckStatus` requires a verified operator",
                    ));
                }
                Ok(RpcResult::SelfCheck(
                    self.run_local_self_check("manual_doctor_check", now),
                ))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_purge(
        &self,
        principal: &Principal,
        op_id: Option<&str>,
        method: &RpcMethod,
        older_than_days: Option<u32>,
        include_gone: bool,
        confirmation_id: Option<&str>,
        now: i64,
    ) -> Result<RpcResult, RpcError> {
        let digest = canonical_request_digest(method)
            .map_err(|e| RpcError::new(ErrorCode::Internal, e.to_string()))?;
        if let Some(oid) = op_id
            && let Some((stored_digest, cached)) = self
                .store
                .lookup_idempotency_op::<RpcResult>(&principal.idempotency_key(), oid, now)
                .map_err(store_to_rpc_err)?
        {
            if stored_digest != digest {
                return Err(RpcError::new(
                    ErrorCode::IdempotencyConflict,
                    format!("idempotency conflict for op_id `{oid}`"),
                ));
            }
            return Ok(cached);
        }

        let (executed, result) = {
            let g = self
                .guardrails
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let summary_desc = format!(
                "purge history (older_than_days={older_than_days:?}, include_gone={include_gone}; undelivered mail & short_id tombstones preserved)"
            );
            let pending = self.prepare_control_with_confirmation_locked(
                &g,
                principal,
                ActionClass::HighImpactHostControl,
                "purge",
                &serde_json::json!({
                    "older_than_days": older_than_days,
                    "include_gone": include_gone,
                }),
                &summary_desc,
                confirmation_id,
                now,
            )?;
            let state_dir = self.state_dir.clone();
            let outcome = self
                .store
                .execute_idempotent(
                    &principal.idempotency_key(),
                    op_id,
                    &digest,
                    now,
                    DEFAULT_IDEMPOTENCY_TTL_SECS,
                    |tx| {
                        if let Some((ref cid, ref act_kind, ref binding)) = pending {
                            Store::consume_confirmation_tx(tx, cid, act_kind, binding, now)?;
                        }
                        let mut summary =
                            Store::purge_history_tx(tx, older_than_days, include_gone, now)?;
                        if let Some(ref st_dir) = state_dir {
                            summary.log_files_pruned = Store::sweep_old_log_files(
                                st_dir,
                                older_than_days.unwrap_or(0),
                                now,
                            );
                        }
                        let _ = Store::append_event_log_tx(
                            tx,
                            "history_purged",
                            &serde_json::json!({
                                "older_than_days": older_than_days,
                                "include_gone": include_gone,
                                "bodies_purged": summary.bodies_purged,
                                "tombstones_preserved": summary.tombstones_preserved,
                                "log_files_pruned": summary.log_files_pruned,
                            }),
                            now,
                        )?;
                        Ok(RpcResult::Purged(summary))
                    },
                )
                .map_err(store_to_rpc_err)?;
            (outcome.is_executed(), outcome.into_inner())
        };
        if executed {
            self.store.checkpoint_truncate();
            self.drain_committed_events();
        }
        Ok(result)
    }

    fn handle_get_telemetry_config(&self, principal: &Principal) -> Result<RpcResult, RpcError> {
        if !principal.is_operator() {
            return Err(RpcError::new(
                ErrorCode::NotOperatorTerminal,
                "telemetry inspection requires a verified operator",
            ));
        }
        let pol = self
            .telemetry
            .read()
            .map(|g| g.policy().clone())
            .unwrap_or_default();
        Ok(RpcResult::TelemetryConfig(
            callyard_protocol::TelemetryConfigView {
                enabled: pol.enabled,
                otlp_endpoint: pol.otlp_endpoint,
                allow_message_bodies: pol.allow_message_bodies,
                allow_descriptions: pol.allow_descriptions,
                allow_resume_notes: pol.allow_resume_notes,
                allow_free_text_errors: pol.allow_free_text_errors,
                transport_notice: callyard_telemetry::TELEMETRY_TRANSPORT_NOTICE.to_string(),
            },
        ))
    }

    #[allow(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        clippy::needless_pass_by_value
    )]
    fn handle_set_telemetry_config(
        &self,
        principal: &Principal,
        op_id: Option<&str>,
        method: &RpcMethod,
        policy: callyard_telemetry::TelemetryPolicy,
        confirmation_id: Option<&str>,
        now: i64,
    ) -> Result<RpcResult, RpcError> {
        policy
            .validate()
            .map_err(|e| RpcError::new(ErrorCode::BadRequest, e.to_string()))?;

        let digest = canonical_request_digest(method)
            .map_err(|e| RpcError::new(ErrorCode::Internal, e.to_string()))?;
        if let Some(oid) = op_id
            && let Some((stored_digest, cached)) = self
                .store
                .lookup_idempotency_op::<RpcResult>(&principal.idempotency_key(), oid, now)
                .map_err(store_to_rpc_err)?
        {
            if stored_digest != digest {
                return Err(RpcError::new(
                    ErrorCode::IdempotencyConflict,
                    format!("idempotency conflict for op_id `{oid}`"),
                ));
            }
            return Ok(cached);
        }

        // `M5`: Explicitly disclose ALL FOUR content opt-in settings in the confirmation summary
        // and force review-only confirmation (`telemetry_config_content`) whenever any is enabled.
        let any_content_opt_in = policy.allow_message_bodies
            || policy.allow_descriptions
            || policy.allow_resume_notes
            || policy.allow_free_text_errors;
        let action_kind = if any_content_opt_in {
            "telemetry_config_content"
        } else {
            "telemetry_config"
        };
        let summary_desc = format!(
            "set telemetry enabled={} endpoint={:?} allow_bodies={} allow_descriptions={} allow_resume_notes={} allow_errors={}",
            policy.enabled,
            policy.otlp_endpoint,
            policy.allow_message_bodies,
            policy.allow_descriptions,
            policy.allow_resume_notes,
            policy.allow_free_text_errors,
        );

        let serialized = serde_json::to_string(&policy)
            .map_err(|e| RpcError::new(ErrorCode::Internal, e.to_string()))?;

        let (executed, result, eff_mode) = {
            let g = self
                .guardrails
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let pending = self.prepare_control_with_confirmation_locked(
                &g,
                principal,
                ActionClass::HighImpactHostControl,
                action_kind,
                &serde_json::json!({
                    "enabled": policy.enabled,
                    "otlp_endpoint": policy.otlp_endpoint,
                    "allow_message_bodies": policy.allow_message_bodies,
                    "allow_descriptions": policy.allow_descriptions,
                    "allow_resume_notes": policy.allow_resume_notes,
                    "allow_free_text_errors": policy.allow_free_text_errors,
                }),
                &summary_desc,
                confirmation_id,
                now,
            )?;
            let eff = g.effective_mode();
            let view = callyard_protocol::TelemetryConfigView {
                enabled: policy.enabled,
                otlp_endpoint: policy.otlp_endpoint.clone(),
                allow_message_bodies: policy.allow_message_bodies,
                allow_descriptions: policy.allow_descriptions,
                allow_resume_notes: policy.allow_resume_notes,
                allow_free_text_errors: policy.allow_free_text_errors,
                transport_notice: callyard_telemetry::TELEMETRY_TRANSPORT_NOTICE.to_string(),
            };
            let outcome = self
                .store
                .execute_idempotent(
                    &principal.idempotency_key(),
                    op_id,
                    &digest,
                    now,
                    DEFAULT_IDEMPOTENCY_TTL_SECS,
                    |tx| {
                        if let Some((ref cid, ref act_kind, ref binding)) = pending {
                            Store::consume_confirmation_tx(tx, cid, act_kind, binding, now)?;
                        }
                        Store::set_meta_value_tx(tx, "telemetry_policy_json", &serialized)?;
                        let _ = Store::append_event_log_tx(
                            tx,
                            "telemetry_config_changed",
                            &serde_json::json!({
                                "enabled": policy.enabled,
                                "allow_message_bodies": policy.allow_message_bodies,
                                "allow_descriptions": policy.allow_descriptions,
                                "allow_resume_notes": policy.allow_resume_notes,
                                "allow_free_text_errors": policy.allow_free_text_errors,
                            }),
                            now,
                        )?;
                        Ok(RpcResult::TelemetryConfig(view.clone()))
                    },
                )
                .map_err(store_to_rpc_err)?;
            (outcome.is_executed(), outcome.into_inner(), eff)
        };

        if executed {
            let new_exporter = callyard_telemetry::TelemetryExporter::from_policy(policy.clone())
                .map_err(|e| RpcError::new(ErrorCode::BadRequest, e.to_string()))?;
            if let Ok(mut guard) = self.telemetry.write() {
                // `L3`: Immediately stop the prior exporter so queued spans are discarded when disabled.
                guard.stop();
                *guard = new_exporter;
            }
            self.drain_committed_events();
            if policy.enabled {
                let mut ev = callyard_telemetry::TelemetryEvent {
                    span_name: "callyard.telemetry.configured".to_string(),
                    ..callyard_telemetry::TelemetryEvent::default()
                };
                ev.structural.insert(
                    "callyard.event_kind".to_string(),
                    callyard_telemetry::TelemetryAttrValue::String("telemetry_enabled".to_string()),
                );
                ev.structural.insert(
                    "callyard.guardrail_mode".to_string(),
                    callyard_telemetry::TelemetryAttrValue::String(eff_mode.as_str().to_string()),
                );
                self.emit_telemetry(&ev);
            }
        }
        Ok(result)
    }

    fn run_local_self_check(&self, trigger: &str, now: i64) -> callyard_protocol::SelfCheckReport {
        let rt = self
            .runtime_dir
            .clone()
            .unwrap_or_else(crate::sys::default_runtime_dir);
        let st = self
            .state_dir
            .clone()
            .unwrap_or_else(crate::sys::default_state_dir);
        let paths = crate::selfcheck::SelfCheckPaths::from_env(rt, st);
        let telemetry_enabled = self.telemetry.read().is_ok_and(|g| g.policy().enabled);
        let eff_mode = self
            .guardrails
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .effective_mode();
        crate::selfcheck::run_non_disruptive_self_check(
            &self.store,
            &paths,
            eff_mode,
            telemetry_enabled,
            trigger,
            now,
        )
    }

    fn require_ready_caller(
        &self,
        channel: SocketChannel,
        peer: PeerCreds,
        req: &RpcRequest,
    ) -> Result<Principal, RpcError> {
        match self.authenticate_caller(channel, peer, req)? {
            AuthOutcome::Ready(p) => Ok(p),
            AuthOutcome::ReplayOnly { .. } => Err(RpcError::new(
                ErrorCode::InvalidOrReplayedTicket,
                "call ticket already consumed",
            )),
        }
    }

    fn serve_cached_replay(
        &self,
        principal: &Principal,
        op_id: Option<&str>,
        request_digest: &str,
        now: i64,
    ) -> Result<RpcResult, RpcError> {
        let Some(oid) = op_id else {
            return Err(RpcError::new(
                ErrorCode::InvalidOrReplayedTicket,
                "call ticket already consumed and request has no op_id for idempotent replay",
            ));
        };
        let Some((stored_digest, cached)) = self
            .store
            .lookup_idempotency_op::<RpcResult>(&principal.idempotency_key(), oid, now)
            .map_err(store_to_rpc_err)?
        else {
            return Err(RpcError::new(
                ErrorCode::InvalidOrReplayedTicket,
                "call ticket already consumed and no cached result exists for op_id",
            ));
        };
        if stored_digest != request_digest {
            return Err(RpcError::new(
                ErrorCode::IdempotencyConflict,
                format!("idempotency conflict for op_id `{oid}`"),
            ));
        }
        Ok(cached)
    }

    /// Registers a session attachment while holding sorted per-surface locks (canonical lock
    /// order: `surface_locks` sorted BEFORE `barrier`, `ADR-0012` §8.1, `M10`) and per-conversation
    /// [`DispatchBarrier`] so any in-progress delivery claim or click-to-focus on the same surface
    /// sees updated ownership atomically without stalling unrelated surfaces!
    pub fn register_session_with_barrier(
        &self,
        params: &RegisterSessionParams,
        allow_takeover: bool,
    ) -> Result<callyard_store::RegisteredAttachment, RpcError> {
        let mut locked_keys = Vec::with_capacity(2);
        let new_key = SurfaceLockTable::canonical_key(
            params
                .endpoint_meta
                .get("host_kind")
                .and_then(|v| v.as_str()),
            params
                .endpoint_meta
                .get("host_instance")
                .and_then(|v| v.as_str()),
            params
                .endpoint_meta
                .get("host_surface")
                .and_then(|v| v.as_str()),
            &params.native_session_id,
        );
        locked_keys.push(new_key.clone());
        let existing_att = self
            .store
            .get_active_attachment_by_native(&params.harness, &params.native_session_id)
            .map_err(store_to_rpc_err)?;
        if let Some(ref prev) = existing_att {
            if let Ok(Some(prev_host)) = self
                .store
                .get_active_host_attachment_for_conv(&prev.conversation_id)
            {
                locked_keys.push(SurfaceLockTable::canonical_key(
                    Some(prev_host.host_kind.as_str()),
                    prev_host.host_instance.as_deref(),
                    prev_host.host_surface.as_deref(),
                    &prev.conversation_id,
                ));
            } else {
                locked_keys.push(SurfaceLockTable::canonical_key(
                    None,
                    None,
                    None,
                    &prev.conversation_id,
                ));
            }
        }
        // Re-verify existing attachment under lock in case a concurrent registration appeared (`R2-Low11`).
        loop {
            let mutexes = self.surface_locks.sorted_mutexes(&locked_keys);
            let _surface_guards: Vec<_> = mutexes
                .iter()
                .map(|m| m.lock().unwrap_or_else(std::sync::PoisonError::into_inner))
                .collect();

            let live_existing = self
                .store
                .get_active_attachment_by_native(&params.harness, &params.native_session_id)
                .map_err(store_to_rpc_err)?;
            if let Some(ref prev) = live_existing {
                let live_prev_key = if let Ok(Some(prev_host)) = self
                    .store
                    .get_active_host_attachment_for_conv(&prev.conversation_id)
                {
                    SurfaceLockTable::canonical_key(
                        Some(prev_host.host_kind.as_str()),
                        prev_host.host_instance.as_deref(),
                        prev_host.host_surface.as_deref(),
                        &prev.conversation_id,
                    )
                } else {
                    SurfaceLockTable::canonical_key(None, None, None, &prev.conversation_id)
                };
                if !locked_keys.contains(&live_prev_key) {
                    locked_keys.push(live_prev_key);
                    continue;
                }
                let _permit = self.barrier.acquire(&prev.conversation_id);
                return self
                    .store
                    .register_session(params, allow_takeover)
                    .map_err(store_to_rpc_err);
            }
            return self
                .store
                .register_session(params, allow_takeover)
                .map_err(store_to_rpc_err);
        }
    }

    fn handle_daemon_status(&self) -> Result<RpcResult, RpcError> {
        let (eff, persisted, yolo_override, _) = self.guardrail_snapshot();
        let machine_id = self.store.machine_id().map_err(store_to_rpc_err)?;
        let retention_days = self.store.retention_days().map_err(store_to_rpc_err)?;
        let active_members = self.store.list_members().map_err(store_to_rpc_err)?.len();
        let registered_sessions = self
            .store
            .count_active_attachments()
            .map_err(store_to_rpc_err)?;
        Ok(RpcResult::DaemonStatus {
            machine_id,
            daemon_gen: self.daemon_gen,
            guardrails_mode: eff,
            persisted_guardrails_mode: persisted,
            process_yolo_override: yolo_override,
            retention_days,
            active_members,
            registered_sessions,
        })
    }

    fn build_config_result(
        &self,
        guardrails_mode: GuardrailMode,
        persisted_guardrails_mode: GuardrailMode,
        process_yolo_override: bool,
        retention_days: u32,
        now: i64,
    ) -> Result<RpcResult, RpcError> {
        let ac = self.store.get_alert_config(now).map_err(store_to_rpc_err)?;
        let bang_shell_auth = self
            .store
            .bang_shell_session_auth()
            .map_err(store_to_rpc_err)?;
        Ok(RpcResult::Config {
            guardrails_mode,
            persisted_guardrails_mode,
            process_yolo_override,
            retention_days,
            alerts_urgent_sound: Some(ac.urgent_sound),
            alerts_paired_audio_fallback: Some(ac.paired_audio_fallback),
            alerts_muted: Some(ac.muted),
            quiet_hours: ac.quiet_hours_spec,
            owed_reminder_secs: Some(ac.owed_reminder_secs),
            auth_bang_shell_session_auth: Some(bang_shell_auth),
        })
    }

    fn handle_config_read(&self) -> Result<RpcResult, RpcError> {
        let (eff, persisted, yolo_override, _) = self.guardrail_snapshot();
        let retention_days = self.store.retention_days().map_err(store_to_rpc_err)?;
        self.build_config_result(
            eff,
            persisted,
            yolo_override,
            retention_days,
            self.now_secs(),
        )
    }

    fn handle_set_guardrails(
        &self,
        principal: &Principal,
        op_id: Option<&str>,
        method: &RpcMethod,
        target: GuardrailMode,
        confirmation_id: Option<&str>,
        now: i64,
    ) -> Result<RpcResult, RpcError> {
        let digest = canonical_request_digest(method)
            .map_err(|e| RpcError::new(ErrorCode::Internal, e.to_string()))?;
        if let Some(oid) = op_id
            && let Some((stored_digest, cached)) = self
                .store
                .lookup_idempotency_op::<RpcResult>(&principal.idempotency_key(), oid, now)
                .map_err(store_to_rpc_err)?
        {
            if stored_digest != digest {
                return Err(RpcError::new(
                    ErrorCode::IdempotencyConflict,
                    format!("idempotency conflict for op_id `{oid}`"),
                ));
            }
            return Ok(cached);
        }

        let (executed, result) = {
            let mut g = self
                .guardrails
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let pending = self.prepare_control_with_confirmation_locked(
                &g,
                principal,
                ActionClass::GuardrailsChange { target },
                "config_set_guardrails",
                &serde_json::json!({ "target": target.as_str() }),
                &format!("switch guardrails mode to `{target}`"),
                confirmation_id,
                now,
            )?;
            let retention_days = self.store.retention_days().map_err(store_to_rpc_err)?;
            let ac = self.store.get_alert_config(now).map_err(store_to_rpc_err)?;
            let outcome = self
                .store
                .execute_idempotent(
                    &principal.idempotency_key(),
                    op_id,
                    &digest,
                    now,
                    DEFAULT_IDEMPOTENCY_TTL_SECS,
                    |tx| {
                        let consume_ref = pending
                            .as_ref()
                            .map(|(cid, ak, sha)| (cid.as_str(), ak.as_str(), sha.as_str()));
                        let _ = Store::apply_guardrails_mode_in_tx(tx, target, consume_ref, now)?;
                        let bang_shell_auth = Store::bang_shell_session_auth_tx(tx)?;
                        Ok(RpcResult::Config {
                            guardrails_mode: target,
                            persisted_guardrails_mode: target,
                            process_yolo_override: false,
                            retention_days,
                            alerts_urgent_sound: Some(ac.urgent_sound.clone()),
                            alerts_paired_audio_fallback: Some(ac.paired_audio_fallback),
                            alerts_muted: Some(ac.muted),
                            quiet_hours: ac.quiet_hours_spec.clone(),
                            owed_reminder_secs: Some(ac.owed_reminder_secs),
                            auth_bang_shell_session_auth: Some(bang_shell_auth),
                        })
                    },
                )
                .map_err(store_to_rpc_err)?;
            let exec = outcome.is_executed();
            if exec {
                g.commit_mode_change_in_memory(target);
            }
            (exec, outcome.into_inner())
        };
        if executed {
            self.emit_event(
                "guardrails_changed",
                serde_json::json!({ "mode": target.as_str() }),
                now,
            );
        }
        Ok(result)
    }

    fn handle_set_retention(
        &self,
        principal: &Principal,
        op_id: Option<&str>,
        method: &RpcMethod,
        days: u32,
        confirmation_id: Option<&str>,
        now: i64,
    ) -> Result<RpcResult, RpcError> {
        let digest = canonical_request_digest(method)
            .map_err(|e| RpcError::new(ErrorCode::Internal, e.to_string()))?;
        if let Some(oid) = op_id
            && let Some((stored_digest, cached)) = self
                .store
                .lookup_idempotency_op::<RpcResult>(&principal.idempotency_key(), oid, now)
                .map_err(store_to_rpc_err)?
        {
            if stored_digest != digest {
                return Err(RpcError::new(
                    ErrorCode::IdempotencyConflict,
                    format!("idempotency conflict for op_id `{oid}`"),
                ));
            }
            return Ok(cached);
        }

        let (executed, result) = {
            let g = self
                .guardrails
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let pending = self.prepare_control_with_confirmation_locked(
                &g,
                principal,
                ActionClass::HighImpactHostControl,
                "config_set_retention_days",
                &serde_json::json!({ "days": days }),
                &format!("set retention window to {days} days"),
                confirmation_id,
                now,
            )?;
            let eff = g.effective_mode();
            let persisted = g.persisted_mode();
            let yolo_override = g.process_yolo_override();
            let ac = self.store.get_alert_config(now).map_err(store_to_rpc_err)?;
            let outcome = self
                .store
                .execute_idempotent(
                    &principal.idempotency_key(),
                    op_id,
                    &digest,
                    now,
                    DEFAULT_IDEMPOTENCY_TTL_SECS,
                    |tx| {
                        let consume_ref = pending
                            .as_ref()
                            .map(|(cid, ak, sha)| (cid.as_str(), ak.as_str(), sha.as_str()));
                        Store::set_retention_days_in_tx(tx, days, consume_ref, now)?;
                        let bang_shell_auth = Store::bang_shell_session_auth_tx(tx)?;
                        Ok(RpcResult::Config {
                            guardrails_mode: eff,
                            persisted_guardrails_mode: persisted,
                            process_yolo_override: yolo_override,
                            retention_days: days,
                            alerts_urgent_sound: Some(ac.urgent_sound.clone()),
                            alerts_paired_audio_fallback: Some(ac.paired_audio_fallback),
                            alerts_muted: Some(ac.muted),
                            quiet_hours: ac.quiet_hours_spec.clone(),
                            owed_reminder_secs: Some(ac.owed_reminder_secs),
                            auth_bang_shell_session_auth: Some(bang_shell_auth),
                        })
                    },
                )
                .map_err(store_to_rpc_err)?;
            (outcome.is_executed(), outcome.into_inner())
        };
        if executed {
            self.emit_event(
                "retention_days_changed",
                serde_json::json!({ "retention_days": days }),
                now,
            );
        }
        Ok(result)
    }

    fn handle_set_bang_shell_auth(
        &self,
        principal: &Principal,
        op_id: Option<&str>,
        method: &RpcMethod,
        enabled: bool,
        confirmation_id: Option<&str>,
        now: i64,
    ) -> Result<RpcResult, RpcError> {
        let digest = canonical_request_digest(method)
            .map_err(|e| RpcError::new(ErrorCode::Internal, e.to_string()))?;
        if let Some(oid) = op_id
            && let Some((stored_digest, cached)) = self
                .store
                .lookup_idempotency_op::<RpcResult>(&principal.idempotency_key(), oid, now)
                .map_err(store_to_rpc_err)?
        {
            if stored_digest != digest {
                return Err(RpcError::new(
                    ErrorCode::IdempotencyConflict,
                    format!("idempotency conflict for op_id `{oid}`"),
                ));
            }
            return Ok(cached);
        }

        let (executed, result) = {
            let g = self
                .guardrails
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            // Enabling loosens speaking-session auth (`ADR-0008` host override, separate from `yolo`),
            // so it is strictly outside-operator-only and requires OOB confirmation in EVERY
            // guardrail mode (`standard`, `relaxed`, AND `yolo`); disabling restores strict
            // `ADR-0008` immediately for any outside operator without friction.
            let action_class = if enabled {
                ActionClass::AlwaysConfirmedHostControl
            } else {
                ActionClass::GuardrailsChange {
                    target: GuardrailMode::Standard,
                }
            };
            let summary = if enabled {
                "enable bang-shell session auth (`auth.bang-shell-session-auth=true`; `! cyrd` via kernel PID+env, separate from yolo, non-operator)"
            } else {
                "disable bang-shell session auth (`auth.bang-shell-session-auth=false`; restore strict ADR-0008)"
            };
            let pending = self.prepare_control_with_confirmation_locked(
                &g,
                principal,
                action_class,
                "config_set_bang_shell_auth",
                &serde_json::json!({ "enabled": enabled }),
                summary,
                confirmation_id,
                now,
            )?;
            let eff = g.effective_mode();
            let persisted = g.persisted_mode();
            let yolo_override = g.process_yolo_override();
            let retention_days = self.store.retention_days().map_err(store_to_rpc_err)?;
            let ac = self.store.get_alert_config(now).map_err(store_to_rpc_err)?;
            let outcome = self
                .store
                .execute_idempotent(
                    &principal.idempotency_key(),
                    op_id,
                    &digest,
                    now,
                    DEFAULT_IDEMPOTENCY_TTL_SECS,
                    |tx| {
                        let consume_ref = pending
                            .as_ref()
                            .map(|(cid, ak, sha)| (cid.as_str(), ak.as_str(), sha.as_str()));
                        Store::set_bang_shell_session_auth_in_tx(tx, enabled, consume_ref, now)?;
                        Ok(RpcResult::Config {
                            guardrails_mode: eff,
                            persisted_guardrails_mode: persisted,
                            process_yolo_override: yolo_override,
                            retention_days,
                            alerts_urgent_sound: Some(ac.urgent_sound.clone()),
                            alerts_paired_audio_fallback: Some(ac.paired_audio_fallback),
                            alerts_muted: Some(ac.muted),
                            quiet_hours: ac.quiet_hours_spec.clone(),
                            owed_reminder_secs: Some(ac.owed_reminder_secs),
                            auth_bang_shell_session_auth: Some(enabled),
                        })
                    },
                )
                .map_err(store_to_rpc_err)?;
            (outcome.is_executed(), outcome.into_inner())
        };
        if executed {
            self.emit_event(
                "bang_shell_auth_changed",
                serde_json::json!({ "enabled": enabled }),
                now,
            );
        }
        Ok(result)
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_authorize_call(
        &self,
        peer: PeerCreds,
        harness: &str,
        native_session_id: &str,
        attachment_id: Option<&str>,
        tool_use_id: &str,
        command_sha256: &str,
        ttl_secs: u64,
        claim: &callyard_protocol::CallerClaim,
        now: i64,
    ) -> Result<RpcResult, RpcError> {
        let att = self.authenticate_hook_attachment(
            peer,
            harness,
            native_session_id,
            attachment_id,
            claim,
            now,
        )?;
        let (ticket, expires_at) = self
            .store
            .mint_call_ticket(
                &att.conversation_id,
                &att.attachment_id,
                tool_use_id,
                command_sha256,
                now,
                i64::try_from(ttl_secs).unwrap_or(DEFAULT_CALL_TICKET_TTL_SECS),
            )
            .map_err(store_to_rpc_err)?;
        Ok(RpcResult::CallTicket {
            ticket,
            attachment_id: att.attachment_id,
            expires_at,
        })
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn handle_join_as(
        &self,
        principal: &Principal,
        op_id: Option<&str>,
        method: &RpcMethod,
        name: Option<&str>,
        target_session: Option<&str>,
        reclaim: bool,
        description: &str,
        confirmation_id: Option<&str>,
        now: i64,
    ) -> Result<RpcResult, RpcError> {
        if matches!(principal, Principal::Hook { .. }) {
            return Err(RpcError::new(
                ErrorCode::Forbidden,
                "lifecycle hooks cannot execute joinas",
            ));
        }
        // `M1` (`ADR-0010`): `--reclaim` ALWAYS requires operator authorization in EVERY mode
        // (including bounded `yolo`), enforced strictly inside the broker!
        if reclaim && !principal.is_operator() {
            return Err(RpcError::new(
                ErrorCode::NotOperatorTerminal,
                "`joinas --reclaim` requires human operator authorization (`ADR-0010`)",
            ));
        }

        let digest = canonical_request_digest(method)
            .map_err(|e| RpcError::new(ErrorCode::Internal, e.to_string()))?;

        // Check cached idempotency replay FIRST so retried `joinas` with the same `op_id`
        // succeeds identically even after the session transitioned from Unjoined -> Joined (`H7`).
        if let Some(oid) = op_id
            && let Some((stored_digest, cached)) = self
                .store
                .lookup_idempotency_op::<RpcResult>(&principal.idempotency_key(), oid, now)
                .map_err(store_to_rpc_err)?
        {
            if stored_digest != digest {
                return Err(RpcError::new(
                    ErrorCode::IdempotencyConflict,
                    format!("idempotency conflict for op_id `{oid}`"),
                ));
            }
            return Ok(cached);
        }

        let valid_name: Option<String> = match name {
            Some(raw) if !raw.trim().is_empty() => Some(
                validate_member_name(raw)
                    .map_err(|e| RpcError::new(ErrorCode::BadRequest, e.to_string()))?,
            ),
            _ if reclaim => None,
            _ => {
                return Err(RpcError::new(
                    ErrorCode::BadRequest,
                    "joinas requires a member name (or `--reclaim` with verified `/clear` lineage; agents may propose a name for operator confirmation)",
                ));
            }
        };

        // Resolve target conversation strictly from verified principal or outside-operator `--session`.
        let (target_conv_id, target_att) = match principal {
            Principal::Operator {
                surface: OperatorSurface::OutsideTerminal,
                ..
            } => {
                let selector = target_session.ok_or_else(|| {
                    RpcError::new(
                        ErrorCode::BadRequest,
                        "outside operator `joinas` requires `--session <session_id>`",
                    )
                })?;
                let att = self
                    .store
                    .find_active_attachment_by_session_selector(selector)
                    .map_err(store_to_rpc_err)?
                    .ok_or_else(|| {
                        RpcError::new(
                            ErrorCode::NotFound,
                            format!("no active registered session matching `{selector}`"),
                        )
                    })?;
                (att.conversation_id.clone(), att)
            }
            Principal::Operator {
                surface:
                    OperatorSurface::ClaudeComposer {
                        conversation_id,
                        attachment_id,
                    },
                ..
            } => {
                if target_session.is_some() {
                    return Err(RpcError::new(
                        ErrorCode::Forbidden,
                        "in-session `/callyard joinas` cannot target another `--session`",
                    ));
                }
                let att = self
                    .store
                    .get_attachment(attachment_id)
                    .map_err(store_to_rpc_err)?
                    .ok_or_else(|| RpcError::new(ErrorCode::StaleAttachment, "stale attachment"))?;
                (conversation_id.clone(), att)
            }
            Principal::UnjoinedRoot {
                conversation_id,
                attachment_id,
                ..
            }
            | Principal::JoinedRoot {
                conversation_id,
                attachment_id,
                ..
            } => {
                if target_session.is_some() {
                    return Err(RpcError::new(
                        ErrorCode::Forbidden,
                        "agent sessions cannot pass `--session` to join another session",
                    ));
                }
                let att = self
                    .store
                    .get_attachment(attachment_id)
                    .map_err(store_to_rpc_err)?
                    .ok_or_else(|| RpcError::new(ErrorCode::StaleAttachment, "stale attachment"))?;
                (conversation_id.clone(), att)
            }
            Principal::Operator {
                surface: OperatorSurface::Companion { .. },
                ..
            } => {
                return Err(RpcError::new(
                    ErrorCode::Forbidden,
                    "Companion cannot invoke `joinas` (`ADR-0012` §4)",
                ));
            }
            Principal::Hook { .. } => unreachable!(),
        };

        // For `--reclaim`, resolve predecessor and acquire BOTH barriers in deterministic
        // lexicographical order BEFORE `guardrails` -> `store`, re-verifying after barrier
        // acquisition in case a concurrent rename shifted the name holder (`ADR-0010`, `R2-L9`)!
        let (predecessor_conv_id, _permits) = {
            let mut resolved_pred: Option<String> = None;
            let mut held_permits = Vec::new();
            for _ in 0..3 {
                let candidate = if reclaim {
                    if let Some(ref nm) = valid_name {
                        self.store
                            .get_live_membership_by_name(nm)
                            .map_err(store_to_rpc_err)?
                            .map(|m| m.conversation_id)
                    } else {
                        self.store
                            .get_clear_predecessor(&target_conv_id)
                            .map_err(store_to_rpc_err)?
                    }
                } else {
                    None
                };
                let permits = if let Some(ref pred_cid) = candidate {
                    self.barrier.acquire_ordered_pair(pred_cid, &target_conv_id)
                } else {
                    vec![self.barrier.acquire(&target_conv_id)]
                };
                let rechecked = if reclaim {
                    if let Some(ref nm) = valid_name {
                        self.store
                            .get_live_membership_by_name(nm)
                            .map_err(store_to_rpc_err)?
                            .map(|m| m.conversation_id)
                    } else {
                        self.store
                            .get_clear_predecessor(&target_conv_id)
                            .map_err(store_to_rpc_err)?
                    }
                } else {
                    None
                };
                if rechecked == candidate {
                    resolved_pred = candidate;
                    held_permits = permits;
                    break;
                }
                drop(permits);
            }
            if held_permits.is_empty() {
                return Err(RpcError::new(
                    ErrorCode::NameConflict,
                    "concurrent rename conflicted with reclaim resolution; retry",
                ));
            }
            (resolved_pred, held_permits)
        };

        // Prune dead secondary observer windows on predecessor BEFORE checking liveness (`A-H7`),
        // so live secondary windows block `--reclaim` and dead/closed ones unblock immediately!
        if reclaim && let Some(ref pred_cid) = predecessor_conv_id {
            let _ = self.prune_and_check_live_observers(pred_cid, now)?;
        }

        // Capture monotonic latest membership epoch (COALESCE(MAX(epoch), 0)) AND live membership
        // name on target & predecessor for atomic OOB confirmation binding (`M2b-01` / `M2b-06`:
        // ANY intervening join/leave/rename cycle mutates the binding and invalidates prior approval!).
        let target_latest_epoch = self
            .store
            .latest_membership_epoch(&target_conv_id)
            .map_err(store_to_rpc_err)?;
        let target_live_name = self
            .store
            .get_live_membership(&target_conv_id)
            .map_err(store_to_rpc_err)?
            .map(|m| m.name);
        let pred_info = match predecessor_conv_id.as_deref() {
            Some(pid) => {
                let latest = self
                    .store
                    .latest_membership_epoch(pid)
                    .map_err(store_to_rpc_err)?;
                let live_name = self
                    .store
                    .get_live_membership(pid)
                    .map_err(store_to_rpc_err)?
                    .map(|m| m.name);
                (latest, live_name)
            }
            None => (0, None),
        };
        let pred_latest_epoch = pred_info.0;
        let pred_display = pred_info
            .1
            .as_deref()
            .or(predecessor_conv_id.as_deref())
            .unwrap_or("unknown");

        let binding_payload = serde_json::json!({
            "conversation_id": target_conv_id,
            "target_epoch": target_latest_epoch,
            "target_live_name": target_live_name,
            "predecessor_conv_id": predecessor_conv_id,
            "predecessor_epoch": pred_latest_epoch,
            "name": valid_name,
            "description": description,
            "reclaim": reclaim,
        });
        let display_name = valid_name.as_deref().unwrap_or("<reclaim-predecessor>");
        let safe_desc = sanitize_single_line_bounded(description, 120);
        let safe_join_summary = if reclaim {
            format!(
                "reclaim membership `@{pred_display}` into session `{target_conv_id}` as `@{display_name}` (ends prior membership)"
            )
        } else if safe_desc.is_empty() {
            format!("join session `{target_conv_id}` as `@{display_name}`")
        } else {
            format!("join session `{target_conv_id}` as `@{display_name}` ({safe_desc})")
        };

        let g = self
            .guardrails
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let eff_mode = g.effective_mode();

        // Agent-proposed name/description confirmation flow (`SPEC.md` L22, `M2b-02`, `M6`, `M7`):
        // In `standard` / `relaxed` mode, an unjoined local root proposing a join receives an
        // atomically bound, sanitized OOB confirmation prompt (`ConfirmationRequired`) rather than
        // joining directly; identical retries reuse the pending confirmation without flooding!
        let pending_consume: Option<PendingConsume> =
            if matches!(principal, Principal::UnjoinedRoot { .. })
                && matches!(eff_mode, GuardrailMode::Standard | GuardrailMode::Relaxed)
            {
                let payload_json = serde_json::to_string(&binding_payload)
                    .map_err(|e| RpcError::new(ErrorCode::Internal, e.to_string()))?;
                let binding_sha256 = sha256_hex(format!("join_proposal:{payload_json}").as_bytes());
                if let Some(cid) = confirmation_id {
                    Some((cid.to_string(), "join_proposal".to_string(), binding_sha256))
                } else if let Some(matched_cid) = self
                    .store
                    .find_confirmed_confirmation("join_proposal", &binding_sha256, now)
                    .map_err(store_to_rpc_err)?
                {
                    Some((matched_cid, "join_proposal".to_string(), binding_sha256))
                } else {
                    let summary = format!("approve {safe_join_summary}");
                    let clean_summary = sanitize_single_line_bounded(&summary, 200);
                    // Also mark truncated when agent-supplied description exceeded 120 chars (`R3-Low1`).
                    let banner_truncated = summary.len() > 200
                        || clean_summary != summary
                        || description.chars().count() > 120;
                    let display_json = serde_json::json!({
                        "action_kind": "join_proposal",
                        "summary": summary,
                        "binding_sha256": binding_sha256,
                        "details": binding_payload,
                        "initiator_surface": principal.surface_name(),
                        "complete": true,
                        "banner_truncated": banner_truncated,
                    });
                    let (prompt, is_new) = self
                        .store
                        .create_or_reuse_pending_confirmation_v5(
                            "join_proposal",
                            &binding_sha256,
                            &clean_summary,
                            &payload_json,
                            &display_json,
                            principal.surface_name(),
                            now,
                            DEFAULT_CONFIRMATION_TTL_SECS,
                        )
                        .map_err(store_to_rpc_err)?;
                    if is_new {
                        self.drain_committed_events();
                        self.dispatch_confirmation_notice(&prompt, banner_truncated);
                    }
                    return Err(RpcError::confirmation_required(prompt));
                }
            } else {
                self.prepare_control_with_confirmation_locked(
                    &g,
                    principal,
                    ActionClass::OwnSessionControl,
                    "joinas",
                    &binding_payload,
                    &safe_join_summary,
                    confirmation_id,
                    now,
                )?
            };
        let isolation = classify_isolation(
            &target_att.harness,
            &target_att.sandbox_mode,
            &target_att.permission_mode,
        );

        let max_pending_per_recipient = self.rate_limits.max_pending_per_recipient;
        let mut state_changed = false;
        let mut description_updated = false;
        let outcome = self
            .store
            .execute_idempotent(
                &principal.idempotency_key(),
                op_id,
                &digest,
                now,
                DEFAULT_IDEMPOTENCY_TTL_SECS,
                |tx| {
                    if let Some((ref cid, ref ak, ref sha)) = pending_consume {
                        Store::consume_confirmation_tx(tx, cid, ak, sha, now)?;
                    }
                    let joined = Store::join_conversation_with_events_tx(
                        tx,
                        &target_conv_id,
                        valid_name.as_deref(),
                        description,
                        reclaim,
                        max_pending_per_recipient,
                        now,
                    )?;
                    state_changed = !joined.already_joined;
                    description_updated = joined.already_joined && joined.description_changed;
                    Ok(RpcResult::Joined {
                        name: joined.membership.name,
                        conversation_id: joined.membership.conversation_id,
                        membership_epoch: joined.membership.epoch,
                        description: joined.membership.description,
                        guardrails_mode: eff_mode,
                        isolation,
                        join_event_short_id: joined.join_event_short_id,
                        join_event_notified: joined.join_event_notified,
                        reclaimed: joined.reclaimed,
                    })
                },
            )
            .map_err(store_to_rpc_err)?;

        let executed = outcome.is_executed();
        let result = outcome.into_inner();
        drop(g);
        if executed
            && let RpcResult::Joined {
                ref name,
                ref conversation_id,
                membership_epoch,
                ref description,
                ref join_event_short_id,
                reclaimed,
                ..
            } = result
        {
            if state_changed {
                self.emit_event(
                    if reclaimed {
                        "member_reclaimed"
                    } else {
                        "member_joined"
                    },
                    serde_json::json!({
                        "name": name,
                        "conversation_id": conversation_id,
                        "epoch": membership_epoch,
                        "description": sanitize_single_line_bounded(description, MAX_EVENT_BODY_PREVIEW_CHARS),
                        "event_short_id": join_event_short_id,
                        "reclaimed": reclaimed,
                    }),
                    now,
                );
            } else if description_updated {
                self.emit_event(
                    "member_described",
                    serde_json::json!({
                        "name": name,
                        "description": sanitize_single_line_bounded(description, MAX_EVENT_BODY_PREVIEW_CHARS),
                        "conversation_id": conversation_id,
                        "epoch": membership_epoch,
                    }),
                    now,
                );
            }
        }
        Ok(result)
    }

    #[allow(clippy::too_many_lines)]
    fn handle_leave(
        &self,
        principal: &Principal,
        op_id: Option<&str>,
        method: &RpcMethod,
        for_member: Option<&str>,
        confirmation_id: Option<&str>,
        now: i64,
    ) -> Result<RpcResult, RpcError> {
        if matches!(principal, Principal::Hook { .. }) {
            return Err(RpcError::new(
                ErrorCode::Forbidden,
                "lifecycle hooks cannot execute leave",
            ));
        }
        if !principal.is_outside_operator() && for_member.is_some() {
            return Err(RpcError::new(
                ErrorCode::Forbidden,
                "non-outside callers cannot use `--for` to make another member leave",
            ));
        }

        let digest = canonical_request_digest(method)
            .map_err(|e| RpcError::new(ErrorCode::Internal, e.to_string()))?;

        // Check cached idempotency replay BEFORE `NotJoined`/`NotFound` so a retried `leave`
        // with the same `op_id` cleanly replays the original `Left` result (`H7`).
        if let Some(oid) = op_id
            && let Some((stored_digest, cached)) = self
                .store
                .lookup_idempotency_op::<RpcResult>(&principal.idempotency_key(), oid, now)
                .map_err(store_to_rpc_err)?
        {
            if stored_digest != digest {
                return Err(RpcError::new(
                    ErrorCode::IdempotencyConflict,
                    format!("idempotency conflict for op_id `{oid}`"),
                ));
            }
            return Ok(cached);
        }

        let target_conv_id = match principal {
            Principal::Operator {
                surface: OperatorSurface::OutsideTerminal,
                ..
            } => {
                let raw = for_member.ok_or_else(|| {
                    RpcError::new(
                        ErrorCode::BadRequest,
                        "outside operator `leave` requires `--for @name`",
                    )
                })?;
                let target_name = raw.strip_prefix('@').unwrap_or(raw);
                let mem = self
                    .store
                    .get_live_membership_by_name(target_name)
                    .map_err(store_to_rpc_err)?
                    .ok_or_else(|| {
                        RpcError::new(
                            ErrorCode::NotFound,
                            format!("member `@{target_name}` not found"),
                        )
                    })?;
                mem.conversation_id
            }
            Principal::Operator {
                surface:
                    OperatorSurface::ClaudeComposer {
                        conversation_id, ..
                    },
                ..
            }
            | Principal::JoinedRoot {
                conversation_id, ..
            } => conversation_id.clone(),
            Principal::UnjoinedRoot { .. } => {
                return Err(RpcError::new(
                    ErrorCode::NotJoined,
                    "session is not currently joined",
                ));
            }
            Principal::Operator {
                surface: OperatorSurface::Companion { .. },
                ..
            } => {
                return Err(RpcError::new(
                    ErrorCode::Forbidden,
                    "Companion cannot invoke `leave` (`ADR-0012` §4)",
                ));
            }
            Principal::Hook { .. } => unreachable!(),
        };

        // Acquire per-conversation barrier BEFORE `guardrails` (`H-C`: lock order
        // `barrier -> guardrails -> store`), so a hung conversation's barrier NEVER blocks
        // global `ping`, `list`, or `config set guardrails standard` while still keeping
        // guardrail authorization atomic with the commit (`M4`)!
        let _permit = self.barrier.acquire(&target_conv_id);
        let target_epoch = self
            .store
            .get_live_membership(&target_conv_id)
            .map_err(store_to_rpc_err)?
            .map_or(0, |m| m.epoch);
        let g = self
            .guardrails
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let pending_consume = self.prepare_control_with_confirmation_locked(
            &g,
            principal,
            ActionClass::OwnSessionControl,
            "leave",
            &serde_json::json!({
                "conversation_id": target_conv_id,
                "target_epoch": target_epoch,
            }),
            &format!("leave conversation `{target_conv_id}` (epoch {target_epoch})"),
            confirmation_id,
            now,
        )?;

        let outcome = self
            .store
            .execute_idempotent(
                &principal.idempotency_key(),
                op_id,
                &digest,
                now,
                DEFAULT_IDEMPOTENCY_TTL_SECS,
                |tx| {
                    if let Some((ref cid, ref ak, ref sha)) = pending_consume {
                        Store::consume_confirmation_tx(tx, cid, ak, sha, now)?;
                    }
                    let rec = Store::leave_conversation_tx(tx, &target_conv_id, now)?;
                    Ok(RpcResult::Left {
                        name: rec.name,
                        conversation_id: rec.conversation_id,
                        membership_epoch: rec.epoch,
                    })
                },
            )
            .map_err(store_to_rpc_err)?;

        let executed = outcome.is_executed();
        let result = outcome.into_inner();
        drop(g);
        if executed
            && let RpcResult::Left {
                ref name,
                ref conversation_id,
                membership_epoch,
            } = result
        {
            self.emit_event(
                "member_left",
                serde_json::json!({
                    "name": name,
                    "conversation_id": conversation_id,
                    "epoch": membership_epoch,
                }),
                now,
            );
        }
        Ok(result)
    }

    fn resolve_target_member_conv(
        &self,
        principal: &Principal,
        for_member: Option<&str>,
        cmd_label: &str,
    ) -> Result<String, RpcError> {
        if matches!(principal, Principal::Hook { .. }) {
            return Err(RpcError::new(
                ErrorCode::Forbidden,
                format!("lifecycle hooks cannot execute `{cmd_label}`"),
            ));
        }
        if !principal.is_watch_operator() && for_member.is_some() {
            return Err(RpcError::new(
                ErrorCode::Forbidden,
                format!("non-operator callers cannot use `--for` with `{cmd_label}`"),
            ));
        }
        match principal {
            Principal::Operator {
                surface: OperatorSurface::OutsideTerminal | OperatorSurface::Companion { .. },
                ..
            } => {
                let raw = for_member.ok_or_else(|| {
                    RpcError::new(
                        ErrorCode::BadRequest,
                        format!("outside operator `{cmd_label}` requires `--for @name`"),
                    )
                })?;
                let target_name = raw.strip_prefix('@').unwrap_or(raw);
                let mem = self
                    .store
                    .get_live_membership_by_name(target_name)
                    .map_err(store_to_rpc_err)?
                    .ok_or_else(|| {
                        RpcError::new(
                            ErrorCode::NotFound,
                            format!("member `@{target_name}` not found"),
                        )
                    })?;
                Ok(mem.conversation_id)
            }
            Principal::Operator {
                surface:
                    OperatorSurface::ClaudeComposer {
                        conversation_id, ..
                    },
                ..
            }
            | Principal::JoinedRoot {
                conversation_id, ..
            } => Ok(conversation_id.clone()),
            Principal::UnjoinedRoot { .. } => Err(RpcError::new(
                ErrorCode::NotJoined,
                "session is not currently joined",
            )),
            Principal::Hook { .. } => unreachable!(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_rename(
        &self,
        principal: &Principal,
        op_id: Option<&str>,
        method: &RpcMethod,
        new_name: &str,
        for_member: Option<&str>,
        confirmation_id: Option<&str>,
        now: i64,
    ) -> Result<RpcResult, RpcError> {
        let valid_name = validate_member_name(new_name)
            .map_err(|e| RpcError::new(ErrorCode::BadRequest, e.to_string()))?;
        let digest = canonical_request_digest(method)
            .map_err(|e| RpcError::new(ErrorCode::Internal, e.to_string()))?;
        if let Some(oid) = op_id
            && let Some((stored_digest, cached)) = self
                .store
                .lookup_idempotency_op::<RpcResult>(&principal.idempotency_key(), oid, now)
                .map_err(store_to_rpc_err)?
        {
            if stored_digest != digest {
                return Err(RpcError::new(
                    ErrorCode::IdempotencyConflict,
                    format!("idempotency conflict for op_id `{oid}`"),
                ));
            }
            return Ok(cached);
        }

        let target_conv_id = self.resolve_target_member_conv(principal, for_member, "rename")?;
        let _permit = self.barrier.acquire(&target_conv_id);
        let target_epoch = self
            .store
            .get_live_membership(&target_conv_id)
            .map_err(store_to_rpc_err)?
            .map_or(0, |m| m.epoch);
        let g = self
            .guardrails
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let pending_consume = self.prepare_control_with_confirmation_locked(
            &g,
            principal,
            ActionClass::OwnSessionControl,
            "rename",
            &serde_json::json!({
                "conversation_id": target_conv_id,
                "target_epoch": target_epoch,
                "new_name": valid_name,
            }),
            &format!("rename conversation `{target_conv_id}` to `@{valid_name}`"),
            confirmation_id,
            now,
        )?;

        let outcome = self
            .store
            .execute_idempotent(
                &principal.idempotency_key(),
                op_id,
                &digest,
                now,
                DEFAULT_IDEMPOTENCY_TTL_SECS,
                |tx| {
                    if let Some((ref cid, ref ak, ref sha)) = pending_consume {
                        Store::consume_confirmation_tx(tx, cid, ak, sha, now)?;
                    }
                    let (old_name, rec) =
                        Store::rename_membership_tx(tx, &target_conv_id, &valid_name, now)?;
                    Ok(RpcResult::Renamed {
                        old_name,
                        new_name: rec.name,
                        conversation_id: rec.conversation_id,
                        membership_epoch: rec.epoch,
                    })
                },
            )
            .map_err(store_to_rpc_err)?;

        let executed = outcome.is_executed();
        let result = outcome.into_inner();
        drop(g);
        if executed
            && let RpcResult::Renamed {
                ref old_name,
                ref new_name,
                ref conversation_id,
                membership_epoch,
            } = result
            && old_name != new_name
        {
            self.emit_event(
                "member_renamed",
                serde_json::json!({
                    "old_name": old_name,
                    "new_name": new_name,
                    "conversation_id": conversation_id,
                    "epoch": membership_epoch,
                }),
                now,
            );
        }
        Ok(result)
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_describe(
        &self,
        principal: &Principal,
        op_id: Option<&str>,
        method: &RpcMethod,
        description: &str,
        for_member: Option<&str>,
        confirmation_id: Option<&str>,
        now: i64,
    ) -> Result<RpcResult, RpcError> {
        let digest = canonical_request_digest(method)
            .map_err(|e| RpcError::new(ErrorCode::Internal, e.to_string()))?;
        if let Some(oid) = op_id
            && let Some((stored_digest, cached)) = self
                .store
                .lookup_idempotency_op::<RpcResult>(&principal.idempotency_key(), oid, now)
                .map_err(store_to_rpc_err)?
        {
            if stored_digest != digest {
                return Err(RpcError::new(
                    ErrorCode::IdempotencyConflict,
                    format!("idempotency conflict for op_id `{oid}`"),
                ));
            }
            return Ok(cached);
        }

        let target_conv_id = self.resolve_target_member_conv(principal, for_member, "describe")?;
        let _permit = self.barrier.acquire(&target_conv_id);
        let target_epoch = self
            .store
            .get_live_membership(&target_conv_id)
            .map_err(store_to_rpc_err)?
            .map_or(0, |m| m.epoch);
        let g = self
            .guardrails
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let pending_consume = self.prepare_control_with_confirmation_locked(
            &g,
            principal,
            ActionClass::OwnSessionControl,
            "describe",
            &serde_json::json!({
                "conversation_id": target_conv_id,
                "target_epoch": target_epoch,
                "description": description,
            }),
            &format!("update description for `{target_conv_id}`"),
            confirmation_id,
            now,
        )?;

        let outcome = self
            .store
            .execute_idempotent(
                &principal.idempotency_key(),
                op_id,
                &digest,
                now,
                DEFAULT_IDEMPOTENCY_TTL_SECS,
                |tx| {
                    if let Some((ref cid, ref ak, ref sha)) = pending_consume {
                        Store::consume_confirmation_tx(tx, cid, ak, sha, now)?;
                    }
                    let rec = Store::describe_membership_tx(tx, &target_conv_id, description, now)?;
                    Ok(RpcResult::Described {
                        name: rec.name,
                        description: rec.description,
                        conversation_id: rec.conversation_id,
                        membership_epoch: rec.epoch,
                    })
                },
            )
            .map_err(store_to_rpc_err)?;

        let executed = outcome.is_executed();
        let result = outcome.into_inner();
        drop(g);
        if executed
            && let RpcResult::Described {
                ref name,
                ref description,
                ref conversation_id,
                membership_epoch,
            } = result
        {
            self.emit_event(
                "member_described",
                serde_json::json!({
                    "name": name,
                    "description": sanitize_single_line_bounded(description, MAX_EVENT_BODY_PREVIEW_CHARS),
                    "conversation_id": conversation_id,
                    "epoch": membership_epoch,
                }),
                now,
            );
        }
        Ok(result)
    }

    fn handle_find(&self, principal: &Principal, term: &str) -> Result<RpcResult, RpcError> {
        if matches!(
            principal,
            Principal::UnjoinedRoot { .. } | Principal::Hook { .. }
        ) {
            return Err(RpcError::new(
                ErrorCode::Forbidden,
                "unjoined sessions cannot search yard members (`ADR-0004`)",
            ));
        }
        let (eff, _, _, _) = self.guardrail_snapshot();
        let members = self.store.find_members(term).map_err(store_to_rpc_err)?;
        Ok(RpcResult::MemberList {
            guardrails_mode: eff,
            members,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_subscribe(
        &self,
        principal: &Principal,
        op_id: Option<&str>,
        method: &RpcMethod,
        event_kind: &str,
        for_member: Option<&str>,
        confirmation_id: Option<&str>,
        now: i64,
    ) -> Result<RpcResult, RpcError> {
        let kind_norm = event_kind.trim().to_ascii_lowercase();
        let digest = canonical_request_digest(method)
            .map_err(|e| RpcError::new(ErrorCode::Internal, e.to_string()))?;
        if let Some(oid) = op_id
            && let Some((stored_digest, cached)) = self
                .store
                .lookup_idempotency_op::<RpcResult>(&principal.idempotency_key(), oid, now)
                .map_err(store_to_rpc_err)?
        {
            if stored_digest != digest {
                return Err(RpcError::new(
                    ErrorCode::IdempotencyConflict,
                    format!("idempotency conflict for op_id `{oid}`"),
                ));
            }
            return Ok(cached);
        }
        let target_conv_id = self.resolve_target_member_conv(principal, for_member, "subscribe")?;
        let _permit = self.barrier.acquire(&target_conv_id);
        let target_epoch = self
            .store
            .get_live_membership(&target_conv_id)
            .map_err(store_to_rpc_err)?
            .map_or(0, |m| m.epoch);
        let g = self
            .guardrails
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let pending_consume = self.prepare_control_with_confirmation_locked(
            &g,
            principal,
            ActionClass::OwnSessionControl,
            "subscribe",
            &serde_json::json!({
                "conversation_id": target_conv_id,
                "target_epoch": target_epoch,
                "event_kind": kind_norm,
            }),
            &format!("subscribe `{target_conv_id}` to `{kind_norm}` events"),
            confirmation_id,
            now,
        )?;

        let outcome = self
            .store
            .execute_idempotent(
                &principal.idempotency_key(),
                op_id,
                &digest,
                now,
                DEFAULT_IDEMPOTENCY_TTL_SECS,
                |tx| {
                    if let Some((ref cid, ref ak, ref sha)) = pending_consume {
                        Store::consume_confirmation_tx(tx, cid, ak, sha, now)?;
                    }
                    let (rec, already) = Store::subscribe_tx(tx, &target_conv_id, &kind_norm, now)?;
                    Ok(RpcResult::Subscribed {
                        member_name: rec.name,
                        event_kind: kind_norm.clone(),
                        already_subscribed: already,
                    })
                },
            )
            .map_err(store_to_rpc_err)?;

        let executed = outcome.is_executed();
        let result = outcome.into_inner();
        drop(g);
        if executed
            && let RpcResult::Subscribed {
                ref member_name,
                ref event_kind,
                already_subscribed: false,
            } = result
        {
            self.emit_event(
                "subscription_added",
                serde_json::json!({
                    "member": member_name,
                    "event_kind": event_kind,
                }),
                now,
            );
        }
        Ok(result)
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_unsubscribe(
        &self,
        principal: &Principal,
        op_id: Option<&str>,
        method: &RpcMethod,
        event_kind: &str,
        for_member: Option<&str>,
        confirmation_id: Option<&str>,
        now: i64,
    ) -> Result<RpcResult, RpcError> {
        let kind_norm = event_kind.trim().to_ascii_lowercase();
        let digest = canonical_request_digest(method)
            .map_err(|e| RpcError::new(ErrorCode::Internal, e.to_string()))?;
        if let Some(oid) = op_id
            && let Some((stored_digest, cached)) = self
                .store
                .lookup_idempotency_op::<RpcResult>(&principal.idempotency_key(), oid, now)
                .map_err(store_to_rpc_err)?
        {
            if stored_digest != digest {
                return Err(RpcError::new(
                    ErrorCode::IdempotencyConflict,
                    format!("idempotency conflict for op_id `{oid}`"),
                ));
            }
            return Ok(cached);
        }
        let target_conv_id =
            self.resolve_target_member_conv(principal, for_member, "unsubscribe")?;
        let _permit = self.barrier.acquire(&target_conv_id);
        let target_epoch = self
            .store
            .get_live_membership(&target_conv_id)
            .map_err(store_to_rpc_err)?
            .map_or(0, |m| m.epoch);
        let g = self
            .guardrails
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let pending_consume = self.prepare_control_with_confirmation_locked(
            &g,
            principal,
            ActionClass::OwnSessionControl,
            "unsubscribe",
            &serde_json::json!({
                "conversation_id": target_conv_id,
                "target_epoch": target_epoch,
                "event_kind": kind_norm,
            }),
            &format!("unsubscribe `{target_conv_id}` from `{kind_norm}` events"),
            confirmation_id,
            now,
        )?;

        let outcome = self
            .store
            .execute_idempotent(
                &principal.idempotency_key(),
                op_id,
                &digest,
                now,
                DEFAULT_IDEMPOTENCY_TTL_SECS,
                |tx| {
                    if let Some((ref cid, ref ak, ref sha)) = pending_consume {
                        Store::consume_confirmation_tx(tx, cid, ak, sha, now)?;
                    }
                    let (rec, removed) = Store::unsubscribe_tx(tx, &target_conv_id, &kind_norm)?;
                    Ok(RpcResult::Unsubscribed {
                        member_name: rec.name,
                        event_kind: kind_norm.clone(),
                        removed,
                    })
                },
            )
            .map_err(store_to_rpc_err)?;

        let executed = outcome.is_executed();
        let result = outcome.into_inner();
        drop(g);
        if executed
            && let RpcResult::Unsubscribed {
                ref member_name,
                ref event_kind,
                removed: true,
            } = result
        {
            self.emit_event(
                "subscription_removed",
                serde_json::json!({
                    "member": member_name,
                    "event_kind": event_kind,
                    "removed": true,
                }),
                now,
            );
        }
        Ok(result)
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_pause(
        &self,
        principal: &Principal,
        op_id: Option<&str>,
        method: &RpcMethod,
        reason: Option<&str>,
        confirmation_id: Option<&str>,
        now: i64,
    ) -> Result<RpcResult, RpcError> {
        let digest = canonical_request_digest(method)
            .map_err(|e| RpcError::new(ErrorCode::Internal, e.to_string()))?;

        // Fast-reject unauthorized callers BEFORE acquiring the global pause barrier (`Low #3`)!
        {
            let g_pre = self
                .guardrails
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let AuthDecision::Denied(err) = authorize_control_action(
                g_pre.effective_mode(),
                ActionClass::YardControl,
                principal,
                confirmation_id.is_some(),
            ) {
                return Err(err);
            }
        }

        // Acquire the EXCLUSIVE global pause barrier FIRST (`global_pause -> guardrails -> store`),
        // waiting until all currently active peer `commit_attempting -> native handoff initiation`
        // sections complete and blocking any new peer worker from starting until `pause` commits!
        let pause_permit = self.barrier.acquire_global_pause();
        let g = self
            .guardrails
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let safe_reason = reason.map(|r| sanitize_single_line_bounded(r, 120));
        let pending_consume = self.prepare_control_with_confirmation_locked(
            &g,
            principal,
            ActionClass::YardControl,
            "pause",
            &serde_json::json!({ "reason": reason }),
            &format!(
                "pause yard delivery ({})",
                safe_reason.as_deref().unwrap_or("no reason")
            ),
            confirmation_id,
            now,
        )?;

        let outcome = self
            .store
            .execute_idempotent(
                &principal.idempotency_key(),
                op_id,
                &digest,
                now,
                DEFAULT_IDEMPOTENCY_TTL_SECS,
                |tx| {
                    if let Some((ref cid, ref ak, ref sha)) = pending_consume {
                        Store::consume_confirmation_tx(tx, cid, ak, sha, now)?;
                    }
                    let paused = Store::pause_yard_tx(tx, reason, now)?;
                    Ok(RpcResult::Paused {
                        paused: true,
                        reason: reason.map(ToString::to_string),
                        held_count: paused.held_count,
                        in_flight_delivery_ids: paused.in_flight_delivery_ids,
                    })
                },
            )
            .map_err(store_to_rpc_err)?;

        let executed = outcome.is_executed();
        let result = outcome.into_inner();
        drop(g);
        drop(pause_permit);
        if executed
            && let RpcResult::Paused {
                ref reason,
                held_count,
                ref in_flight_delivery_ids,
                ..
            } = result
        {
            self.emit_event(
                "yard_paused",
                serde_json::json!({
                    "actor": principal.idempotency_key(),
                    "reason": reason.as_deref().map(|r| sanitize_single_line_bounded(r, 120)),
                    "held_count": held_count,
                    "in_flight_count": in_flight_delivery_ids.len(),
                }),
                now,
            );
        }
        Ok(result)
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_resume(
        &self,
        principal: &Principal,
        op_id: Option<&str>,
        method: &RpcMethod,
        drop_held: bool,
        include_dnd: bool,
        confirmation_id: Option<&str>,
        now: i64,
    ) -> Result<RpcResult, RpcError> {
        if include_dnd && !drop_held {
            return Err(RpcError::new(
                ErrorCode::BadRequest,
                "`--include-dnd` requires `--drop-held`",
            ));
        }
        let digest = canonical_request_digest(method)
            .map_err(|e| RpcError::new(ErrorCode::Internal, e.to_string()))?;

        // Fast-reject unauthorized callers BEFORE acquiring the global pause barrier (`Low #3`)!
        {
            let g_pre = self
                .guardrails
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let AuthDecision::Denied(err) = authorize_control_action(
                g_pre.effective_mode(),
                ActionClass::YardControl,
                principal,
                confirmation_id.is_some(),
            ) {
                return Err(err);
            }
        }

        let pause_permit = self.barrier.acquire_global_pause();
        let g = self
            .guardrails
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let pending_consume = self.prepare_control_with_confirmation_locked(
            &g,
            principal,
            ActionClass::YardControl,
            "resume",
            &serde_json::json!({ "drop_held": drop_held, "include_dnd": include_dnd }),
            "resume yard delivery",
            confirmation_id,
            now,
        )?;

        let outcome = self
            .store
            .execute_idempotent(
                &principal.idempotency_key(),
                op_id,
                &digest,
                now,
                DEFAULT_IDEMPOTENCY_TTL_SECS,
                |tx| {
                    if let Some((ref cid, ref ak, ref sha)) = pending_consume {
                        Store::consume_confirmation_tx(tx, cid, ak, sha, now)?;
                    }
                    let resumed = Store::resume_yard_tx(tx, drop_held, include_dnd, now)?;
                    Ok(RpcResult::Resumed {
                        paused: false,
                        released_count: resumed.released_count,
                        dropped_count: resumed.dropped_count,
                        expired_count: resumed.expired_count,
                        dnd_preserved_count: resumed.dnd_preserved_count,
                    })
                },
            )
            .map_err(store_to_rpc_err)?;

        let executed = outcome.is_executed();
        let result = outcome.into_inner();
        drop(g);
        drop(pause_permit);
        if executed
            && let RpcResult::Resumed {
                released_count,
                dropped_count,
                expired_count,
                dnd_preserved_count,
                ..
            } = result
        {
            self.emit_event(
                "yard_resumed",
                serde_json::json!({
                    "actor": principal.idempotency_key(),
                    "drop_held": drop_held,
                    "include_dnd": include_dnd,
                    "released_count": released_count,
                    "dropped_count": dropped_count,
                    "expired_count": expired_count,
                    "dnd_preserved_count": dnd_preserved_count,
                }),
                now,
            );
        }
        Ok(result)
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_event_cmd_add(
        &self,
        principal: &Principal,
        op_id: Option<&str>,
        method: &RpcMethod,
        event_kind: &str,
        executable: &str,
        args: &[String],
        cwd: &str,
        timeout_ms: Option<u64>,
        max_output_bytes: Option<usize>,
        policy: EventCmdPolicy,
        confirmation_id: Option<&str>,
        now: i64,
    ) -> Result<RpcResult, RpcError> {
        // Strictly operator-only host control — NEVER agent-callable even in `yolo` (`ADR-0004`)!
        // Check outside-operator authorization FIRST before probing host filesystem paths.
        if !principal.is_outside_operator() {
            return Err(RpcError::new(
                ErrorCode::NotOperatorTerminal,
                "configuring daemon event commands requires a verified outside operator terminal (never callable by agents, even in `yolo` mode)",
            ));
        }
        let validated = validate_event_command_spec(event_kind, executable, cwd)
            .map_err(|e| RpcError::new(ErrorCode::BadRequest, e))?;
        let canon_event_kind = validated.canonical_event_kind;
        let canon_exe = validated
            .canonical_executable
            .to_string_lossy()
            .into_owned();
        let canon_cwd = validated.canonical_cwd.to_string_lossy().into_owned();
        let digest = canonical_request_digest(method)
            .map_err(|e| RpcError::new(ErrorCode::Internal, e.to_string()))?;

        let g = self
            .guardrails
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let timeout = timeout_ms.unwrap_or(5_000).clamp(100, 30_000);
        let max_out = max_output_bytes.unwrap_or(16_384).clamp(256, 262_144);
        // Include a bounded sanitized `args` preview (<= 80 chars) in the approval prompt so
        // approvers see command arguments like `-c ...` alongside the canonical executable (`R2-L4`).
        let args_display = if args.is_empty() {
            String::new()
        } else {
            format!(
                " args=[{}]",
                sanitize_single_line_bounded(&args.join(" "), 80)
            )
        };
        let pending_consume = self.prepare_control_with_confirmation_locked(
            &g,
            principal,
            ActionClass::HighImpactHostControl,
            "event_cmd_add",
            &serde_json::json!({
                "event_kind": canon_event_kind,
                "executable": canon_exe,
                "executable_sha256": validated.executable_sha256,
                "args": args,
                "cwd": canon_cwd,
                "timeout_ms": timeout,
                "max_output_bytes": max_out,
                "policy": policy.as_str(),
            }),
            &format!(
                "add execve event command `{}`{} for `{}`",
                sanitize_single_line_bounded(&canon_exe, 80),
                args_display,
                sanitize_single_line_bounded(&canon_event_kind, 32)
            ),
            confirmation_id,
            now,
        )?;

        let outcome = self
            .store
            .execute_idempotent(
                &principal.idempotency_key(),
                op_id,
                &digest,
                now,
                DEFAULT_IDEMPOTENCY_TTL_SECS,
                |tx| {
                    if let Some((ref cid, ref ak, ref sha)) = pending_consume {
                        Store::consume_confirmation_tx(tx, cid, ak, sha, now)?;
                    }
                    let spec = Store::add_event_command_tx(
                        tx,
                        &canon_event_kind,
                        &canon_exe,
                        &validated.executable_sha256,
                        args,
                        &canon_cwd,
                        timeout,
                        max_out,
                        policy,
                        now,
                    )?;
                    Ok(RpcResult::EventCommandAdded(spec))
                },
            )
            .map_err(store_to_rpc_err)?;
        if outcome.is_executed() && pending_consume.is_some() {
            self.drain_committed_events();
        }
        Ok(outcome.into_inner())
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_event_cmd_remove(
        &self,
        principal: &Principal,
        op_id: Option<&str>,
        method: &RpcMethod,
        command_id: &str,
        confirmation_id: Option<&str>,
        now: i64,
    ) -> Result<RpcResult, RpcError> {
        let digest = canonical_request_digest(method)
            .map_err(|e| RpcError::new(ErrorCode::Internal, e.to_string()))?;
        let g = self
            .guardrails
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let pending_consume = self.prepare_control_with_confirmation_locked(
            &g,
            principal,
            ActionClass::HighImpactHostControl,
            "event_cmd_remove",
            &serde_json::json!({ "command_id": command_id }),
            &format!("remove event command `{command_id}`"),
            confirmation_id,
            now,
        )?;

        let outcome = self
            .store
            .execute_idempotent(
                &principal.idempotency_key(),
                op_id,
                &digest,
                now,
                DEFAULT_IDEMPOTENCY_TTL_SECS,
                |tx| {
                    if let Some((ref cid, ref ak, ref sha)) = pending_consume {
                        Store::consume_confirmation_tx(tx, cid, ak, sha, now)?;
                    }
                    let removed = Store::remove_event_command_tx(tx, command_id)?;
                    Ok(RpcResult::EventCommandRemoved {
                        command_id: command_id.to_string(),
                        removed,
                    })
                },
            )
            .map_err(store_to_rpc_err)?;
        if outcome.is_executed() && pending_consume.is_some() {
            self.drain_committed_events();
        }
        Ok(outcome.into_inner())
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_send(
        &self,
        principal: &Principal,
        op_id: Option<&str>,
        method: &RpcMethod,
        msg_type: callyard_protocol::MessageType,
        recipients: &[String],
        body: &str,
        now: i64,
    ) -> Result<RpcResult, RpcError> {
        self.handle_send_inner(
            principal, op_id, method, msg_type, recipients, body, None, now,
        )
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn handle_send_inner(
        &self,
        principal: &Principal,
        op_id: Option<&str>,
        method: &RpcMethod,
        msg_type: callyard_protocol::MessageType,
        recipients: &[String],
        body: &str,
        expected_recipient_digest: Option<&str>,
        now: i64,
    ) -> Result<RpcResult, RpcError> {
        let (sender_principal, sender_conv_id, sender_epoch, sender_name) = match principal {
            Principal::JoinedRoot {
                conversation_id,
                epoch,
                member_name,
                ..
            } => (
                SenderPrincipal::Member {
                    conversation_id: conversation_id.clone(),
                    epoch: *epoch,
                    name: member_name.clone(),
                },
                Some(conversation_id.clone()),
                Some(*epoch),
                member_name.clone(),
            ),
            Principal::Operator { .. } => (
                SenderPrincipal::Operator,
                None,
                None,
                "callyard operator".to_string(),
            ),
            Principal::UnjoinedRoot { .. } => {
                return Err(RpcError::new(
                    ErrorCode::NotJoined,
                    "join the yard first before sending messages",
                ));
            }
            Principal::Hook { .. } => {
                return Err(RpcError::new(
                    ErrorCode::Forbidden,
                    "lifecycle hooks cannot execute `callyard send`",
                ));
            }
        };

        if !msg_type.is_sendable() {
            return Err(RpcError::new(
                ErrorCode::BadRequest,
                format!(
                    "message type {} is not sendable via `callyard send` (allowed: 1..=3)",
                    msg_type.as_u8()
                ),
            ));
        }
        if recipients.is_empty() || body.trim().is_empty() {
            return Err(RpcError::new(
                ErrorCode::BadRequest,
                "send requires at least one `@recipient` and a non-empty body",
            ));
        }

        let parsed_targets: Vec<RecipientTarget> = recipients
            .iter()
            .map(|r| {
                parse_recipient_token(r)
                    .map_err(|e| RpcError::new(ErrorCode::BadRequest, e.to_string()))
            })
            .collect::<Result<_, _>>()?;

        let digest = canonical_request_digest(method)
            .map_err(|e| RpcError::new(ErrorCode::Internal, e.to_string()))?;
        let limits = self.rate_limits;
        let expected_digest_owned = expected_recipient_digest.map(ToString::to_string);

        // Resolve recipients (including hierarchical `@group` expansion & post-resolution broadcast
        // parity), check optional `expected_recipient_digest` staleness, check null-safe rate
        // limits, persist deliveries, AND append in-tx `message_sent`/`obligation_owed` events all
        // inside ONE atomic idempotent transaction (`ADR-0004`, `ADR-0012` §§6–7, `B6`/`I6`/`I7`)!
        let outcome = self
            .store
            .execute_idempotent(
                &principal.idempotency_key(),
                op_id,
                &digest,
                now,
                DEFAULT_IDEMPOTENCY_TTL_SECS,
                |tx| {
                    let resolved = resolve_recipients_with_groups_tx(
                        tx,
                        &sender_principal,
                        &parsed_targets,
                        false,
                    )?;
                    if let Some(ref exp_dig) = expected_digest_owned
                        && &resolved.recipient_digest != exp_dig
                    {
                        return Err(StoreError::InvalidState(format!(
                            "recipient set changed since preview (expected digest `{exp_dig}`, current `{}`); refresh preview and retry",
                            resolved.recipient_digest
                        )));
                    }
                    let target_tuples: Vec<(String, i64, String)> = resolved
                        .recipients
                        .iter()
                        .map(|(cid, ep, name, _)| (cid.clone(), *ep, name.clone()))
                        .collect();
                    check_rate_limits_for_principal_tx(
                        tx,
                        &sender_principal,
                        &target_tuples,
                        resolved.is_broadcast,
                        0,
                        limits,
                        now,
                    )?;

                    let created = Store::create_message_with_meta_tx(
                        tx,
                        &CreateMessageParams {
                            sender_conv_id: sender_conv_id.clone(),
                            sender_epoch,
                            sender_name: sender_name.clone(),
                            msg_type,
                            reply_to_msg_id: None,
                            causal_depth: 0,
                            body: body.to_string(),
                            recipients: target_tuples,
                            is_broadcast: resolved.is_broadcast,
                            brb_run_id: None,
                            ttl_secs: resolved.is_broadcast.then_some(DEFAULT_BROADCAST_TTL_SECS),
                            now,
                        },
                        Some(&resolved.target_expr),
                        &resolved.matched_group_names,
                    )?;
                    Ok(RpcResult::MessageSent {
                        msg_id: created.msg_id,
                        short_id: created.short_id,
                        msg_type,
                        sender_name: sender_name.clone(),
                        recipients: created.recipient_names,
                        delivery_ids: created.delivery_ids,
                    })
                },
            )
            .map_err(store_to_rpc_err)?;

        let executed = outcome.is_executed();
        let result = outcome.into_inner();
        if executed {
            self.drain_committed_events();
        }
        Ok(result)
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn handle_reply(
        &self,
        principal: &Principal,
        op_id: Option<&str>,
        method: &RpcMethod,
        target_short_id: &str,
        body: &str,
        note: Option<&str>,
        extra_recipients: &[String],
        expected_recipient_digest: Option<&str>,
        now: i64,
    ) -> Result<RpcResult, RpcError> {
        let normalized_id = parse_short_id(target_short_id)
            .map_err(|e| RpcError::new(ErrorCode::BadRequest, e.to_string()))?;

        // Operator replies (`ADR-0012` §6): route Type-3 reply with `sender_conv_id = NULL`,
        // `sender_name = "callyard operator"` cleanly to the parent sender + optional extras.
        if principal.is_operator() {
            let full_body = match note {
                Some(n) if !n.trim().is_empty() => format!("{body}\n[note] {n}"),
                _ => body.to_string(),
            };
            if full_body.trim().is_empty() {
                return Err(RpcError::new(
                    ErrorCode::BadRequest,
                    "reply body cannot be empty",
                ));
            }
            let parsed_extras: Vec<RecipientTarget> = extra_recipients
                .iter()
                .map(|r| {
                    parse_recipient_token(r)
                        .map_err(|e| RpcError::new(ErrorCode::BadRequest, e.to_string()))
                })
                .collect::<Result<_, _>>()?;
            let digest = canonical_request_digest(method)
                .map_err(|e| RpcError::new(ErrorCode::Internal, e.to_string()))?;
            let limits = self.rate_limits;
            let outcome = self
                .store
                .execute_idempotent(
                    &principal.idempotency_key(),
                    op_id,
                    &digest,
                    now,
                    DEFAULT_IDEMPOTENCY_TTL_SECS,
                    |tx| {
                        let rec = Store::record_operator_reply_tx(
                            tx,
                            &normalized_id,
                            &full_body,
                            &parsed_extras,
                            expected_recipient_digest,
                            limits,
                            now,
                        )?;
                        Ok(RpcResult::Replied {
                            msg_id: rec.msg_id,
                            short_id: rec.short_id,
                            reply_to_short_id: rec.reply_to_short_id,
                            sender_name: "callyard operator".to_string(),
                            recipients: rec.recipient_names,
                            delivery_ids: rec.delivery_ids,
                            closed_obligation: rec.closed_obligation,
                        })
                    },
                )
                .map_err(store_to_rpc_err)?;
            let executed = outcome.is_executed();
            let result = outcome.into_inner();
            if executed {
                self.drain_committed_events();
            }
            return Ok(result);
        }

        let (caller_conv_id, caller_epoch, caller_name) = match principal {
            Principal::JoinedRoot {
                conversation_id,
                epoch,
                member_name,
                ..
            } => (conversation_id.clone(), *epoch, member_name.clone()),
            Principal::UnjoinedRoot { .. } => {
                return Err(RpcError::new(
                    ErrorCode::NotJoined,
                    "join the yard first before replying",
                ));
            }
            _ => {
                return Err(RpcError::new(
                    ErrorCode::Forbidden,
                    "only a joined root session or verified operator can execute `callyard reply`",
                ));
            }
        };

        // Check if `target_short_id` references a planned-restart (`brb`) run or notice (`M3-03`).
        if self
            .store
            .resolve_brb_run_for_short_id(&normalized_id)
            .map_err(store_to_rpc_err)?
            .is_some()
        {
            if !extra_recipients.is_empty() {
                return Err(RpcError::new(
                    ErrorCode::BadRequest,
                    "`brb` readiness replies cannot add extra peer recipients",
                ));
            }
            let digest = canonical_request_digest(method)
                .map_err(|e| RpcError::new(ErrorCode::Internal, e.to_string()))?;
            let reply_params = BrbReplyParams {
                target_short_id: normalized_id.clone(),
                sender_conv_id: caller_conv_id.clone(),
                sender_epoch: caller_epoch,
                sender_name: caller_name.clone(),
                raw_body: body.to_string(),
                explicit_note: note.map(ToString::to_string),
                now,
            };
            let mut recorded_decision = None;
            let mut recorded_all_clear = false;
            let outcome = self
                .store
                .execute_idempotent(
                    &principal.idempotency_key(),
                    op_id,
                    &digest,
                    now,
                    DEFAULT_IDEMPOTENCY_TTL_SECS,
                    |tx| {
                        let out = Store::record_brb_reply_tx(tx, &reply_params)?;
                        recorded_decision = Some(out.decision);
                        recorded_all_clear = out.all_clear;
                        Ok(RpcResult::Replied {
                            msg_id: out.reply_msg_id,
                            short_id: out.reply_short_id,
                            reply_to_short_id: out.run_short_id,
                            sender_name: caller_name.clone(),
                            recipients: vec!["operator".to_string()],
                            delivery_ids: Vec::new(),
                            closed_obligation: true,
                        })
                    },
                )
                .map_err(store_to_rpc_err)?;
            let executed = outcome.is_executed();
            let result = outcome.into_inner();
            if executed
                && let RpcResult::Replied {
                    ref reply_to_short_id,
                    ref short_id,
                    ..
                } = result
            {
                self.emit_event(
                    "brb_replied",
                    serde_json::json!({
                        "run_short_id": reply_to_short_id,
                        "reply_short_id": short_id,
                        "member": caller_name,
                        "decision": recorded_decision.map(callyard_protocol::BrbDecision::as_str),
                        "all_clear": recorded_all_clear,
                    }),
                    now,
                );
            }
            return Ok(result);
        }

        let full_body = match note {
            Some(n) if !n.trim().is_empty() => format!("{body}\n[note] {n}"),
            _ => body.to_string(),
        };
        if full_body.trim().is_empty() {
            return Err(RpcError::new(
                ErrorCode::BadRequest,
                "reply body cannot be empty",
            ));
        }

        let parsed_extras: Vec<RecipientTarget> = extra_recipients
            .iter()
            .map(|r| {
                parse_recipient_token(r)
                    .map_err(|e| RpcError::new(ErrorCode::BadRequest, e.to_string()))
            })
            .collect::<Result<_, _>>()?;

        let digest = canonical_request_digest(method)
            .map_err(|e| RpcError::new(ErrorCode::Internal, e.to_string()))?;
        let limits = self.rate_limits;

        // Serialize same-recipient reply completion with `DeliveryWorker`'s `commit_attempting`
        // handoff barrier so a reply and an owed reminder for the same conversation can NEVER
        // race across native handoff (`H2`, strict lock ordering `barrier -> store`).
        let _reply_permit = self.barrier.acquire(&caller_conv_id);
        let outcome = self
            .store
            .execute_idempotent(
                &principal.idempotency_key(),
                op_id,
                &digest,
                now,
                DEFAULT_IDEMPOTENCY_TTL_SECS,
                |tx| {
                    let rec = Store::record_reply_tx(
                        tx,
                        &caller_conv_id,
                        caller_epoch,
                        &caller_name,
                        &normalized_id,
                        &full_body,
                        &parsed_extras,
                        expected_recipient_digest,
                        limits,
                        now,
                    )?;
                    Ok(RpcResult::Replied {
                        msg_id: rec.msg_id,
                        short_id: rec.short_id,
                        reply_to_short_id: rec.reply_to_short_id,
                        sender_name: caller_name.clone(),
                        recipients: rec.recipient_names,
                        delivery_ids: rec.delivery_ids,
                        closed_obligation: rec.closed_obligation,
                    })
                },
            )
            .map_err(store_to_rpc_err)?;

        let executed = outcome.is_executed();
        let result = outcome.into_inner();
        if executed {
            self.drain_committed_events();
        }
        Ok(result)
    }

    fn handle_show(&self, principal: &Principal, short_id: &str) -> Result<RpcResult, RpcError> {
        let normalized = parse_short_id(short_id)
            .map_err(|e| RpcError::new(ErrorCode::BadRequest, e.to_string()))?;
        let shown = self
            .store
            .load_message_by_short_id(&normalized)
            .map_err(store_to_rpc_err)?;

        let (allowed, include_deliveries) = match principal {
            Principal::Operator { .. } => (true, true),
            Principal::JoinedRoot {
                conversation_id,
                epoch,
                ..
            } => {
                let is_sender = shown.sender_conv_id.as_deref() == Some(conversation_id.as_str())
                    && shown.sender_epoch == Some(*epoch);
                if is_sender {
                    (true, true)
                } else if let Some((_status, holds)) = self
                    .store
                    .recipient_delivery_holds(&shown.msg_id, conversation_id, *epoch)
                    .map_err(store_to_rpc_err)?
                {
                    // Unified held-mail visibility (`ADR-0004`, `M2a-05` #7): held mail is NOT
                    // readable via `show` while paused or DND, matching `inbox` visibility!
                    if holds.is_held() {
                        return Err(RpcError::new(
                            ErrorCode::Forbidden,
                            format!(
                                "message `#{normalized}` is currently {} and hidden until holds clear",
                                callyard_protocol::DeliveryStatus::Stored.display_label(holds)
                            ),
                        ));
                    }
                    (true, false)
                } else {
                    (false, false)
                }
            }
            Principal::UnjoinedRoot { .. } | Principal::Hook { .. } => (false, false),
        };

        if !allowed {
            return Err(RpcError::new(
                ErrorCode::Forbidden,
                format!("caller is not authorized to view message `#{normalized}`"),
            ));
        }

        Ok(RpcResult::ShownMessage {
            msg_id: shown.msg_id,
            short_id: shown.short_id,
            sender_name: shown.sender_name,
            msg_type: shown.msg_type,
            reply_to_short_id: shown.reply_to_short_id,
            body: shown.body,
            body_purged: shown.body_purged,
            created_at: shown.created_at,
            deliveries: include_deliveries.then_some(shown.deliveries),
        })
    }

    fn handle_op_lookup(
        &self,
        principal: &Principal,
        op_id: &str,
        now: i64,
    ) -> Result<RpcResult, RpcError> {
        let cached: Option<(String, RpcResult)> = self
            .store
            .lookup_idempotency_op(&principal.idempotency_key(), op_id, now)
            .map_err(store_to_rpc_err)?;
        Ok(RpcResult::OpResult {
            op_id: op_id.to_string(),
            found: cached.is_some(),
            cached_result: cached.map(|(_, res)| Box::new(res)),
        })
    }

    fn handle_inbox(
        &self,
        principal: &Principal,
        cursor: Option<&str>,
        now: i64,
    ) -> Result<RpcResult, RpcError> {
        let (conv_id, epoch, member_name) = match principal {
            Principal::JoinedRoot {
                conversation_id,
                epoch,
                member_name,
                ..
            } => (conversation_id.as_str(), *epoch, member_name.clone()),
            Principal::UnjoinedRoot { .. } => {
                return Err(RpcError::new(
                    ErrorCode::NotJoined,
                    "session is not joined; join before checking inbox",
                ));
            }
            _ => {
                return Err(RpcError::new(
                    ErrorCode::Forbidden,
                    "`callyard inbox` must be called from a joined root session",
                ));
            }
        };

        let page = self
            .store
            .fetch_inbox(conv_id, epoch, cursor, now)
            .map_err(store_to_rpc_err)?;
        Ok(RpcResult::Inbox {
            member_name,
            items: page.items,
            has_more: page.has_more,
            remaining_count: page.remaining_count,
            next_cursor: page.next_cursor,
        })
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn handle_brb_start(
        &self,
        principal: &Principal,
        op_id: Option<&str>,
        method: &RpcMethod,
        reason: &str,
        wait_secs: Option<u64>,
        then_cmd: Option<&str>,
        grant_client_id: Option<&str>,
        confirmation_id: Option<&str>,
        now: i64,
    ) -> Result<RpcResult, RpcError> {
        let trimmed_then = then_cmd.map(str::trim).filter(|s| !s.is_empty());
        let action_class = if trimmed_then.is_some() {
            // `--then` is strictly outside-operator-only — NEVER agent-callable even in `yolo`
            // AND NEVER allowed from Claude's `/callyard` composer (`ADR-0004`).
            ActionClass::HighImpactHostControl
        } else {
            ActionClass::YardControl
        };

        let then_hash = trimmed_then.map(|cmd| sha256_hex(cmd.as_bytes()));
        let client_id = if trimmed_then.is_some() {
            let cid = grant_client_id
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    RpcError::new(
                        ErrorCode::BadRequest,
                        "`brb --then` requires a non-empty `grant_client_id`",
                    )
                })?;
            Some(cid.to_string())
        } else {
            None
        };

        let effective_wait = wait_secs.unwrap_or(DEFAULT_BRB_WAIT_SECS).clamp(5, 3600);
        let safe_reason = sanitize_single_line_bounded(reason, 200);
        let digest = canonical_request_digest(method)
            .map_err(|e| RpcError::new(ErrorCode::Internal, e.to_string()))?;

        let (initiator_kind, initiator_name, initiator_conv_id, caller_member) = match principal {
            Principal::Operator { .. } => (
                BrbInitiatorKind::Operator,
                "operator".to_string(),
                None,
                None,
            ),
            Principal::JoinedRoot {
                conversation_id,
                epoch,
                member_name,
                ..
            } => (
                BrbInitiatorKind::AgentYolo,
                member_name.clone(),
                Some(conversation_id.clone()),
                Some((conversation_id.as_str(), *epoch)),
            ),
            Principal::UnjoinedRoot { .. } => {
                return Err(RpcError::new(
                    ErrorCode::NotJoined,
                    "unjoined session cannot initiate `brb`",
                ));
            }
            Principal::Hook { .. } => {
                return Err(RpcError::new(
                    ErrorCode::Forbidden,
                    "lifecycle hooks cannot initiate `brb`",
                ));
            }
        };

        let g = self
            .guardrails
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let summary = if let Some(cmd) = trimmed_then {
            format!(
                "start brb ({}) with --then `{}`",
                if safe_reason.is_empty() {
                    "planned restart"
                } else {
                    safe_reason.as_str()
                },
                sanitize_single_line_bounded(cmd, 80)
            )
        } else {
            format!(
                "start brb ({})",
                if safe_reason.is_empty() {
                    "planned restart"
                } else {
                    safe_reason.as_str()
                }
            )
        };
        let pending_consume = self.prepare_control_with_confirmation_locked(
            &g,
            principal,
            action_class,
            if trimmed_then.is_some() {
                "brb_then"
            } else {
                "brb"
            },
            &serde_json::json!({
                "reason": safe_reason,
                "wait_secs": effective_wait,
                "then_cmd": trimmed_then,
                "then_cmd_hash": then_hash,
                "complete": true,
            }),
            &summary,
            confirmation_id,
            now,
        )?;

        let start_params = BrbStartParams {
            reason: safe_reason,
            wait_secs: effective_wait,
            initiator_kind,
            initiator_name,
            initiator_conv_id,
            then_cmd: trimmed_then.map(ToString::to_string),
            then_cmd_hash: then_hash,
            grant_client_id: client_id,
            current_boot_id: self.clock.boot_id(),
            now,
        };

        let outcome = self
            .store
            .execute_idempotent(
                &principal.idempotency_key(),
                op_id,
                &digest,
                now,
                DEFAULT_IDEMPOTENCY_TTL_SECS,
                |tx| {
                    if let Some((ref cid, ref ak, ref sha)) = pending_consume {
                        Store::consume_confirmation_tx(tx, cid, ak, sha, now)?;
                    }
                    let view = Store::start_or_refresh_brb_tx(tx, &start_params, caller_member)?;
                    Ok(RpcResult::BrbRun(view))
                },
            )
            .map_err(store_to_rpc_err)?;
        let executed = outcome.is_executed();
        let result = outcome.into_inner();
        drop(g);
        if executed && let RpcResult::BrbRun(ref view) = result {
            self.emit_event(
                if view.refreshed {
                    "brb_refreshed"
                } else {
                    "brb_started"
                },
                serde_json::json!({
                    "run_id": view.run_id,
                    "short_id": view.short_id,
                    "initiator_kind": view.initiator_kind.as_str(),
                    "initiator_name": view.initiator_name,
                    "has_then_cmd": view.has_then_cmd(),
                    "member_count": view.members.len(),
                }),
                now,
            );
        }
        Ok(result)
    }

    fn handle_brb_status(
        &self,
        principal: &Principal,
        run_id: Option<&str>,
        now: i64,
    ) -> Result<RpcResult, RpcError> {
        // Strict per-principal ACL (`H7`, `ADR-0004`):
        // - Hooks are refused (`Forbidden`).
        // - Unjoined sessions are refused (`NotJoined`) so they cannot read yard brb state.
        // - Joined peers receive only the aggregate tally plus their own row (other members'
        //   `resume_note`, `wait_reason`, `conversation_id`, and operator grant fields redacted).
        // - Only verified operators receive the full unredacted view.
        let caller_member = match principal {
            Principal::Hook { .. } => {
                return Err(RpcError::new(
                    ErrorCode::Forbidden,
                    "lifecycle hooks cannot query brb status",
                ));
            }
            Principal::UnjoinedRoot { .. } => {
                return Err(RpcError::new(
                    ErrorCode::NotJoined,
                    "unjoined session cannot query brb status",
                ));
            }
            Principal::JoinedRoot {
                conversation_id,
                epoch,
                ..
            } => Some((conversation_id.as_str(), *epoch)),
            Principal::Operator { .. } => None,
        };
        let mut view = self
            .store
            .get_brb_status(run_id, caller_member, now)
            .map_err(store_to_rpc_err)?;
        if let Some((caller_cid, caller_epoch)) = caller_member {
            view.grant_client_id = None;
            view.then_cmd_hash = None;
            for member in &mut view.members {
                if !(member.conversation_id == caller_cid
                    && member.membership_epoch == caller_epoch)
                {
                    member.conversation_id.clear();
                    member.resume_note = None;
                    member.wait_reason = None;
                }
            }
        }
        Ok(RpcResult::BrbRun(view))
    }

    fn handle_brb_cancel(
        &self,
        principal: &Principal,
        op_id: Option<&str>,
        method: &RpcMethod,
        run_id: Option<&str>,
        now: i64,
    ) -> Result<RpcResult, RpcError> {
        // Check base control authority (operators always allowed; `yolo` joined roots allowed
        // for ordinary runs; cancelling a `--then` run is enforced atomically INSIDE
        // `cancel_brb_tx` to eliminate TOCTOU races, `M7`, and agent cancellations are attributed
        // to `@<agent>` instead of `callyard operator`, `H2`!).
        if !principal.is_outside_operator() {
            let g = self
                .guardrails
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let AuthDecision::Denied(err) = authorize_control_action(
                g.effective_mode(),
                ActionClass::YardControl,
                principal,
                true,
            ) {
                return Err(err);
            }
        }

        let (initiator_kind, sender_conv_id, sender_epoch, sender_name) = match principal {
            Principal::Operator { .. } => (BrbInitiatorKind::Operator, None, None, "operator"),
            Principal::JoinedRoot {
                conversation_id,
                epoch,
                member_name,
                ..
            } => (
                BrbInitiatorKind::AgentYolo,
                Some(conversation_id.as_str()),
                Some(*epoch),
                member_name.as_str(),
            ),
            Principal::UnjoinedRoot { .. } => {
                return Err(RpcError::new(
                    ErrorCode::NotJoined,
                    "unjoined session cannot cancel `brb`",
                ));
            }
            Principal::Hook { .. } => {
                return Err(RpcError::new(
                    ErrorCode::Forbidden,
                    "lifecycle hooks cannot cancel `brb`",
                ));
            }
        };
        let is_outside_op = principal.is_outside_operator();

        let digest = canonical_request_digest(method)
            .map_err(|e| RpcError::new(ErrorCode::Internal, e.to_string()))?;
        let outcome = self
            .store
            .execute_idempotent(
                &principal.idempotency_key(),
                op_id,
                &digest,
                now,
                DEFAULT_IDEMPOTENCY_TTL_SECS,
                |tx| {
                    let (rid, short_id, notified) = Store::cancel_brb_tx(
                        tx,
                        run_id,
                        is_outside_op,
                        initiator_kind,
                        sender_conv_id,
                        sender_epoch,
                        sender_name,
                        now,
                    )?;
                    Ok(RpcResult::BrbCancelled {
                        run_id: rid,
                        short_id,
                        notified,
                    })
                },
            )
            .map_err(store_to_rpc_err)?;
        let executed = outcome.is_executed();
        let result = outcome.into_inner();
        if executed
            && let RpcResult::BrbCancelled {
                ref run_id,
                ref short_id,
                notified,
            } = result
        {
            self.emit_event(
                "brb_cancelled",
                serde_json::json!({
                    "run_id": run_id,
                    "short_id": short_id,
                    "initiator_kind": initiator_kind.as_str(),
                    "initiator_name": sender_name,
                    "notified_members": notified,
                }),
                now,
            );
        }
        Ok(result)
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_brb_proceed(
        &self,
        principal: &Principal,
        peer_pid: u32,
        op_id: Option<&str>,
        method: &RpcMethod,
        run_id: Option<&str>,
        client_id: Option<&str>,
        expected_cmd_hash: Option<&str>,
        expected_roster_revision: Option<i64>,
        now: i64,
    ) -> Result<RpcResult, RpcError> {
        if !principal.is_outside_operator() {
            return Err(RpcError::new(
                ErrorCode::NotOperatorTerminal,
                "`callyard brb --proceed` requires a verified outside operator terminal",
            ));
        }
        let digest = canonical_request_digest(method)
            .map_err(|e| RpcError::new(ErrorCode::Internal, e.to_string()))?;
        let outcome = self
            .store
            .execute_idempotent(
                &principal.idempotency_key(),
                op_id,
                &digest,
                now,
                DEFAULT_IDEMPOTENCY_TTL_SECS,
                |tx| {
                    let (view, grant) = Store::proceed_brb_tx(
                        tx,
                        run_id,
                        client_id,
                        peer_pid,
                        expected_cmd_hash,
                        expected_roster_revision,
                        now,
                    )?;
                    if let Some(g) = grant {
                        Ok(RpcResult::BrbThenGrantClaimed {
                            run_id: g.run_id,
                            short_id: g.short_id,
                            then_cmd: g.then_cmd,
                            then_cmd_hash: g.then_cmd_hash,
                            roster_revision: g.roster_revision,
                        })
                    } else {
                        Ok(RpcResult::BrbRun(view))
                    }
                },
            )
            .map_err(store_to_rpc_err)?;
        Ok(outcome.into_inner())
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_brb_claim_then_grant(
        &self,
        principal: &Principal,
        peer_pid: u32,
        run_id: &str,
        client_id: &str,
        then_cmd_hash: &str,
        roster_revision: i64,
        now: i64,
    ) -> Result<RpcResult, RpcError> {
        if !principal.is_outside_operator() {
            return Err(RpcError::new(
                ErrorCode::NotOperatorTerminal,
                "claiming a `brb --then` grant requires a verified outside operator terminal",
            ));
        }
        let res = self
            .store
            .execute_idempotent(
                &principal.idempotency_key(),
                None,
                "",
                now,
                DEFAULT_IDEMPOTENCY_TTL_SECS,
                |tx| {
                    let grant = Store::claim_brb_then_grant_tx(
                        tx,
                        run_id,
                        client_id,
                        peer_pid,
                        then_cmd_hash,
                        roster_revision,
                        now,
                    )?;
                    Ok(RpcResult::BrbThenGrantClaimed {
                        run_id: grant.run_id,
                        short_id: grant.short_id,
                        then_cmd: grant.then_cmd,
                        then_cmd_hash: grant.then_cmd_hash,
                        roster_revision: grant.roster_revision,
                    })
                },
            )
            .map_err(store_to_rpc_err)?
            .into_inner();
        if let RpcResult::BrbThenGrantClaimed {
            ref run_id,
            ref short_id,
            roster_revision,
            ..
        } = res
        {
            self.emit_event(
                "brb_then_granted",
                serde_json::json!({
                    "run_id": run_id,
                    "short_id": short_id,
                    "roster_revision": roster_revision,
                }),
                now,
            );
        }
        Ok(res)
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_brb_report_then_outcome(
        &self,
        principal: &Principal,
        run_id: &str,
        client_id: &str,
        exit_code: Option<i32>,
        uncertain: bool,
        note: &str,
        now: i64,
    ) -> Result<RpcResult, RpcError> {
        if !principal.is_outside_operator() {
            return Err(RpcError::new(
                ErrorCode::NotOperatorTerminal,
                "reporting a `brb --then` outcome requires a verified outside operator terminal",
            ));
        }
        let (rid, short_id, status) = self
            .store
            .execute_idempotent(
                &principal.idempotency_key(),
                None,
                "",
                now,
                DEFAULT_IDEMPOTENCY_TTL_SECS,
                |tx| {
                    Store::report_brb_then_outcome_tx(
                        tx, run_id, client_id, exit_code, uncertain, note, now,
                    )
                },
            )
            .map_err(store_to_rpc_err)?
            .into_inner();
        self.emit_event(
            "brb_then_outcome",
            serde_json::json!({
                "run_id": rid,
                "short_id": short_id,
                "status": status.as_str(),
                "exit_code": exit_code,
                "uncertain": uncertain,
            }),
            now,
        );
        Ok(RpcResult::BrbThenOutcomeRecorded {
            run_id: rid,
            short_id,
            status,
        })
    }

    fn build_focused_window_hint(
        live_surface: &HostSurfaceLocation,
        root_pid: u32,
        host: &dyn TerminalHost,
        selected_client_pid: Option<u32>,
    ) -> Option<FocusedWindowHint> {
        let tmux_client_pid = selected_client_pid.or_else(|| {
            if live_surface.host_kind == callyard_hosts::TerminalHostKind::Tmux {
                None
            } else {
                host.resolved_client_pid(live_surface)
            }
        });
        let hint = FocusedWindowHint {
            bundle_id: live_surface.os_window.bundle_id.clone(),
            app_pid: live_surface.os_window.app_pid,
            window_id: live_surface.os_window.window_id.clone(),
            title: live_surface.os_window.title.clone(),
            root_pid: (root_pid > 0).then_some(root_pid),
            tmux_client_pid,
        };
        if hint.bundle_id.is_none()
            && hint.app_pid.is_none()
            && hint.window_id.is_none()
            && hint.title.is_none()
            && hint.root_pid.is_none()
            && hint.tmux_client_pid.is_none()
        {
            None
        } else {
            Some(hint)
        }
    }

    #[allow(clippy::too_many_lines)]
    fn handle_focus_member(
        &self,
        principal: &Principal,
        member: &str,
        expected_conversation_id: Option<&str>,
        expected_membership_epoch: Option<i64>,
        expected_attachment_gen: Option<i64>,
    ) -> Result<RpcResult, RpcError> {
        if !principal.is_operator() {
            return Err(RpcError::new(
                ErrorCode::NotOperatorTerminal,
                "`callyard focus` requires a verified operator",
            ));
        }
        let clean = member.trim().trim_start_matches('@');

        let verify_member_ownership = || -> Result<
            Result<(callyard_store::HostAttachmentRecord, i64), RpcResult>,
            RpcError,
        > {
            let (att, att_gen, is_active) = self
                .store
                .get_member_host_attachment_with_gen(clean)
                .map_err(store_to_rpc_err)?
                .ok_or_else(|| {
                    RpcError::new(ErrorCode::NotFound, format!("member `@{clean}` not found"))
                })?;

            let mname = att.member_name.clone().unwrap_or_else(|| clean.to_string());
            let resume_cmd = att.resume_cmd.clone();

            // Verify expected `(conversation_id, membership_epoch)` first so renames / `/clear`
            // swaps NEVER focus the wrong session (`B9`), THEN classify offline/detached members
            // consistently BEFORE checking `expected_attachment_gen` (`M9`)!
            if expected_conversation_id.is_some_and(|cid| cid != att.conversation_id)
                || expected_membership_epoch.is_some_and(|ep| att.membership_epoch != Some(ep))
            {
                return Ok(Err(RpcResult::MemberFocused {
                    member_name: mname,
                    host_kind: att.host_kind,
                    outcome: "stale_member_identity".to_string(),
                    detail: format!(
                        "refused focus: member `@{clean}` changed identity since snapshot; refresh roster"
                    ),
                    resume_cmd,
                    os_window_hint: None,
                }));
            }

            if !is_active {
                return Ok(Err(RpcResult::MemberFocused {
                    member_name: mname,
                    host_kind: att.host_kind,
                    outcome: "session_offline".to_string(),
                    detail: format!(
                        "session `@{clean}` is offline or detached; use resume command instead"
                    ),
                    resume_cmd,
                    os_window_hint: None,
                }));
            }

            if let Some(exp_gen) = expected_attachment_gen
                && att_gen != Some(exp_gen)
            {
                return Ok(Err(RpcResult::MemberFocused {
                    member_name: mname,
                    host_kind: att.host_kind,
                    outcome: "stale_member_identity".to_string(),
                    detail: format!(
                        "refused focus: member `@{clean}` changed attachment generation since snapshot; refresh roster"
                    ),
                    resume_cmd,
                    os_window_hint: None,
                }));
            }

            if let (Some(hi), Some(hs)) = (
                att.host_instance.as_deref(),
                att.host_surface.as_deref(),
            ) && let Some((owner_conv_id, owner_name)) = self
                .store
                .find_conflicting_surface_owner(&att.host_kind, hi, hs, &att.conversation_id)
                .map_err(store_to_rpc_err)?
            {
                let owner_label = owner_name.map_or(owner_conv_id, |n| format!("@{n}"));
                return Ok(Err(RpcResult::MemberFocused {
                    member_name: mname,
                    host_kind: att.host_kind,
                    outcome: "stale_surface_reused".to_string(),
                    detail: format!(
                        "refused focus: surface `{hs}` is now owned by different session {owner_label}; use resume command instead"
                    ),
                    resume_cmd,
                    os_window_hint: None,
                }));
            }

            if att.root_pid > 0 {
                if !self.probe.is_pid_alive(att.root_pid) {
                    return Ok(Err(RpcResult::MemberFocused {
                        member_name: mname,
                        host_kind: att.host_kind,
                        outcome: "session_offline".to_string(),
                        detail: format!(
                            "session `@{clean}` root PID {} is no longer alive",
                            att.root_pid
                        ),
                        resume_cmd,
                        os_window_hint: None,
                    }));
                }
                if let (Some(recorded_start), Some(live_start)) = (
                    att.root_pid_start_time,
                    self.probe.pid_start_time(att.root_pid),
                ) && (live_start - recorded_start).abs() > 2
                {
                    return Ok(Err(RpcResult::MemberFocused {
                        member_name: mname,
                        host_kind: att.host_kind,
                        outcome: "session_offline".to_string(),
                        detail: format!(
                            "session `@{clean}` root PID {} was reused by a newer process",
                            att.root_pid
                        ),
                        resume_cmd,
                        os_window_hint: None,
                    }));
                }
            }

            Ok(Ok((att, att_gen.unwrap_or(0))))
        };

        // Phase 1..3 bounded retry loop (`Astra H5`):
        // - Re-acquire the canonical surface mutex matching the authoritative attachment whenever
        //   host enrichment or same-root refresh moves the surface between peek and lock!
        // - Guarantee the mutex held across `host.focus_validated` ALWAYS matches `re_att`'s
        //   canonical surface key (`ADR-0012` §8.1, `B9`, `M10`).
        let max_focus_lock_attempts = 4usize;
        for attempt in 0..max_focus_lock_attempts {
            // Phase 1: Acquire the surface lock matching the authoritative attachment.
            let (target_surface_key, att, initial_gen) = {
                let (att_peek, _) = match verify_member_ownership()? {
                    Ok(pair) => pair,
                    Err(refused) => return Ok(refused),
                };
                let mut locked_key = SurfaceLockTable::canonical_key(
                    Some(att_peek.host_kind.as_str()),
                    att_peek.host_instance.as_deref(),
                    att_peek.host_surface.as_deref(),
                    &att_peek.conversation_id,
                );
                let mut converged = None;
                for _ in 0..max_focus_lock_attempts {
                    let mutexes = self
                        .surface_locks
                        .sorted_mutexes(std::slice::from_ref(&locked_key));
                    let _surface_guards: Vec<_> = mutexes
                        .iter()
                        .map(|m| m.lock().unwrap_or_else(std::sync::PoisonError::into_inner))
                        .collect();
                    let (cur_att, cur_gen) = match verify_member_ownership()? {
                        Ok(pair) => pair,
                        Err(refused) => return Ok(refused),
                    };
                    let actual_key = SurfaceLockTable::canonical_key(
                        Some(cur_att.host_kind.as_str()),
                        cur_att.host_instance.as_deref(),
                        cur_att.host_surface.as_deref(),
                        &cur_att.conversation_id,
                    );
                    if actual_key == locked_key {
                        converged = Some((locked_key, cur_att, cur_gen));
                        break;
                    }
                    locked_key = actual_key;
                }
                let Some(triple) = converged else {
                    return Ok(RpcResult::MemberFocused {
                        member_name: clean.to_string(),
                        host_kind: att_peek.host_kind,
                        outcome: "stale_member_identity".to_string(),
                        detail:
                            "refused focus: member surface kept changing while acquiring surface lock"
                                .to_string(),
                        resume_cmd: att_peek.resume_cmd,
                        os_window_hint: None,
                    });
                };
                triple
            };
            let member_name = att.member_name.clone().unwrap_or_else(|| clean.to_string());
            let effective_resume = att.resume_cmd.clone();

            // Phase 2: Validate host surface liveness outside locks.
            let surface = host_surface_from_attachment(&att);
            let host = host_for_kind_with_runner(surface.host_kind, Arc::clone(&self.host_runner));
            let live_surface = match host.validate(&surface) {
                Ok(SurfaceValidity::Live(s)) => *s,
                Ok(SurfaceValidity::Stale { reason }) => {
                    return Ok(RpcResult::MemberFocused {
                        member_name,
                        host_kind: surface.host_kind.as_str().to_string(),
                        outcome: "stale_surface".to_string(),
                        detail: reason,
                        resume_cmd: effective_resume,
                        os_window_hint: None,
                    });
                }
                Ok(SurfaceValidity::HostUnavailable { reason }) => {
                    return Ok(RpcResult::MemberFocused {
                        member_name,
                        host_kind: surface.host_kind.as_str().to_string(),
                        outcome: "host_unavailable".to_string(),
                        detail: reason,
                        resume_cmd: effective_resume,
                        os_window_hint: None,
                    });
                }
                Err(err) => {
                    return Ok(RpcResult::MemberFocused {
                        member_name,
                        host_kind: surface.host_kind.as_str().to_string(),
                        outcome: "failed".to_string(),
                        detail: err.to_string(),
                        resume_cmd: effective_resume,
                        os_window_hint: None,
                    });
                }
            };

            // Phase 3: Re-acquire canonical per-surface lock -> `barrier`, re-verify identity,
            // gen, AND canonical surface key match the held lock before calling `host.focus_validated`.
            let phase3_mutexes = self
                .surface_locks
                .sorted_mutexes(std::slice::from_ref(&target_surface_key));
            let _surface_guards: Vec<_> = phase3_mutexes
                .iter()
                .map(|m| m.lock().unwrap_or_else(std::sync::PoisonError::into_inner))
                .collect();
            let _focus_permit = self.barrier.acquire(&att.conversation_id);
            match verify_member_ownership()? {
                Ok((re_att, re_gen)) => {
                    let re_key = SurfaceLockTable::canonical_key(
                        Some(re_att.host_kind.as_str()),
                        re_att.host_instance.as_deref(),
                        re_att.host_surface.as_deref(),
                        &re_att.conversation_id,
                    );
                    if re_att.conversation_id != att.conversation_id
                        || re_att.membership_epoch != att.membership_epoch
                        || re_gen != initial_gen
                        || re_att.host_kind != att.host_kind
                        || re_att.host_instance != att.host_instance
                        || re_att.host_surface != att.host_surface
                        || re_key != target_surface_key
                    {
                        if attempt + 1 < max_focus_lock_attempts {
                            continue;
                        }
                        return Ok(RpcResult::MemberFocused {
                            member_name,
                            host_kind: live_surface.host_kind.as_str().to_string(),
                            outcome: "stale_member_identity".to_string(),
                            detail: "refused focus: member attachment changed during validation"
                                .to_string(),
                            resume_cmd: effective_resume,
                            os_window_hint: None,
                        });
                    }
                }
                Err(refused) => return Ok(refused),
            }

            let (outcome_label, detail, resume_cmd, allow_window_raise, selected_client_pid) =
                match host.focus_validated(&live_surface) {
                    Ok(FocusOutcome::Focused) => (
                        "focused".to_string(),
                        format!(
                            "focused {} surface {}",
                            live_surface.host_kind, live_surface.surface_id
                        ),
                        effective_resume,
                        true,
                        None,
                    ),
                    Ok(FocusOutcome::SelectedWindowNotRaised { detail, client_pid }) => (
                        "selected_window_not_raised".to_string(),
                        detail,
                        effective_resume,
                        true,
                        client_pid,
                    ),
                    Ok(FocusOutcome::UnsupportedWithHint {
                        location_summary,
                        resume_cmd,
                    }) => (
                        "unsupported_with_hint".to_string(),
                        location_summary,
                        resume_cmd.or(effective_resume),
                        true,
                        None,
                    ),
                    Ok(FocusOutcome::StaleSurface { reason, resume_cmd }) => (
                        "stale_surface".to_string(),
                        reason,
                        resume_cmd.or(effective_resume),
                        false,
                        None,
                    ),
                    Err(err) => (
                        "failed".to_string(),
                        err.to_string(),
                        effective_resume,
                        false,
                        None,
                    ),
                };
            let os_window_hint = if allow_window_raise {
                Self::build_focused_window_hint(
                    &live_surface,
                    att.root_pid,
                    host.as_ref(),
                    selected_client_pid,
                )
            } else {
                None
            };
            return Ok(RpcResult::MemberFocused {
                member_name,
                host_kind: live_surface.host_kind.as_str().to_string(),
                outcome: outcome_label,
                detail,
                resume_cmd,
                os_window_hint,
            });
        }
        unreachable!("MAX_FOCUS_LOCK_ATTEMPTS >= 1 always returns")
    }

    fn handle_probe_restarts(&self, principal: &Principal) -> Result<RpcResult, RpcError> {
        if !principal.is_outside_operator() {
            return Err(RpcError::new(
                ErrorCode::NotOperatorTerminal,
                "probing restart state requires a verified outside operator terminal",
            ));
        }
        let summary = self.restart_engine.probe_now(self);
        Ok(RpcResult::RestartsProbed {
            boot_id: summary.boot_id,
            restart_cause: summary.restart_cause,
            welcome_back_sent: 0,
            unplanned_notices_sent: 0,
            operator_summaries_sent: summary.operator_summaries_sent,
        })
    }

    // -----------------------------------------------------------------------
    // M4-02 / M4-03 / M4-04 / M4-05 Handlers
    // -----------------------------------------------------------------------

    #[allow(clippy::too_many_lines)]
    fn handle_send_alert(
        &self,
        principal: &Principal,
        op_id: Option<&str>,
        method: &RpcMethod,
        message: &str,
        urgent: bool,
        now: i64,
    ) -> Result<RpcResult, RpcError> {
        let (sender_conv_id, sender_epoch, sender_name, is_operator) = match principal {
            Principal::Operator { .. } => (None, None, "operator".to_string(), true),
            Principal::JoinedRoot {
                conversation_id,
                epoch,
                member_name,
                ..
            } => (
                Some(conversation_id.clone()),
                Some(*epoch),
                member_name.clone(),
                false,
            ),
            Principal::UnjoinedRoot { .. } => {
                return Err(RpcError::new(
                    ErrorCode::NotJoined,
                    "unjoined session cannot send alerts (join the yard first)",
                ));
            }
            Principal::Hook { .. } => {
                return Err(RpcError::new(
                    ErrorCode::Forbidden,
                    "lifecycle hooks cannot send alerts",
                ));
            }
        };

        let digest = canonical_request_digest(method)
            .map_err(|e| RpcError::new(ErrorCode::Internal, e.to_string()))?;
        if let Some(oid) = op_id
            && let Some((stored_digest, cached)) = self
                .store
                .lookup_idempotency_op::<RpcResult>(&principal.idempotency_key(), oid, now)
                .map_err(store_to_rpc_err)?
        {
            if stored_digest != digest {
                return Err(RpcError::new(
                    ErrorCode::IdempotencyConflict,
                    format!("idempotency conflict for op_id `{oid}`"),
                ));
            }
            return Ok(cached);
        }

        let ac = self.store.get_alert_config(now).map_err(store_to_rpc_err)?;
        let tz_off = ac
            .quiet_hours_tz_offset_mins
            .unwrap_or_else(|| local_tz_offset_mins(now));
        let quiet_hours_active = ac
            .quiet_hours_spec
            .as_deref()
            .and_then(|s| QuietHoursSpec::parse(s).ok())
            .is_some_and(|qh| qh.is_active_at(now, tz_off));

        let clean_body = sanitize_single_line_bounded(message, 400);
        if clean_body.is_empty() {
            return Err(RpcError::new(
                ErrorCode::BadRequest,
                "alert message cannot be empty",
            ));
        }

        // Atomically evaluate ACL/mute/coalesce/urgent-cap, persist the `alerts` row, AND commit
        // `idempotency_ops` in ONE SQLite `IMMEDIATE` transaction so the RPC returns in <5 ms
        // (well inside the 120 ms Codex hook ceiling) with zero idempotency gap (`H6`)!
        let mut planned_for_dispatch: Option<callyard_store::AlertPlanOutcome> = None;
        let idemp_outcome = self
            .store
            .execute_idempotent(
                &principal.idempotency_key(),
                op_id,
                &digest,
                now,
                DEFAULT_IDEMPOTENCY_TTL_SECS,
                |tx| {
                    let plan = Store::plan_and_record_alert_tx(
                        tx,
                        &PlanAlertParams {
                            sender_conv_id: sender_conv_id.clone(),
                            sender_epoch,
                            sender_name: sender_name.clone(),
                            is_operator,
                            urgent,
                            message: clean_body.clone(),
                            quiet_hours_active,
                            now,
                        },
                    )?;
                    let (route_taken, queued) = if plan.should_deliver {
                        ("queued".to_string(), true)
                    } else if plan.coalesced {
                        ("coalesced".to_string(), false)
                    } else {
                        ("suppressed".to_string(), false)
                    };
                    let res = RpcResult::AlertDispatched {
                        alert_id: plan.alert_id.clone(),
                        urgency: if urgent {
                            "urgent".to_string()
                        } else {
                            "normal".to_string()
                        },
                        route_taken,
                        delivered: false,
                        queued,
                        coalesced: plan.coalesced,
                        coalesced_count: plan.coalesced_count,
                        suppressed_reason: plan.suppressed_reason.clone(),
                        quiet_hours_silenced: plan.quiet_hours_silenced,
                    };
                    planned_for_dispatch = Some(plan);
                    Ok(res)
                },
            )
            .map_err(store_to_rpc_err)?;

        let executed = idemp_outcome.is_executed();
        let result = idemp_outcome.into_inner();

        if executed && let Some(plan) = planned_for_dispatch {
            // `alert_sent` / `alert_coalesced` / `alert_suppressed` was already committed inside
            // `plan_and_record_alert_tx` (`H5`); drain committed events FIRST so `alert_sent`
            // strictly precedes any `alert_delivery_completed`, then wake the alert dispatcher!
            self.drain_committed_events();
            if plan.should_deliver {
                self.alert_pool.notify(self.alert_dispatcher_ctx());
            }
        }

        Ok(result)
    }

    #[allow(clippy::too_many_lines)]
    fn handle_focus_alert(&self, alert_id: &str) -> Result<RpcResult, RpcError> {
        let alert = self
            .store
            .get_alert_by_id(alert_id.trim())
            .map_err(store_to_rpc_err)?
            .ok_or_else(|| {
                RpcError::new(ErrorCode::NotFound, format!("alert `{alert_id}` not found"))
            })?;

        let fallback_resume = alert.target_resume_cmd.clone();
        let default_host_kind = alert
            .target_host_kind
            .clone()
            .unwrap_or_else(|| "plain".to_string());
        let Some(ref sender_conv_id) = alert.sender_conv_id else {
            return Ok(RpcResult::AlertFocused {
                alert_id: alert.alert_id,
                member_name: alert.sender_name,
                host_kind: default_host_kind,
                outcome: "no_target_session".to_string(),
                detail: "alert was sent by operator without a target session surface".to_string(),
                resume_cmd: fallback_resume,
                os_window_hint: None,
            });
        };

        let verify_current_ownership =
            || -> Result<Result<callyard_store::HostAttachmentRecord, RpcResult>, RpcError> {
                // Check #1 (`Codex #9`, `H7`): Refuse focus immediately if ANY different active
                // session now claims the alert's recorded surface — NEVER focus the wrong session!
                if let (Some(hk), Some(hi), Some(hs)) = (
                    alert.target_host_kind.as_deref(),
                    alert.target_host_instance.as_deref(),
                    alert.target_host_surface.as_deref(),
                ) && let Some((owner_conv_id, owner_name)) = self
                    .store
                    .find_conflicting_surface_owner(hk, hi, hs, sender_conv_id)
                    .map_err(store_to_rpc_err)?
                {
                    let owner_label = owner_name.map_or(owner_conv_id, |n| format!("@{n}"));
                    return Ok(Err(RpcResult::AlertFocused {
                        alert_id: alert.alert_id.clone(),
                        member_name: alert.sender_name.clone(),
                        host_kind: hk.to_string(),
                        outcome: "stale_surface_reused".to_string(),
                        detail: format!(
                            "refused focus: surface `{hs}` on {hk} is now owned by different session {owner_label}; use resume command instead"
                        ),
                        resume_cmd: fallback_resume.clone(),
                        os_window_hint: None,
                    }));
                }

                // Check #2: Target conversation must still have an active, live attachment!
                let Some(att) = self
                    .store
                    .get_active_host_attachment_for_conv(sender_conv_id)
                    .map_err(store_to_rpc_err)?
                else {
                    let detail = format!(
                        "session `@{}` is offline or gone; cannot focus stale surface",
                        alert.sender_name
                    );
                    return Ok(Err(RpcResult::AlertFocused {
                        alert_id: alert.alert_id.clone(),
                        member_name: alert.sender_name.clone(),
                        host_kind: default_host_kind.clone(),
                        outcome: "session_offline".to_string(),
                        detail,
                        resume_cmd: fallback_resume.clone(),
                        os_window_hint: None,
                    }));
                };

                let effective_resume = att.resume_cmd.clone().or_else(|| fallback_resume.clone());

                // Verify live root PID + non-reused start time before trusting the attachment.
                if att.root_pid > 0 {
                    if !self.probe.is_pid_alive(att.root_pid) {
                        let detail = format!(
                            "session `@{}` root PID {} is no longer alive",
                            alert.sender_name, att.root_pid
                        );
                        return Ok(Err(RpcResult::AlertFocused {
                            alert_id: alert.alert_id.clone(),
                            member_name: alert.sender_name.clone(),
                            host_kind: att.host_kind,
                            outcome: "session_offline".to_string(),
                            detail,
                            resume_cmd: effective_resume,
                            os_window_hint: None,
                        }));
                    }
                    if let (Some(recorded_start), Some(live_start)) = (
                        att.root_pid_start_time,
                        self.probe.pid_start_time(att.root_pid),
                    ) && (live_start - recorded_start).abs() > 2
                    {
                        let detail = format!(
                            "session `@{}` root PID {} was reused by a newer process",
                            alert.sender_name, att.root_pid
                        );
                        return Ok(Err(RpcResult::AlertFocused {
                            alert_id: alert.alert_id.clone(),
                            member_name: alert.sender_name.clone(),
                            host_kind: att.host_kind,
                            outcome: "session_offline".to_string(),
                            detail,
                            resume_cmd: effective_resume,
                            os_window_hint: None,
                        }));
                    }
                }

                // Verify attachment identity and surface match the alert snapshot (reject stale clicks
                // pointing at a superseded attachment or drifted surface).
                if alert
                    .target_attachment_id
                    .as_deref()
                    .is_some_and(|aid| aid != att.attachment_id)
                    || alert
                        .target_host_surface
                        .as_deref()
                        .is_some_and(|hs| att.host_surface.as_deref() != Some(hs))
                {
                    return Ok(Err(RpcResult::AlertFocused {
                        alert_id: alert.alert_id.clone(),
                        member_name: alert.sender_name.clone(),
                        host_kind: att.host_kind,
                        outcome: "stale_surface".to_string(),
                        detail: "alert references a superseded attachment or moved surface"
                            .to_string(),
                        resume_cmd: effective_resume,
                        os_window_hint: None,
                    }));
                }

                Ok(Ok(att))
            };

        // Phase 1: Fast pre-check under canonical per-surface lock -> `barrier` (converging on
        // the attachment's live surface key when the alert lacked an explicit surface, `Astra H5`).
        let (alert_surface_key, att) = {
            let mut locked_key = SurfaceLockTable::canonical_key(
                alert.target_host_kind.as_deref(),
                alert.target_host_instance.as_deref(),
                alert.target_host_surface.as_deref(),
                sender_conv_id,
            );
            let mut converged = None;
            for _ in 0..4usize {
                let mutexes = self
                    .surface_locks
                    .sorted_mutexes(std::slice::from_ref(&locked_key));
                let _surface_guards: Vec<_> = mutexes
                    .iter()
                    .map(|m| m.lock().unwrap_or_else(std::sync::PoisonError::into_inner))
                    .collect();
                let _focus_permit = self.barrier.acquire(sender_conv_id);
                let cur_att = match verify_current_ownership()? {
                    Ok(att) => att,
                    Err(refused) => return Ok(refused),
                };
                let actual_key = SurfaceLockTable::canonical_key(
                    Some(cur_att.host_kind.as_str()),
                    cur_att.host_instance.as_deref(),
                    cur_att.host_surface.as_deref(),
                    &cur_att.conversation_id,
                );
                if actual_key == locked_key {
                    converged = Some((locked_key, cur_att));
                    break;
                }
                locked_key = actual_key;
            }
            let Some(pair) = converged else {
                return Ok(RpcResult::AlertFocused {
                    alert_id: alert.alert_id,
                    member_name: alert.sender_name,
                    host_kind: default_host_kind,
                    outcome: "stale_surface".to_string(),
                    detail: "refused focus: alert surface changed while acquiring lock".to_string(),
                    resume_cmd: fallback_resume,
                    os_window_hint: None,
                });
            };
            pair
        };
        let effective_resume = att.resume_cmd.clone().or(fallback_resume.clone());

        // Phase 2: Re-validate surface liveness via `TerminalHost::validate`!
        let surface = host_surface_from_attachment(&att);
        let host = host_for_kind_with_runner(surface.host_kind, Arc::clone(&self.host_runner));
        let live_surface = match host.validate(&surface) {
            Ok(SurfaceValidity::Live(s)) => *s,
            Ok(SurfaceValidity::Stale { reason }) => {
                return Ok(RpcResult::AlertFocused {
                    alert_id: alert.alert_id,
                    member_name: alert.sender_name,
                    host_kind: surface.host_kind.as_str().to_string(),
                    outcome: "stale_surface".to_string(),
                    detail: reason,
                    resume_cmd: effective_resume,
                    os_window_hint: None,
                });
            }
            Ok(SurfaceValidity::HostUnavailable { reason }) => {
                return Ok(RpcResult::AlertFocused {
                    alert_id: alert.alert_id,
                    member_name: alert.sender_name,
                    host_kind: surface.host_kind.as_str().to_string(),
                    outcome: "host_unavailable".to_string(),
                    detail: reason,
                    resume_cmd: effective_resume,
                    os_window_hint: None,
                });
            }
            Err(err) => {
                return Ok(RpcResult::AlertFocused {
                    alert_id: alert.alert_id,
                    member_name: alert.sender_name,
                    host_kind: surface.host_kind.as_str().to_string(),
                    outcome: "failed".to_string(),
                    detail: err.to_string(),
                    resume_cmd: effective_resume,
                    os_window_hint: None,
                });
            }
        };

        // Phase 3 (`H7`, `M10`): Re-acquire per-surface lock -> `barrier`, re-verify ownership &
        // PID liveness immediately after `host.validate(...)`, AND hold ONLY this surface's lock
        // through `host.focus_validated(&live_surface)` so unrelated registrations are never stalled!
        let phase3_mutexes = self
            .surface_locks
            .sorted_mutexes(std::slice::from_ref(&alert_surface_key));
        let _surface_guards: Vec<_> = phase3_mutexes
            .iter()
            .map(|m| m.lock().unwrap_or_else(std::sync::PoisonError::into_inner))
            .collect();
        let _focus_permit = self.barrier.acquire(sender_conv_id);
        match verify_current_ownership()? {
            Ok(re_att) => {
                let re_key = SurfaceLockTable::canonical_key(
                    Some(re_att.host_kind.as_str()),
                    re_att.host_instance.as_deref(),
                    re_att.host_surface.as_deref(),
                    &re_att.conversation_id,
                );
                if re_key != alert_surface_key
                    || re_att.attachment_id != att.attachment_id
                    || re_att.host_kind != att.host_kind
                    || re_att.host_instance != att.host_instance
                    || re_att.host_surface != att.host_surface
                {
                    return Ok(RpcResult::AlertFocused {
                        alert_id: alert.alert_id,
                        member_name: alert.sender_name,
                        host_kind: live_surface.host_kind.as_str().to_string(),
                        outcome: "stale_surface".to_string(),
                        detail: "refused focus: alert surface changed during validation"
                            .to_string(),
                        resume_cmd: effective_resume,
                        os_window_hint: None,
                    });
                }
            }
            Err(refused) => return Ok(refused),
        }

        let (outcome, detail, resume_cmd, allow_window_raise, selected_client_pid) =
            match host.focus_validated(&live_surface) {
                Ok(FocusOutcome::Focused) => (
                    "focused".to_string(),
                    format!(
                        "focused {} surface {}",
                        live_surface.host_kind, live_surface.surface_id
                    ),
                    effective_resume,
                    true,
                    None,
                ),
                Ok(FocusOutcome::SelectedWindowNotRaised { detail, client_pid }) => (
                    "selected_window_not_raised".to_string(),
                    detail,
                    effective_resume,
                    true,
                    client_pid,
                ),
                Ok(FocusOutcome::UnsupportedWithHint {
                    location_summary,
                    resume_cmd,
                }) => (
                    "unsupported_with_hint".to_string(),
                    location_summary,
                    resume_cmd.or(effective_resume),
                    true,
                    None,
                ),
                Ok(FocusOutcome::StaleSurface { reason, resume_cmd }) => (
                    "stale_surface".to_string(),
                    reason,
                    resume_cmd.or(effective_resume),
                    false,
                    None,
                ),
                Err(err) => (
                    "failed".to_string(),
                    err.to_string(),
                    effective_resume,
                    false,
                    None,
                ),
            };
        let os_window_hint = if allow_window_raise {
            Self::build_focused_window_hint(
                &live_surface,
                att.root_pid,
                host.as_ref(),
                selected_client_pid,
            )
        } else {
            None
        };

        Ok(RpcResult::AlertFocused {
            alert_id: alert.alert_id,
            member_name: alert.sender_name,
            host_kind: live_surface.host_kind.as_str().to_string(),
            outcome,
            detail,
            resume_cmd,
            os_window_hint,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_set_mute(
        &self,
        principal: &Principal,
        op_id: Option<&str>,
        method: &RpcMethod,
        muted: Option<bool>,
        duration_secs: Option<u64>,
        confirmation_id: Option<&str>,
        now: i64,
    ) -> Result<RpcResult, RpcError> {
        let Some(target_muted) = muted else {
            if matches!(principal, Principal::Hook { .. }) {
                return Err(RpcError::new(
                    ErrorCode::Forbidden,
                    "lifecycle hooks cannot inspect alert mute status",
                ));
            }
            let ac = self.store.get_alert_config(now).map_err(store_to_rpc_err)?;
            return Ok(RpcResult::MuteStatus {
                muted: ac.muted,
                muted_until: ac.muted_until,
            });
        };

        let digest = canonical_request_digest(method)
            .map_err(|e| RpcError::new(ErrorCode::Internal, e.to_string()))?;
        if let Some(oid) = op_id
            && let Some((stored_digest, cached)) = self
                .store
                .lookup_idempotency_op::<RpcResult>(&principal.idempotency_key(), oid, now)
                .map_err(store_to_rpc_err)?
        {
            if stored_digest != digest {
                return Err(RpcError::new(
                    ErrorCode::IdempotencyConflict,
                    format!("idempotency conflict for op_id `{oid}`"),
                ));
            }
            return Ok(cached);
        }

        let g = self
            .guardrails
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let pending = self.prepare_control_with_confirmation_locked(
            &g,
            principal,
            ActionClass::YardControl,
            "set_mute",
            &serde_json::json!({ "muted": target_muted, "duration_secs": duration_secs }),
            &if target_muted {
                "mute human alerts".to_string()
            } else {
                "unmute human alerts".to_string()
            },
            confirmation_id,
            now,
        )?;
        let outcome = self
            .store
            .execute_idempotent(
                &principal.idempotency_key(),
                op_id,
                &digest,
                now,
                DEFAULT_IDEMPOTENCY_TTL_SECS,
                |tx| {
                    if let Some((ref cid, ref ak, ref sha)) = pending {
                        Store::consume_confirmation_tx(tx, cid, ak, sha, now)?;
                    }
                    let (effective_muted, until) =
                        Store::set_alerts_muted_tx(tx, target_muted, duration_secs, now)?;
                    Ok(RpcResult::MuteStatus {
                        muted: effective_muted,
                        muted_until: until,
                    })
                },
            )
            .map_err(store_to_rpc_err)?;
        drop(g);
        let executed = outcome.is_executed();
        let result = outcome.into_inner();
        if executed
            && let RpcResult::MuteStatus {
                muted: effective_muted,
                muted_until: until,
            } = result
        {
            self.emit_event(
                "alerts_mute_changed",
                serde_json::json!({
                    "actor": principal.idempotency_key(),
                    "muted": effective_muted,
                    "muted_until": until,
                }),
                now,
            );
        }
        Ok(result)
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_set_urgent_allowed(
        &self,
        principal: &Principal,
        op_id: Option<&str>,
        method: &RpcMethod,
        member_name: &str,
        allowed: bool,
        confirmation_id: Option<&str>,
        now: i64,
    ) -> Result<RpcResult, RpcError> {
        let clean_name = member_name.trim().trim_start_matches('@');
        if clean_name.is_empty() {
            return Err(RpcError::new(
                ErrorCode::BadRequest,
                "member name cannot be empty",
            ));
        }
        let digest = canonical_request_digest(method)
            .map_err(|e| RpcError::new(ErrorCode::Internal, e.to_string()))?;
        if let Some(oid) = op_id
            && let Some((stored_digest, cached)) = self
                .store
                .lookup_idempotency_op::<RpcResult>(&principal.idempotency_key(), oid, now)
                .map_err(store_to_rpc_err)?
        {
            if stored_digest != digest {
                return Err(RpcError::new(
                    ErrorCode::IdempotencyConflict,
                    format!("idempotency conflict for op_id `{oid}`"),
                ));
            }
            return Ok(cached);
        }

        // Urgent allowlist is a HIGH-IMPACT HOST CONTROL (`ADR-0004`):
        // - Strictly outside operator terminal ONLY (never agent-callable, even in `yolo`!).
        // - Atomically OOB-confirmed in `standard` mode.
        let g = self
            .guardrails
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let pending = self.prepare_control_with_confirmation_locked(
            &g,
            principal,
            ActionClass::HighImpactHostControl,
            "set_urgent_allowed",
            &serde_json::json!({ "member_name": clean_name, "allowed": allowed }),
            &if allowed {
                format!("allow @{clean_name} to send --urgent Focus-breakthrough alerts")
            } else {
                format!("revoke --urgent alert permission from @{clean_name}")
            },
            confirmation_id,
            now,
        )?;
        let outcome = self
            .store
            .execute_idempotent(
                &principal.idempotency_key(),
                op_id,
                &digest,
                now,
                DEFAULT_IDEMPOTENCY_TTL_SECS,
                |tx| {
                    if let Some((ref cid, ref ak, ref sha)) = pending {
                        Store::consume_confirmation_tx(tx, cid, ak, sha, now)?;
                    }
                    let (name, effective) =
                        Store::set_member_urgent_allowed_tx(tx, clean_name, allowed)?;
                    Ok(RpcResult::UrgentAllowedUpdated {
                        member_name: name,
                        urgent_allowed: effective,
                    })
                },
            )
            .map_err(store_to_rpc_err)?;
        drop(g);
        let executed = outcome.is_executed();
        let result = outcome.into_inner();
        if executed {
            self.emit_event(
                "member_urgent_acl_changed",
                serde_json::json!({
                    "member": clean_name,
                    "urgent_allowed": allowed,
                }),
                now,
            );
        }
        Ok(result)
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn handle_set_quiet_hours(
        &self,
        principal: &Principal,
        op_id: Option<&str>,
        method: &RpcMethod,
        spec: Option<&str>,
        clear: bool,
        tz_offset_mins: Option<i32>,
        confirmation_id: Option<&str>,
        now: i64,
    ) -> Result<RpcResult, RpcError> {
        if spec.is_none() && !clear {
            if matches!(principal, Principal::Hook { .. }) {
                return Err(RpcError::new(
                    ErrorCode::Forbidden,
                    "lifecycle hooks cannot inspect quiet hours",
                ));
            }
            let ac = self.store.get_alert_config(now).map_err(store_to_rpc_err)?;
            let tz_off = ac
                .quiet_hours_tz_offset_mins
                .unwrap_or_else(|| local_tz_offset_mins(now));
            let active_now = ac
                .quiet_hours_spec
                .as_deref()
                .and_then(|s| QuietHoursSpec::parse(s).ok())
                .is_some_and(|qh| qh.is_active_at(now, tz_off));
            return Ok(RpcResult::QuietHoursStatus {
                spec: ac.quiet_hours_spec,
                active_now,
                tz_offset_mins: tz_off,
            });
        }

        let canonical_spec = if clear {
            None
        } else if let Some(raw) = spec {
            let parsed =
                QuietHoursSpec::parse(raw).map_err(|e| RpcError::new(ErrorCode::BadRequest, e))?;
            Some(parsed.to_string())
        } else {
            None
        };

        let digest = canonical_request_digest(method)
            .map_err(|e| RpcError::new(ErrorCode::Internal, e.to_string()))?;
        if let Some(oid) = op_id
            && let Some((stored_digest, cached)) = self
                .store
                .lookup_idempotency_op::<RpcResult>(&principal.idempotency_key(), oid, now)
                .map_err(store_to_rpc_err)?
        {
            if stored_digest != digest {
                return Err(RpcError::new(
                    ErrorCode::IdempotencyConflict,
                    format!("idempotency conflict for op_id `{oid}`"),
                ));
            }
            return Ok(cached);
        }

        let g = self
            .guardrails
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let pending = self.prepare_control_with_confirmation_locked(
            &g,
            principal,
            ActionClass::YardControl,
            "set_quiet_hours",
            &serde_json::json!({
                "spec": canonical_spec,
                "clear": clear,
                "tz_offset_mins": tz_offset_mins,
            }),
            &match canonical_spec.as_deref() {
                Some(s) => format!("set quiet hours to `{s}`"),
                None => "disable quiet hours".to_string(),
            },
            confirmation_id,
            now,
        )?;
        let outcome = self
            .store
            .execute_idempotent(
                &principal.idempotency_key(),
                op_id,
                &digest,
                now,
                DEFAULT_IDEMPOTENCY_TTL_SECS,
                |tx| {
                    if let Some((ref cid, ref ak, ref sha)) = pending {
                        Store::consume_confirmation_tx(tx, cid, ak, sha, now)?;
                    }
                    let (stored_spec, stored_tz) =
                        Store::set_quiet_hours_tx(tx, canonical_spec.as_deref(), tz_offset_mins)?;
                    let tz_off = stored_tz.unwrap_or_else(|| local_tz_offset_mins(now));
                    let active_now = stored_spec
                        .as_deref()
                        .and_then(|s| QuietHoursSpec::parse(s).ok())
                        .is_some_and(|qh| qh.is_active_at(now, tz_off));
                    Ok(RpcResult::QuietHoursStatus {
                        spec: stored_spec,
                        active_now,
                        tz_offset_mins: tz_off,
                    })
                },
            )
            .map_err(store_to_rpc_err)?;
        drop(g);
        let executed = outcome.is_executed();
        let result = outcome.into_inner();
        if executed
            && let RpcResult::QuietHoursStatus {
                ref spec,
                active_now,
                ..
            } = result
        {
            self.emit_event(
                "quiet_hours_changed",
                serde_json::json!({
                    "actor": principal.idempotency_key(),
                    "spec": spec,
                    "active_now": active_now,
                }),
                now,
            );
        }
        Ok(result)
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_set_alert_config(
        &self,
        principal: &Principal,
        op_id: Option<&str>,
        method: &RpcMethod,
        urgent_sound: Option<&str>,
        paired_audio_fallback: Option<bool>,
        owed_reminder_secs: Option<u64>,
        now: i64,
    ) -> Result<RpcResult, RpcError> {
        if !principal.is_outside_operator() {
            return Err(RpcError::new(
                ErrorCode::NotOperatorTerminal,
                "modifying alert/reminder settings requires a verified outside operator terminal",
            ));
        }
        if let Some(raw_sound) = urgent_sound {
            if raw_sound.trim().is_empty() {
                return Err(RpcError::new(
                    ErrorCode::BadRequest,
                    "alerts.urgent_sound cannot be empty (use `default`, `none`, a system sound name, or an absolute file path)",
                ));
            }
            let _ = AlertSoundPolicy::parse(raw_sound);
        }
        if let Some(secs) = owed_reminder_secs
            && secs == 0
        {
            return Err(RpcError::new(
                ErrorCode::BadRequest,
                "owed_reminder_secs must be >= 1",
            ));
        }

        let digest = canonical_request_digest(method)
            .map_err(|e| RpcError::new(ErrorCode::Internal, e.to_string()))?;
        let (eff, persisted, yolo_override, _) = self.guardrail_snapshot();
        let idemp_outcome = self
            .store
            .execute_idempotent(
                &principal.idempotency_key(),
                op_id,
                &digest,
                now,
                DEFAULT_IDEMPOTENCY_TTL_SECS,
                |tx| {
                    Store::set_alert_config_tx(
                        tx,
                        urgent_sound,
                        paired_audio_fallback,
                        owed_reminder_secs,
                    )?;
                    let retention_days: u32 = tx
                        .query_row(
                            "SELECT value FROM meta WHERE key = 'retention_days'",
                            [],
                            |r| r.get::<_, String>(0),
                        )
                        .ok()
                        .and_then(|s| s.parse::<u32>().ok())
                        .unwrap_or(callyard_store::DEFAULT_RETENTION_DAYS);
                    let ac = Store::get_alert_config_tx(tx, now)?;
                    let bang_shell_auth = Store::bang_shell_session_auth_tx(tx)?;
                    Ok(RpcResult::Config {
                        guardrails_mode: eff,
                        persisted_guardrails_mode: persisted,
                        process_yolo_override: yolo_override,
                        retention_days,
                        alerts_urgent_sound: Some(ac.urgent_sound),
                        alerts_paired_audio_fallback: Some(ac.paired_audio_fallback),
                        alerts_muted: Some(ac.muted),
                        quiet_hours: ac.quiet_hours_spec,
                        owed_reminder_secs: Some(ac.owed_reminder_secs),
                        auth_bang_shell_session_auth: Some(bang_shell_auth),
                    })
                },
            )
            .map_err(store_to_rpc_err)?;

        if idemp_outcome.is_executed() {
            self.emit_event(
                "alert_config_changed",
                serde_json::json!({
                    "urgent_sound": urgent_sound,
                    "paired_audio_fallback": paired_audio_fallback,
                    "owed_reminder_secs": owed_reminder_secs,
                }),
                now,
            );
        }
        Ok(idemp_outcome.into_inner())
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn handle_set_dnd(
        &self,
        principal: &Principal,
        op_id: Option<&str>,
        method: &RpcMethod,
        for_member: Option<&str>,
        duration_secs: Option<u64>,
        indefinite: bool,
        off: bool,
        confirmation_id: Option<&str>,
        now: i64,
    ) -> Result<RpcResult, RpcError> {
        if off && (indefinite || duration_secs.is_some()) {
            return Err(RpcError::new(
                ErrorCode::BadRequest,
                "`dnd off` cannot be combined with a duration",
            ));
        }
        let target_conv_id = self.resolve_target_member_conv(principal, for_member, "dnd")?;
        let is_read = !off && !indefinite && duration_secs.is_none();
        if is_read {
            let st = self
                .store
                .get_member_dnd(&target_conv_id, true, now)
                .map_err(store_to_rpc_err)?;
            return Ok(RpcResult::DndStatus {
                member_name: st.member_name,
                active: st.active,
                dnd_until: st.dnd_until,
                held_count: st.held_count,
                released_count: st.released_count,
                expired_count: st.expired_count,
                paused_preserved_count: st.paused_preserved_count,
            });
        }

        let digest = canonical_request_digest(method)
            .map_err(|e| RpcError::new(ErrorCode::Internal, e.to_string()))?;
        if let Some(oid) = op_id
            && let Some((stored_digest, cached)) = self
                .store
                .lookup_idempotency_op::<RpcResult>(&principal.idempotency_key(), oid, now)
                .map_err(store_to_rpc_err)?
        {
            if stored_digest != digest {
                return Err(RpcError::new(
                    ErrorCode::IdempotencyConflict,
                    format!("idempotency conflict for op_id `{oid}`"),
                ));
            }
            return Ok(cached);
        }

        // Fast-reject unauthorized callers BEFORE acquiring the per-conversation barrier.
        {
            let g_pre = self
                .guardrails
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let AuthDecision::Denied(err) = authorize_control_action(
                g_pre.effective_mode(),
                ActionClass::OwnSessionControl,
                principal,
                confirmation_id.is_some(),
            ) {
                return Err(err);
            }
        }

        // Strict lock order `barrier -> guardrails -> store` (`ADR-0004`): serializing DND toggle
        // with `DeliveryWorker` guarantees clearing `pause` while `dnd` is active (or toggling
        // `dnd` mid-dispatch) NEVER transiently exposes a held delivery as claimable!
        let dnd_permit = self.barrier.acquire(&target_conv_id);
        let g = self
            .guardrails
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let pending = self.prepare_control_with_confirmation_locked(
            &g,
            principal,
            ActionClass::OwnSessionControl,
            "dnd",
            &serde_json::json!({
                "conversation_id": target_conv_id,
                "off": off,
                "indefinite": indefinite,
                "duration_secs": duration_secs,
            }),
            &if off {
                format!("disable DND for `{target_conv_id}`")
            } else {
                format!("enable DND for `{target_conv_id}`")
            },
            confirmation_id,
            now,
        )?;

        let outcome = self
            .store
            .execute_idempotent(
                &principal.idempotency_key(),
                op_id,
                &digest,
                now,
                DEFAULT_IDEMPOTENCY_TTL_SECS,
                |tx| {
                    if let Some((ref cid, ref ak, ref sha)) = pending {
                        Store::consume_confirmation_tx(tx, cid, ak, sha, now)?;
                    }
                    let dnd = if off {
                        Store::clear_member_dnd_tx(tx, &target_conv_id, true, now)?
                    } else {
                        Store::set_member_dnd_tx(tx, &target_conv_id, true, duration_secs, now)?
                    };
                    Ok(RpcResult::DndStatus {
                        member_name: dnd.member_name,
                        active: dnd.active,
                        dnd_until: dnd.dnd_until,
                        held_count: dnd.held_count,
                        released_count: dnd.released_count,
                        expired_count: dnd.expired_count,
                        paused_preserved_count: dnd.paused_preserved_count,
                    })
                },
            )
            .map_err(store_to_rpc_err)?;

        let executed = outcome.is_executed();
        let result = outcome.into_inner();
        drop(g);
        drop(dnd_permit);
        if executed
            && let RpcResult::DndStatus {
                ref member_name,
                active,
                dnd_until,
                held_count,
                released_count,
                paused_preserved_count,
                ..
            } = result
        {
            self.emit_event(
                "member_dnd_changed",
                serde_json::json!({
                    "actor": principal.idempotency_key(),
                    "member": member_name,
                    "conversation_id": target_conv_id,
                    "active": active,
                    "dnd_until": dnd_until,
                    "held_count": held_count,
                    "released_count": released_count,
                    "paused_preserved_count": paused_preserved_count,
                }),
                now,
            );
        }
        Ok(result)
    }

    fn handle_list_owed(
        &self,
        principal: &Principal,
        include_all: bool,
        now: i64,
    ) -> Result<RpcResult, RpcError> {
        let scope = match principal {
            Principal::Operator { .. } => OwedQueryScope::OperatorAll,
            Principal::JoinedRoot {
                conversation_id,
                epoch,
                ..
            } => OwedQueryScope::MemberSelf {
                conversation_id: conversation_id.clone(),
                epoch: *epoch,
            },
            Principal::UnjoinedRoot { .. } => {
                return Err(RpcError::new(
                    ErrorCode::NotJoined,
                    "unjoined session cannot inspect owed obligations (join the yard first)",
                ));
            }
            Principal::Hook { .. } => {
                return Err(RpcError::new(
                    ErrorCode::Forbidden,
                    "lifecycle hooks cannot inspect owed obligations",
                ));
            }
        };
        let page = self
            .store
            .list_owed_obligations_paged(&scope, include_all, now, MAX_OWED_RESPONSE_BYTES)
            .map_err(store_to_rpc_err)?;
        Ok(RpcResult::OwedList {
            items: page.items,
            total_count: page.total_count,
            truncated: page.truncated,
        })
    }

    #[allow(clippy::too_many_lines)]
    fn handle_watch_snapshot(
        &self,
        principal: &Principal,
        req_op_id: Option<&str>,
        event_limit: usize,
        alert_limit: usize,
        now: i64,
    ) -> Result<RpcResult, RpcError> {
        if !principal.is_watch_operator() {
            return Err(RpcError::new(
                ErrorCode::NotOperatorTerminal,
                "`callyard watch` requires a verified outside operator terminal or enrolled Companion (`ADR-0004`, `ADR-0012`)",
            ));
        }
        let (_, _, yolo_override, _) = self.guardrail_snapshot();
        // Capture all watch state, persisted guardrail mode, AND its `latest_seq` event cursor
        // inside ONE pure read-only SQLite transaction so the guardrail badge and event sequence
        // can NEVER disagree (`M4`, `Add-M3`, `Add-L1`, `I8`).
        let data = self
            .store
            .read_watch_snapshot_data(event_limit, alert_limit, now)
            .map_err(store_to_rpc_err)?;
        let persisted = data.persisted_guardrails_mode;
        let eff = if yolo_override {
            GuardrailMode::Yolo
        } else {
            persisted
        };
        let tz_off = data
            .alert_config
            .quiet_hours_tz_offset_mins
            .unwrap_or_else(|| local_tz_offset_mins(now));
        let quiet_hours_active = data
            .alert_config
            .quiet_hours_spec
            .as_deref()
            .and_then(|s| QuietHoursSpec::parse(s).ok())
            .is_some_and(|qh| qh.is_active_at(now, tz_off));

        let mut snap = WatchSnapshot {
            machine_id: data.machine_id,
            daemon_gen: self.daemon_gen,
            guardrails_mode: eff,
            persisted_guardrails_mode: persisted,
            process_yolo_override: yolo_override,
            paused: data.paused,
            paused_reason: data.pause_reason,
            alerts_muted: data.alert_config.muted,
            alerts_muted_until: data.alert_config.muted_until,
            quiet_hours: data.alert_config.quiet_hours_spec,
            quiet_hours_active,
            urgent_sound: data.alert_config.urgent_sound,
            members: data.members,
            total_members: data.total_members,
            members_truncated: data.members_truncated,
            open_owed: data.open_owed,
            total_open_owed: data.total_open_owed,
            open_owed_truncated: data.open_owed_truncated,
            active_brb: data.active_brb,
            recent_alerts: data.recent_alerts,
            alerts_truncated: data.alerts_truncated,
            recent_events: data.recent_events,
            latest_seq: data.latest_seq,
            groups: data.groups,
            total_groups: data.total_groups,
            groups_truncated: data.groups_truncated,
            pending_confirmations: data.pending_confirmations,
            total_pending_confirmations: data.total_pending_confirmations,
            pending_confirmations_truncated: data.pending_confirmations_truncated,
            operator_mailbox: data.operator_mailbox,
            operator_mailbox_truncated: data.operator_mailbox_truncated,
            unread_operator_replies: data.unread_operator_replies,
            attention_total_count: data.attention_total_count,
            companion_trusted: data.companion_trusted,
        };

        // Measure the EXACT serialized `RpcResponse::WatchSnapshot` frame outside the store lock
        // and trim chunk-wise until strictly `<= 768 KiB` while preserving every authoritative
        // `total_*` and `attention_total_count` counter (`Astra M3`, `Opus Low-8`, `Astra L4`).
        let max_wire_bytes = callyard_store::MAX_WATCH_SNAPSHOT_TOTAL_BYTES;
        let op_id_owned = req_op_id.map(ToString::to_string);
        let measure_snapshot =
            |candidate: &callyard_protocol::WatchSnapshot| -> Result<usize, RpcError> {
                serde_json::to_vec(&RpcResponse::success(
                    op_id_owned.clone(),
                    RpcResult::WatchSnapshot(Box::new(candidate.clone())),
                ))
                .map(|v| v.len())
                .map_err(|e| {
                    RpcError::new(
                        ErrorCode::Internal,
                        format!("failed measuring WatchSnapshot wire size: {e}"),
                    )
                })
            };
        loop {
            let wire_len = measure_snapshot(&snap)?;
            if wire_len <= max_wire_bytes {
                break;
            }
            let aggressive = wire_len.saturating_sub(max_wire_bytes) > 16 * 1024;
            if !snap.recent_events.is_empty() {
                let drop_n = if aggressive {
                    (snap.recent_events.len() / 2).max(1)
                } else {
                    1
                };
                snap.recent_events.drain(0..drop_n);
            } else if !snap.recent_alerts.is_empty() {
                let drop_n = if aggressive {
                    (snap.recent_alerts.len() / 2).max(1)
                } else {
                    1
                };
                snap.recent_alerts
                    .truncate(snap.recent_alerts.len().saturating_sub(drop_n));
                snap.alerts_truncated = true;
            } else if !snap.operator_mailbox.is_empty() {
                let drop_n = if aggressive {
                    (snap.operator_mailbox.len() / 2).max(1)
                } else {
                    1
                };
                snap.operator_mailbox
                    .truncate(snap.operator_mailbox.len().saturating_sub(drop_n));
                snap.operator_mailbox_truncated = true;
            } else if !snap.open_owed.is_empty() {
                let drop_n = if aggressive {
                    (snap.open_owed.len() / 2).max(1)
                } else {
                    1
                };
                snap.open_owed
                    .truncate(snap.open_owed.len().saturating_sub(drop_n));
                snap.open_owed_truncated = true;
            } else if let Some(ref mut brb) = snap.active_brb
                && !brb.members.is_empty()
            {
                let drop_n = if aggressive {
                    (brb.members.len() / 2).max(1)
                } else {
                    1
                };
                brb.members
                    .truncate(brb.members.len().saturating_sub(drop_n));
            } else if !snap.pending_confirmations.is_empty() {
                let drop_n = if aggressive {
                    (snap.pending_confirmations.len() / 2).max(1)
                } else {
                    1
                };
                snap.pending_confirmations
                    .truncate(snap.pending_confirmations.len().saturating_sub(drop_n));
                snap.pending_confirmations_truncated = true;
            } else if !snap.groups.is_empty() {
                let drop_n = if aggressive {
                    (snap.groups.len() / 2).max(1)
                } else {
                    1
                };
                snap.groups
                    .truncate(snap.groups.len().saturating_sub(drop_n));
                snap.groups_truncated = true;
            } else if !snap.members.is_empty() {
                let drop_n = if aggressive {
                    (snap.members.len() / 2).max(1)
                } else {
                    1
                };
                snap.members
                    .truncate(snap.members.len().saturating_sub(drop_n));
                snap.members_truncated = true;
            } else if snap.paused_reason.as_ref().is_some_and(|s| s.len() > 64) {
                snap.paused_reason = snap.paused_reason.map(|s| truncate_utf8_bytes(&s, 64));
            } else if snap.active_brb.is_some() {
                snap.active_brb = None;
            } else {
                return Err(RpcError::new(
                    ErrorCode::Internal,
                    format!(
                        "WatchSnapshot exceeds {max_wire_bytes}-byte budget after exhausting all trimmable fields ({wire_len} bytes)"
                    ),
                ));
            }
        }
        let final_wire_len = measure_snapshot(&snap)?;
        if final_wire_len > max_wire_bytes {
            return Err(RpcError::new(
                ErrorCode::Internal,
                format!(
                    "WatchSnapshot exceeds {max_wire_bytes}-byte budget after trimming ({final_wire_len} bytes)"
                ),
            ));
        }

        Ok(RpcResult::WatchSnapshot(Box::new(snap)))
    }

    fn handle_fire_owed_reminders(
        &self,
        principal: &Principal,
        now: i64,
    ) -> Result<RpcResult, RpcError> {
        if !principal.is_outside_operator() {
            return Err(RpcError::new(
                ErrorCode::NotOperatorTerminal,
                "triggering owed reminders requires a verified outside operator terminal",
            ));
        }
        let fired = self
            .store
            .fire_due_owed_reminders(now)
            .map_err(store_to_rpc_err)?;
        let mut msg_ids = Vec::with_capacity(fired.len());
        for rem in &fired {
            msg_ids.push(rem.reminder_msg_id.clone());
            self.emit_event(
                "owed_reminder_enqueued",
                serde_json::json!({
                    "parent_short_id": rem.parent_short_id,
                    "reminder_short_id": rem.reminder_short_id,
                    "recipient": rem.recipient_name,
                }),
                now,
            );
        }
        Ok(RpcResult::OwedRemindersFired {
            fired_count: fired.len(),
            reminder_msg_ids: msg_ids,
        })
    }

    /// Asynchronously enriches `cmux2`/`rex`/`tmux` host instance, tab/window/pane IDs, and
    /// `os_window_meta_json` from an explicit allowlist of non-executable `host_env_hints`
    /// captured in `SessionStart` (`M1`; runs outside the 150 ms hook budget).
    #[allow(clippy::too_many_lines)]
    fn spawn_async_host_enrichment(
        &self,
        attachment_id: &str,
        expected_location_rev: i64,
        root_pid: u32,
        cwd: &str,
        endpoint_meta: &serde_json::Value,
    ) {
        const ALLOWED_HINT_KEYS: &[&str] = &[
            "CMUX_TUI_TERMINAL_ID",
            "CMUX_SURFACE_ID",
            "CMUX_TUI_SESSION_ID",
            "CMUX_WORKSPACE_ID",
            "CMUX_SOCKET_PATH",
            "CMUX_BUNDLE_ID",
            "REX_BLOCK",
            "REX_SERVER",
            "TMUX",
            "TMUX_PANE",
            "TERM_PROGRAM",
        ];
        let Some(hints_obj) = endpoint_meta
            .get("host_env_hints")
            .and_then(|v| v.as_object())
        else {
            return;
        };
        if hints_obj.is_empty() {
            return;
        }
        let mut env_hints = std::collections::HashMap::new();
        for (k, v) in hints_obj {
            if ALLOWED_HINT_KEYS.contains(&k.as_str())
                && let Some(s) = v.as_str()
            {
                env_hints.insert(k.clone(), s.to_string());
            }
        }
        if env_hints.is_empty() {
            return;
        }
        let resume_cmd = endpoint_meta
            .get("resume_cmd")
            .and_then(|v| v.as_str())
            .map(ToString::to_string);
        let store = Arc::clone(&self.store);
        let runner = Arc::clone(&self.host_runner);
        let clock = Arc::clone(&self.clock);
        let surface_locks = Arc::clone(&self.surface_locks);
        let att_id = attachment_id.to_string();
        let prev_skey = SurfaceLockTable::canonical_key(
            endpoint_meta.get("host_kind").and_then(|v| v.as_str()),
            endpoint_meta.get("host_instance").and_then(|v| v.as_str()),
            endpoint_meta.get("host_surface").and_then(|v| v.as_str()),
            &att_id,
        );
        let cwd_owned = cwd.to_string();
        std::thread::spawn(move || {
            let loc = callyard_hosts::detect_host_surface_with_runner(
                &env_hints,
                root_pid,
                None,
                Some(&cwd_owned),
                resume_cmd.as_deref(),
                runner,
            );
            let mut extra = serde_json::Map::new();
            if let Some(sp) = loc.socket_path {
                extra.insert("host_socket_path".to_string(), serde_json::json!(sp));
            }
            if let Some(ws) = loc.workspace_id {
                extra.insert("host_workspace_id".to_string(), serde_json::json!(ws));
            }
            if let Some(pane) = loc.pane_id {
                extra.insert("host_pane_id".to_string(), serde_json::json!(pane));
            }
            if let Some(tab) = loc.tab_id {
                extra.insert("host_tab_id".to_string(), serde_json::json!(tab));
            }
            if let Some(tty) = loc.tty {
                extra.insert("host_tty".to_string(), serde_json::json!(tty));
            }
            let ow = serde_json::to_value(&loc.os_window).unwrap_or_else(|_| serde_json::json!({}));
            // Re-read current surface & `location_rev` before acquiring surface locks so stale
            // out-of-order enrichment tasks NEVER clobber a newer same-root registration (`H7`)!
            let Ok(Some((cur_kind, cur_inst, cur_surf, cur_rev))) =
                store.get_attachment_surface_and_rev(&att_id)
            else {
                return;
            };
            if cur_rev != expected_location_rev {
                return;
            }
            let cur_skey = SurfaceLockTable::canonical_key(
                Some(cur_kind.as_str()),
                cur_inst.as_deref(),
                cur_surf.as_deref(),
                &att_id,
            );
            let skey = SurfaceLockTable::canonical_key(
                Some(loc.host_kind.as_str()),
                Some(&loc.host_instance),
                Some(&loc.surface_id),
                &att_id,
            );
            let mutexes = surface_locks.sorted_mutexes(&[prev_skey, cur_skey, skey]);
            let _surface_guards: Vec<_> = mutexes
                .iter()
                .map(|m| m.lock().unwrap_or_else(std::sync::PoisonError::into_inner))
                .collect();
            let _ = store.update_attachment_host_surface(
                &att_id,
                loc.host_kind.as_str(),
                &loc.host_instance,
                &loc.surface_id,
                &ow,
                &extra,
                Some(expected_location_rev),
                clock.now_secs(),
            );
        });
    }

    /// Probes the terminal host (`cmux2`/`rex`/`tmux`) shortly after a non-`clear` `SessionEnd`
    /// so graceful `SIGHUP` host quits (where the harness fires `SessionEnd` before the 1s
    /// watchdog ticks) are accurately classified as `host_quit` while normal tab closes stay
    /// quiet (`M3-02`).
    fn spawn_post_session_end_host_quit_check(
        &self,
        host_rec: callyard_store::HostAttachmentRecord,
    ) {
        if !matches!(host_rec.host_kind.as_str(), "cmux2" | "rex" | "tmux") {
            return;
        }
        let Some(host_instance) = host_rec
            .host_instance
            .clone()
            .filter(|s| !s.trim().is_empty())
        else {
            return;
        };
        let Ok(kind) = host_rec
            .host_kind
            .parse::<callyard_hosts::TerminalHostKind>()
        else {
            return;
        };
        let surface = host_surface_from_attachment(&host_rec);
        let store = Arc::clone(&self.store);
        let runner = Arc::clone(&self.host_runner);
        let probe = Arc::clone(&self.probe);
        let clock = Arc::clone(&self.clock);
        let event_hub = Arc::clone(&self.event_hub);
        let event_runner = self.event_runner.clone();
        std::thread::spawn(move || {
            // Fail-closed sibling liveness check (`R2-H1`, `R3-L4`): DB errors or `root_pid == 0`
            // count conservatively as a live sibling so we never falsely detach live peers.
            let has_live_sibling = || -> bool {
                match store.list_active_host_attachments() {
                    Ok(atts) => atts.iter().any(|a| {
                        a.conversation_id != host_rec.conversation_id
                            && a.host_kind == host_rec.host_kind
                            && a.host_instance.as_deref() == Some(host_instance.as_str())
                            && (a.root_pid == 0 || probe.is_pid_alive(a.root_pid))
                    }),
                    Err(_) => true,
                }
            };
            // Bounded retry backoff for slow terminal host teardown after graceful `SIGHUP` (`L6`).
            // Use `continue` (never `return`) when a sibling is still exiting so staggered
            // multi-session host quits are still detected on the 500ms/1000ms retries (`R3-M2`).
            let host = host_for_kind_with_runner(kind, runner);
            for delay_ms in [250u64, 500, 1000] {
                std::thread::sleep(std::time::Duration::from_millis(delay_ms));
                if has_live_sibling() {
                    continue;
                }
                if let Ok(events) =
                    host.probe_lifecycle(&host_instance, std::slice::from_ref(&surface))
                {
                    for ev in events {
                        if let callyard_hosts::HostLifecycleEvent::HostQuit { reason, .. } = ev {
                            // Re-check sibling liveness right before mutating SQLite (`R2-H1`, `R3-M2`).
                            if has_live_sibling() {
                                continue;
                            }
                            let now = clock.now_secs();
                            let _ = store.mark_conversation_pending_restart(
                                &host_rec.conversation_id,
                                callyard_protocol::RestartCause::HostQuit,
                                &format!("{} ({host_instance}): {reason}", host_rec.host_kind),
                                now,
                            );
                            let _ = store.record_host_quit(
                                &host_rec.host_kind,
                                &host_instance,
                                &reason,
                                now,
                            );
                            let _ = event_hub.append_and_publish(
                                &store,
                                "host_quit_detected",
                                serde_json::json!({
                                    "host_kind": host_rec.host_kind,
                                    "host_instance": host_instance,
                                    "reason": reason,
                                    "conversation_id": host_rec.conversation_id,
                                    "via": "session_end_probe",
                                }),
                                now,
                            );
                            let _ = &event_runner;
                            return;
                        }
                    }
                }
            }
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn prepare_control_with_confirmation_locked(
        &self,
        guardrails: &GuardrailState,
        principal: &Principal,
        action: ActionClass,
        action_kind: &str,
        binding_payload: &serde_json::Value,
        summary: &str,
        confirmation_id: Option<&str>,
        now: i64,
    ) -> Result<Option<PendingConsume>, RpcError> {
        let eff_mode = guardrails.effective_mode();
        let payload_json = serde_json::to_string(binding_payload)
            .map_err(|e| RpcError::new(ErrorCode::Internal, e.to_string()))?;
        let binding_sha256 = sha256_hex(format!("{action_kind}:{payload_json}").as_bytes());

        // Check decision without confirmation first to see whether OOB confirmation is required.
        match authorize_control_action(eff_mode, action, principal, false) {
            AuthDecision::Allowed => Ok(None),
            AuthDecision::Denied(err) => Err(err),
            AuthDecision::NeedsOobConfirmation => {
                if let Some(cid) = confirmation_id {
                    Ok(Some((
                        cid.to_string(),
                        action_kind.to_string(),
                        binding_sha256,
                    )))
                } else {
                    let clean_summary = sanitize_single_line_bounded(summary, 200);
                    let banner_truncated = matches!(action_kind, "brb_then" | "event_cmd_add")
                        || summary.len() > 200
                        || clean_summary != summary;
                    let display_json = serde_json::json!({
                        "action_kind": action_kind,
                        "summary": summary,
                        "binding_sha256": binding_sha256,
                        "details": binding_payload,
                        "initiator_surface": principal.surface_name(),
                        "complete": true,
                        "banner_truncated": banner_truncated,
                    });
                    let (prompt, is_new) = self
                        .store
                        .create_or_reuse_pending_confirmation_v5(
                            action_kind,
                            &binding_sha256,
                            &clean_summary,
                            &payload_json,
                            &display_json,
                            principal.surface_name(),
                            now,
                            DEFAULT_CONFIRMATION_TTL_SECS,
                        )
                        .map_err(store_to_rpc_err)?;
                    if is_new {
                        self.drain_committed_events();
                        self.dispatch_confirmation_notice(&prompt, banner_truncated);
                    }
                    Err(RpcError::confirmation_required(prompt))
                }
            }
        }
    }

    fn is_notifier_banner_active(&self, confirmation_id: &str) -> bool {
        self.active_notifier_banners
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(confirmation_id)
    }

    fn clear_notifier_banner_active(&self, confirmation_id: &str) {
        self.active_notifier_banners
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(confirmation_id);
    }

    /// Best-effort asynchronous dispatch of an OOB confirmation prompt to `CallyardNotifier.app`
    /// (bounded to `MAX_INFLIGHT_NOTIFIER_PROMPTS` concurrent prompts so retries can never flood
    /// threads or GUI processes, `M7`). Forces `review_only` (`Review`/`Deny`, no `Approve`)
    /// whenever Companion is enrolled OR the banner summary is truncated (`ADR-0012` §5, `R2-High1`).
    /// Tracks active approve-capable banners so terminal fallback unblocks immediately on
    /// `Unavailable`, `TimedOut`, or inflight-cap drop (`R3-Medium2`).
    fn dispatch_confirmation_notice(
        &self,
        prompt: &callyard_protocol::PendingConfirmationPrompt,
        banner_truncated: bool,
    ) {
        let prev = self.inflight_notifiers.fetch_add(1, Ordering::SeqCst);
        if prev >= MAX_INFLIGHT_NOTIFIER_PROMPTS {
            self.inflight_notifiers.fetch_sub(1, Ordering::SeqCst);
            return;
        }
        let companion_enrolled = self
            .load_enrolled_companion_trust()
            .map_or(true, |(t, _)| t.is_some());
        let review_only = companion_enrolled
            || banner_truncated
            || matches!(
                prompt.action_kind.as_str(),
                "brb_then" | "event_cmd_add" | "telemetry_config_content"
            );
        let notice = ConfirmationNotice {
            confirmation_id: prompt.confirmation_id.clone(),
            action_kind: prompt.action_kind.clone(),
            binding_sha256: prompt.binding_sha256.clone(),
            summary: sanitize_single_line_bounded(&prompt.summary, 200),
            timeout_secs: u64::try_from(
                prompt
                    .expires_at
                    .saturating_sub(self.now_secs())
                    .clamp(5, 300),
            )
            .unwrap_or(60),
            review_only,
        };
        let track_active = !review_only && self.notifier.supports_interactive_confirmation();
        if track_active {
            self.active_notifier_banners
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(prompt.confirmation_id.clone());
        }
        let notifier = Arc::clone(&self.notifier);
        let store = Arc::clone(&self.store);
        let event_hub = Arc::clone(&self.event_hub);
        let event_runner = self.event_runner.clone();
        let clock = Arc::clone(&self.clock);
        let inflight = Arc::clone(&self.inflight_notifiers);
        let active_banners = Arc::clone(&self.active_notifier_banners);
        let cid_for_deny = prompt.confirmation_id.clone();
        std::thread::spawn(move || {
            // Reconcile authoritative confirmation state immediately before spawning any external
            // notifier subprocess so fast concurrent resolutions never occupy a slot (`Astra M6`).
            let still_pending = store
                .get_confirmation_detail(&cid_for_deny)
                .is_ok_and(|d| d.status == "pending");
            let outcome = if still_pending {
                notifier.prompt_confirmation(&notice)
            } else {
                callyard_notify::ConfirmationOutcome::Cancelled
            };
            if track_active {
                active_banners
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&cid_for_deny);
            }
            inflight.fetch_sub(1, Ordering::SeqCst);
            let changed = match outcome {
                callyard_notify::ConfirmationOutcome::Approved {
                    confirmation_id,
                    binding_sha256,
                } => store
                    .decide_confirmation_v5(
                        &confirmation_id,
                        Some(&binding_sha256),
                        ConfirmationDecisionKind::Approve,
                        "notifier_banner",
                        std::process::id(),
                        true,
                        clock.now_secs(),
                    )
                    .is_ok(),
                callyard_notify::ConfirmationOutcome::Denied => store
                    .decide_confirmation_v5(
                        &cid_for_deny,
                        None,
                        ConfirmationDecisionKind::Deny,
                        "notifier_banner",
                        std::process::id(),
                        true,
                        clock.now_secs(),
                    )
                    .is_ok(),
                callyard_notify::ConfirmationOutcome::Cancelled
                | callyard_notify::ConfirmationOutcome::TimedOut
                | callyard_notify::ConfirmationOutcome::Unavailable(_) => false,
            };
            if changed {
                let _ = event_hub.drain_committed_events(&store);
                let _ = &event_runner;
            }
        });
    }

    // -----------------------------------------------------------------------
    // M4.5a Handlers: Companion Trust, Hierarchical Groups, Preview & Confirmations
    // -----------------------------------------------------------------------

    /// Returns `true` iff Companion trust is still actively enrolled at `expected_gen` (`H4`).
    pub fn is_companion_trust_still_valid(&self, expected_gen: u64) -> bool {
        self.load_enrolled_companion_trust()
            .is_ok_and(|(enrolled, gen_num)| enrolled.is_some() && gen_num == expected_gen)
    }

    fn load_enrolled_companion_trust(
        &self,
    ) -> Result<(Option<EnrolledCompanionTrust>, u64), RpcError> {
        let (raw, gen_num) = self
            .store
            .get_companion_trust_raw()
            .map_err(store_to_rpc_err)?;
        let parsed = match raw {
            Some(ref text) => serde_json::from_str::<EnrolledCompanionTrust>(text).ok(),
            None => None,
        };
        Ok((parsed, gen_num))
    }

    fn handle_companion_trust_status(&self, principal: &Principal) -> Result<RpcResult, RpcError> {
        if !principal.is_watch_operator() {
            return Err(RpcError::new(
                ErrorCode::NotOperatorTerminal,
                "inspecting Companion trust requires a verified outside operator or enrolled Companion",
            ));
        }
        let (enrolled_opt, gen_num) = self.load_enrolled_companion_trust()?;
        Ok(RpcResult::CompanionTrust(match enrolled_opt {
            Some(rec) => CompanionTrustView {
                enrolled: true,
                bundle_path: Some(rec.bundle_path),
                signing_id: Some(rec.signing_id),
                cdhash: Some(rec.cdhash),
                signing_policy: Some(rec.signing_policy.as_str().to_string()),
                hardened_runtime: rec.hardened_runtime,
                generation: rec.generation,
                disconnected_streams: 0,
            },
            None => CompanionTrustView {
                enrolled: false,
                bundle_path: None,
                signing_id: None,
                cdhash: None,
                signing_policy: None,
                hardened_runtime: false,
                generation: gen_num,
                disconnected_streams: 0,
            },
        }))
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn handle_companion_trust(
        &self,
        principal: &Principal,
        op_id: Option<&str>,
        method: &RpcMethod,
        bundle_path: Option<&str>,
        revoke: bool,
        confirmation_id: Option<&str>,
        now: i64,
    ) -> Result<RpcResult, RpcError> {
        if !principal.is_outside_operator() {
            return Err(RpcError::new(
                ErrorCode::NotOperatorTerminal,
                "`callyard companion trust` requires a verified outside operator terminal (`ADR-0012` §4)",
            ));
        }

        let digest = canonical_request_digest(method)
            .map_err(|e| RpcError::new(ErrorCode::Internal, e.to_string()))?;
        if let Some(oid) = op_id
            && let Some((stored_digest, cached)) = self
                .store
                .lookup_idempotency_op::<RpcResult>(&principal.idempotency_key(), oid, now)
                .map_err(store_to_rpc_err)?
        {
            if stored_digest != digest {
                return Err(RpcError::new(
                    ErrorCode::IdempotencyConflict,
                    format!("idempotency conflict for op_id `{oid}`"),
                ));
            }
            return Ok(cached);
        }

        if revoke {
            let (_was_present, next_gen) = self
                .store
                .revoke_companion_trust(now)
                .map_err(store_to_rpc_err)?;
            let disconnected = self.event_hub.disconnect_companion_streams();
            self.drain_committed_events();
            let res = RpcResult::CompanionTrust(CompanionTrustView {
                enrolled: false,
                bundle_path: None,
                signing_id: None,
                cdhash: None,
                signing_policy: None,
                hardened_runtime: false,
                generation: next_gen,
                disconnected_streams: disconnected,
            });
            if let Some(oid) = op_id {
                let _ = self.store.execute_idempotent(
                    &principal.idempotency_key(),
                    Some(oid),
                    &digest,
                    now,
                    DEFAULT_IDEMPOTENCY_TTL_SECS,
                    |_| Ok(res.clone()),
                );
            }
            return Ok(res);
        }

        let resolved_path = match bundle_path.filter(|s| !s.trim().is_empty()) {
            Some(p) => PathBuf::from(p),
            None => default_companion_bundle_path()
                .map_err(|e| RpcError::new(ErrorCode::BadRequest, e))?,
        };
        let info = self
            .probe
            .inspect_companion_bundle(&resolved_path)
            .map_err(|e| RpcError::new(ErrorCode::Forbidden, e))?;

        // Companion enrollment is NEVER silent in ANY guardrails mode (`standard`, `relaxed`,
        // OR `yolo` — `ADR-0012` §5, `H6`): always create an explicit binding confirmation showing
        // `(bundle_path, signing_id, full cdhash)` when `confirmation_id` is omitted!
        let binding_payload = serde_json::json!({
            "bundle_path": info.bundle_path.to_string_lossy(),
            "executable_path": info.executable_path.to_string_lossy(),
            "signing_id": info.signing_id,
            "cdhash": info.cdhash,
            "signing_policy": info.signing_policy.as_str(),
            "hardened_runtime": info.hardened_runtime,
            "complete": true,
        });
        let payload_json = serde_json::to_string(&binding_payload)
            .map_err(|e| RpcError::new(ErrorCode::Internal, e.to_string()))?;
        let binding_sha256 = sha256_hex(payload_json.as_bytes());
        let full_summary = format!(
            "trust CallyardCompanion.app bundle={} signing_id={} cdhash={} policy={} hardened={}",
            info.bundle_path.display(),
            info.signing_id,
            info.cdhash,
            info.signing_policy.as_str(),
            info.hardened_runtime
        );
        let pending = if let Some(cid) = confirmation_id {
            Some((
                cid.to_string(),
                "companion_trust".to_string(),
                binding_sha256,
            ))
        } else {
            let display_json = serde_json::json!({
                "action_kind": "companion_trust",
                "summary": full_summary,
                "binding_sha256": binding_sha256,
                "details": binding_payload,
                "initiator_surface": principal.surface_name(),
                "complete": true,
            });
            let (prompt, is_new) = self
                .store
                .create_or_reuse_pending_confirmation_v5(
                    "companion_trust",
                    &binding_sha256,
                    &full_summary,
                    &payload_json,
                    &display_json,
                    principal.surface_name(),
                    now,
                    DEFAULT_CONFIRMATION_TTL_SECS,
                )
                .map_err(store_to_rpc_err)?;
            if is_new {
                self.drain_committed_events();
                self.dispatch_confirmation_notice(&prompt, true);
            }
            return Err(RpcError::confirmation_required(prompt));
        };

        // Re-validate bundle static signature right before persisting to prevent TOCTOU swap (`B2`).
        let recheck = self
            .probe
            .inspect_companion_bundle(&resolved_path)
            .map_err(|e| RpcError::new(ErrorCode::Forbidden, e))?;
        if recheck.cdhash != info.cdhash || recheck.executable_path != info.executable_path {
            return Err(RpcError::new(
                ErrorCode::Forbidden,
                "Companion bundle changed during enrollment verification; retry `callyard companion trust`",
            ));
        }

        let info_for_store = recheck.clone();
        let (_, next_gen) = self
            .store
            .set_companion_trust_with_confirm(
                |gen_num| {
                    let rec = EnrolledCompanionTrust {
                        bundle_path: info_for_store.bundle_path.to_string_lossy().into_owned(),
                        executable_path: info_for_store
                            .executable_path
                            .to_string_lossy()
                            .into_owned(),
                        signing_id: info_for_store.signing_id.clone(),
                        cdhash: info_for_store.cdhash.clone(),
                        signing_policy: info_for_store.signing_policy,
                        hardened_runtime: info_for_store.hardened_runtime,
                        enrolled_at: now,
                        generation: gen_num,
                    };
                    serde_json::to_string(&rec).map_err(StoreError::from)
                },
                pending
                    .as_ref()
                    .map(|(c, a, s)| (c.as_str(), a.as_str(), s.as_str())),
                now,
            )
            .map_err(store_to_rpc_err)?;
        // Cut any prior-generation Companion streams immediately on replacement (`B1`).
        let disconnected = self.event_hub.disconnect_companion_streams();
        self.drain_committed_events();

        let res = RpcResult::CompanionTrust(CompanionTrustView {
            enrolled: true,
            bundle_path: Some(recheck.bundle_path.to_string_lossy().into_owned()),
            signing_id: Some(recheck.signing_id),
            cdhash: Some(recheck.cdhash),
            signing_policy: Some(recheck.signing_policy.as_str().to_string()),
            hardened_runtime: recheck.hardened_runtime,
            generation: next_gen,
            disconnected_streams: disconnected,
        });
        if let Some(oid) = op_id {
            let _ = self.store.execute_idempotent(
                &principal.idempotency_key(),
                Some(oid),
                &digest,
                now,
                DEFAULT_IDEMPOTENCY_TTL_SECS,
                |_| Ok(res.clone()),
            );
        }
        Ok(res)
    }

    fn require_group_write_auth(&self, principal: &Principal) -> Result<(), RpcError> {
        let (eff, _, _, _) = self.guardrail_snapshot();
        match authorize_control_action(eff, ActionClass::YardControl, principal, false) {
            AuthDecision::Allowed => Ok(()),
            AuthDecision::Denied(err) => Err(err),
            AuthDecision::NeedsOobConfirmation => Err(RpcError::new(
                ErrorCode::Forbidden,
                "group mutations require yard-control authorization",
            )),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_create_group(
        &self,
        principal: &Principal,
        op_id: Option<&str>,
        method: &RpcMethod,
        name: &str,
        parent_group_id: Option<&str>,
        description: &str,
        now: i64,
    ) -> Result<RpcResult, RpcError> {
        self.require_group_write_auth(principal)?;
        validate_group_name(name)
            .map_err(|e| RpcError::new(ErrorCode::BadRequest, e.to_string()))?;
        let digest = canonical_request_digest(method)
            .map_err(|e| RpcError::new(ErrorCode::Internal, e.to_string()))?;
        let parent_owned = parent_group_id.map(ToString::to_string);
        let outcome = self
            .store
            .execute_idempotent(
                &principal.idempotency_key(),
                op_id,
                &digest,
                now,
                DEFAULT_IDEMPOTENCY_TTL_SECS,
                |tx| {
                    let resolved_parent = match parent_owned.as_deref() {
                        Some(p) if !p.trim().is_empty() => Some(Store::resolve_group_id_tx(tx, p)?),
                        _ => None,
                    };
                    let grp = Store::create_group_tx(
                        tx,
                        name,
                        resolved_parent.as_deref(),
                        description,
                        now,
                    )?;
                    Ok(RpcResult::Group(grp))
                },
            )
            .map_err(store_to_rpc_err)?;
        if outcome.is_executed() {
            self.drain_committed_events();
        }
        Ok(outcome.into_inner())
    }

    #[allow(clippy::too_many_arguments, clippy::option_option)]
    fn handle_update_group(
        &self,
        principal: &Principal,
        op_id: Option<&str>,
        method: &RpcMethod,
        group_id: &str,
        name: Option<&str>,
        parent_group_id: Option<Option<&str>>,
        description: Option<&str>,
        expected_revision: i64,
        now: i64,
    ) -> Result<RpcResult, RpcError> {
        self.require_group_write_auth(principal)?;
        if let Some(n) = name {
            validate_group_name(n)
                .map_err(|e| RpcError::new(ErrorCode::BadRequest, e.to_string()))?;
        }
        let digest = canonical_request_digest(method)
            .map_err(|e| RpcError::new(ErrorCode::Internal, e.to_string()))?;
        let parent_spec: Option<Option<String>> =
            parent_group_id.map(|opt| opt.map(ToString::to_string));
        let outcome = self
            .store
            .execute_idempotent(
                &principal.idempotency_key(),
                op_id,
                &digest,
                now,
                DEFAULT_IDEMPOTENCY_TTL_SECS,
                |tx| {
                    let gid = Store::resolve_group_id_tx(tx, group_id)?;
                    let resolved_parent: Option<Option<String>> = match parent_spec.as_ref() {
                        None => None,
                        Some(None) => Some(None),
                        Some(Some(p)) if p.trim().is_empty() => Some(None),
                        Some(Some(p)) => Some(Some(Store::resolve_group_id_tx(tx, p)?)),
                    };
                    let grp = Store::update_group_tx(
                        tx,
                        &gid,
                        name,
                        resolved_parent.as_ref().map(|o| o.as_deref()),
                        description,
                        expected_revision,
                        now,
                    )?;
                    Ok(RpcResult::Group(grp))
                },
            )
            .map_err(store_to_rpc_err)?;
        if outcome.is_executed() {
            self.drain_committed_events();
        }
        Ok(outcome.into_inner())
    }

    fn handle_delete_group(
        &self,
        principal: &Principal,
        op_id: Option<&str>,
        method: &RpcMethod,
        group_id: &str,
        expected_revision: i64,
        now: i64,
    ) -> Result<RpcResult, RpcError> {
        self.require_group_write_auth(principal)?;
        let digest = canonical_request_digest(method)
            .map_err(|e| RpcError::new(ErrorCode::Internal, e.to_string()))?;
        let outcome = self
            .store
            .execute_idempotent(
                &principal.idempotency_key(),
                op_id,
                &digest,
                now,
                DEFAULT_IDEMPOTENCY_TTL_SECS,
                |tx| {
                    let gid = Store::resolve_group_id_tx(tx, group_id)?;
                    let (reparented_groups, reparented_members) =
                        Store::delete_group_tx(tx, &gid, expected_revision, now)?;
                    Ok(RpcResult::GroupDeleted {
                        group_id: gid,
                        reparented_groups,
                        reparented_members,
                    })
                },
            )
            .map_err(store_to_rpc_err)?;
        if outcome.is_executed() {
            self.drain_committed_events();
        }
        Ok(outcome.into_inner())
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_set_group_members(
        &self,
        principal: &Principal,
        op_id: Option<&str>,
        method: &RpcMethod,
        group_id: &str,
        conversation_ids: &[String],
        expected_revision: i64,
        expected_members: &[callyard_protocol::ExpectedMemberMove],
        expected_source_group_revisions: &[(String, i64)],
        now: i64,
    ) -> Result<RpcResult, RpcError> {
        self.require_group_write_auth(principal)?;
        let digest = canonical_request_digest(method)
            .map_err(|e| RpcError::new(ErrorCode::Internal, e.to_string()))?;
        let outcome = self
            .store
            .execute_idempotent(
                &principal.idempotency_key(),
                op_id,
                &digest,
                now,
                DEFAULT_IDEMPOTENCY_TTL_SECS,
                |tx| {
                    let gid = Store::resolve_group_id_tx(tx, group_id)?;
                    let grp = Store::set_group_members_tx(
                        tx,
                        &gid,
                        conversation_ids,
                        expected_revision,
                        expected_members,
                        expected_source_group_revisions,
                        now,
                    )?;
                    Ok(RpcResult::Group(grp))
                },
            )
            .map_err(store_to_rpc_err)?;
        if outcome.is_executed() {
            self.drain_committed_events();
        }
        Ok(outcome.into_inner())
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_reorder_groups(
        &self,
        principal: &Principal,
        op_id: Option<&str>,
        method: &RpcMethod,
        group_orders: &[(String, i64)],
        member_orders: &[(String, i64)],
        expected_group_revisions: &[(String, i64)],
        now: i64,
    ) -> Result<RpcResult, RpcError> {
        self.require_group_write_auth(principal)?;
        let digest = canonical_request_digest(method)
            .map_err(|e| RpcError::new(ErrorCode::Internal, e.to_string()))?;
        let outcome = self
            .store
            .execute_idempotent(
                &principal.idempotency_key(),
                op_id,
                &digest,
                now,
                DEFAULT_IDEMPOTENCY_TTL_SECS,
                |tx| {
                    let (updated_groups, updated_members) = Store::reorder_groups_and_members_tx(
                        tx,
                        group_orders,
                        member_orders,
                        expected_group_revisions,
                        now,
                    )?;
                    Ok(RpcResult::GroupsReordered {
                        updated_groups,
                        updated_members,
                    })
                },
            )
            .map_err(store_to_rpc_err)?;
        if outcome.is_executed() {
            self.drain_committed_events();
        }
        Ok(outcome.into_inner())
    }

    fn handle_list_groups(&self, principal: &Principal) -> Result<RpcResult, RpcError> {
        if !principal.is_operator() && !principal.is_joined_root() {
            return Err(RpcError::new(
                ErrorCode::Forbidden,
                "listing groups requires a joined session or verified operator",
            ));
        }
        let snap = self
            .store
            .read_watch_snapshot_data(1, 1, self.now_secs())
            .map_err(store_to_rpc_err)?;
        Ok(RpcResult::GroupsList {
            groups: snap.groups,
            total_count: snap.total_groups,
            truncated: snap.groups_truncated,
        })
    }

    fn handle_preview_reply(
        &self,
        principal: &Principal,
        target_short_id: &str,
        extra_recipients: &[String],
    ) -> Result<RpcResult, RpcError> {
        if !principal.is_operator() {
            return Err(RpcError::new(
                ErrorCode::Forbidden,
                "previewing operator reply recipients requires a verified operator surface",
            ));
        }
        let normalized_id = parse_short_id(target_short_id)
            .map_err(|e| RpcError::new(ErrorCode::BadRequest, e.to_string()))?;
        let parsed_extras: Vec<RecipientTarget> = extra_recipients
            .iter()
            .map(|r| {
                parse_recipient_token(r)
                    .map_err(|e| RpcError::new(ErrorCode::BadRequest, e.to_string()))
            })
            .collect::<Result<_, _>>()?;
        let preview = self
            .store
            .execute_idempotent(
                &principal.idempotency_key(),
                None,
                "",
                self.now_secs(),
                60,
                |tx| Store::preview_operator_reply_tx(tx, &normalized_id, &parsed_extras),
            )
            .map_err(store_to_rpc_err)?
            .into_inner();
        Ok(RpcResult::RecipientPreview(preview))
    }

    fn handle_preview_recipients(
        &self,
        principal: &Principal,
        recipients: &[String],
    ) -> Result<RpcResult, RpcError> {
        let sender_principal = match principal {
            Principal::JoinedRoot {
                conversation_id,
                epoch,
                member_name,
                ..
            } => SenderPrincipal::Member {
                conversation_id: conversation_id.clone(),
                epoch: *epoch,
                name: member_name.clone(),
            },
            Principal::Operator { .. } => SenderPrincipal::Operator,
            Principal::UnjoinedRoot { .. } => {
                return Err(RpcError::new(
                    ErrorCode::NotJoined,
                    "join the yard first before previewing recipients",
                ));
            }
            Principal::Hook { .. } => {
                return Err(RpcError::new(
                    ErrorCode::Forbidden,
                    "lifecycle hooks cannot preview recipients",
                ));
            }
        };
        if recipients.is_empty() {
            return Err(RpcError::new(
                ErrorCode::BadRequest,
                "preview requires at least one `@recipient` or `@group` target",
            ));
        }
        let parsed_targets: Vec<RecipientTarget> = recipients
            .iter()
            .map(|r| {
                parse_recipient_token(r)
                    .map_err(|e| RpcError::new(ErrorCode::BadRequest, e.to_string()))
            })
            .collect::<Result<_, _>>()?;
        let preview = self
            .store
            .execute_idempotent(
                &principal.idempotency_key(),
                None,
                "",
                self.now_secs(),
                1,
                |tx| {
                    let res = resolve_recipients_with_groups_tx(
                        tx,
                        &sender_principal,
                        &parsed_targets,
                        true,
                    )?;
                    let resolved: Vec<ResolvedRecipientSummary> = res
                        .recipients
                        .iter()
                        .map(|(cid, ep, name, st)| ResolvedRecipientSummary {
                            conversation_id: cid.clone(),
                            membership_epoch: *ep,
                            name: name.clone(),
                            status: st.clone(),
                        })
                        .collect();
                    let names: Vec<String> = resolved.iter().map(|r| r.name.clone()).collect();
                    Ok(RecipientPreviewView {
                        total_count: resolved.len(),
                        recipients: names,
                        active_count: res.active_count,
                        offline_count: res.offline_count,
                        is_broadcast: res.is_broadcast,
                        recipient_digest: res.recipient_digest,
                        resolved,
                    })
                },
            )
            .map_err(store_to_rpc_err)?
            .into_inner();
        Ok(RpcResult::RecipientPreview(preview))
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_confirm_decision(
        &self,
        principal: &Principal,
        op_id: Option<&str>,
        method: &RpcMethod,
        peer_pid: u32,
        confirmation_id: &str,
        binding_sha256: &str,
        decision: ConfirmationDecisionKind,
        now: i64,
    ) -> Result<RpcResult, RpcError> {
        if !principal.is_watch_operator() {
            return Err(RpcError::new(
                ErrorCode::NotOperatorTerminal,
                "confirmation decisions require a verified outside operator terminal or enrolled Companion",
            ));
        }
        let digest = canonical_request_digest(method)
            .map_err(|e| RpcError::new(ErrorCode::Internal, e.to_string()))?;
        let companion_enrolled = self.load_enrolled_companion_trust()?.0.is_some();
        let detail_opt = self.store.get_confirmation_detail(confirmation_id).ok();
        let banner_truncated = detail_opt.as_ref().is_none_or(|detail| {
            detail.display_json.as_ref().is_none_or(|v| {
                v.get("banner_truncated")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false)
            }) || matches!(detail.action_kind.as_str(), "brb_then" | "event_cmd_add")
        });
        let is_companion_trust = detail_opt
            .as_ref()
            .is_some_and(|d| d.action_kind == "companion_trust");
        let other_approver_available = companion_enrolled
            || (!banner_truncated
                && self.notifier.supports_interactive_confirmation()
                && self.is_notifier_banner_active(confirmation_id));
        // Outside-terminal same-surface fallback is allowed ONLY when neither Companion nor an
        // actively waiting approve-capable notifier banner is available, OR during the explicit
        // `companion_trust` bootstrap/rotation ceremony (`ADR-0012` §5, `H6`, `R3-Medium2`).
        let allow_same_surface =
            principal.is_outside_operator() && (!other_approver_available || is_companion_trust);
        let surface = principal.surface_name();
        let outcome = self
            .store
            .execute_idempotent(
                &principal.idempotency_key(),
                op_id,
                &digest,
                now,
                DEFAULT_IDEMPOTENCY_TTL_SECS,
                |tx| {
                    let (action_kind, status, approver_surface) = Store::decide_confirmation_v5_tx(
                        tx,
                        confirmation_id,
                        Some(binding_sha256),
                        decision,
                        surface,
                        peer_pid,
                        allow_same_surface,
                        now,
                    )?;
                    Ok(RpcResult::ConfirmationDecided {
                        confirmation_id: confirmation_id.to_string(),
                        status,
                        action_kind,
                        approver_surface,
                    })
                },
            )
            .map_err(store_to_rpc_err)?;
        if outcome.is_executed() {
            self.clear_notifier_banner_active(confirmation_id);
            self.spawn_withdraw_notification(confirmation_id);
            self.drain_committed_events();
        }
        Ok(outcome.into_inner())
    }

    fn handle_revoke_confirmation(
        &self,
        principal: &Principal,
        op_id: Option<&str>,
        method: &RpcMethod,
        confirmation_id: &str,
        now: i64,
    ) -> Result<RpcResult, RpcError> {
        if !principal.is_watch_operator() {
            return Err(RpcError::new(
                ErrorCode::NotOperatorTerminal,
                "revoking confirmations requires a verified outside operator terminal or enrolled Companion",
            ));
        }
        let digest = canonical_request_digest(method)
            .map_err(|e| RpcError::new(ErrorCode::Internal, e.to_string()))?;
        let surface = principal.surface_name();
        let outcome = self
            .store
            .execute_idempotent(
                &principal.idempotency_key(),
                op_id,
                &digest,
                now,
                DEFAULT_IDEMPOTENCY_TTL_SECS,
                |tx| {
                    let (action_kind, status) =
                        Store::revoke_confirmation_v5_tx(tx, confirmation_id, surface, now)?;
                    Ok(RpcResult::ConfirmationDecided {
                        confirmation_id: confirmation_id.to_string(),
                        status,
                        action_kind,
                        approver_surface: surface.to_string(),
                    })
                },
            )
            .map_err(store_to_rpc_err)?;
        if outcome.is_executed() {
            self.clear_notifier_banner_active(confirmation_id);
            self.spawn_withdraw_notification(confirmation_id);
            self.drain_committed_events();
        }
        Ok(outcome.into_inner())
    }

    fn handle_get_confirmation_detail(
        &self,
        principal: &Principal,
        confirmation_id: &str,
    ) -> Result<RpcResult, RpcError> {
        if !principal.is_watch_operator() {
            return Err(RpcError::new(
                ErrorCode::NotOperatorTerminal,
                "reading confirmation details requires a verified outside operator terminal or enrolled Companion",
            ));
        }
        let detail = self
            .store
            .get_confirmation_detail(confirmation_id)
            .map_err(store_to_rpc_err)?;
        Ok(RpcResult::ConfirmationDetail(detail))
    }

    fn handle_dismiss_alert(
        &self,
        principal: &Principal,
        op_id: Option<&str>,
        method: &RpcMethod,
        alert_id: &str,
        now: i64,
    ) -> Result<RpcResult, RpcError> {
        if !principal.is_watch_operator() {
            return Err(RpcError::new(
                ErrorCode::NotOperatorTerminal,
                "dismissing alerts requires a verified outside operator terminal or enrolled Companion",
            ));
        }
        let digest = canonical_request_digest(method)
            .map_err(|e| RpcError::new(ErrorCode::Internal, e.to_string()))?;
        let outcome = self
            .store
            .execute_idempotent(
                &principal.idempotency_key(),
                op_id,
                &digest,
                now,
                DEFAULT_IDEMPOTENCY_TTL_SECS,
                |tx| {
                    let dismissed = Store::dismiss_alert_tx(tx, alert_id, now)?;
                    Ok(RpcResult::AlertDismissed {
                        alert_id: alert_id.to_string(),
                        dismissed,
                    })
                },
            )
            .map_err(store_to_rpc_err)?;
        if outcome.is_executed() {
            self.drain_committed_events();
        }
        Ok(outcome.into_inner())
    }

    fn handle_nag_owed(
        &self,
        principal: &Principal,
        op_id: Option<&str>,
        method: &RpcMethod,
        short_id: &str,
        recipient: Option<&str>,
        now: i64,
    ) -> Result<RpcResult, RpcError> {
        if !principal.is_watch_operator() {
            return Err(RpcError::new(
                ErrorCode::NotOperatorTerminal,
                "nagging owed requests requires a verified outside operator terminal or enrolled Companion",
            ));
        }
        let digest = canonical_request_digest(method)
            .map_err(|e| RpcError::new(ErrorCode::Internal, e.to_string()))?;
        let outcome = self
            .store
            .execute_idempotent(
                &principal.idempotency_key(),
                op_id,
                &digest,
                now,
                DEFAULT_IDEMPOTENCY_TTL_SECS,
                |tx| {
                    let nagged = Store::nag_owed_obligation_tx(tx, short_id, recipient, now)?;
                    Ok(RpcResult::OwedNagged {
                        parent_short_id: nagged.parent_short_id,
                        reminder_short_id: nagged.reminder_short_id,
                        reminder_msg_id: nagged.reminder_msg_id,
                        recipient_name: nagged.recipient_name,
                        held: nagged.held,
                    })
                },
            )
            .map_err(store_to_rpc_err)?;
        if outcome.is_executed() {
            self.drain_committed_events();
        }
        Ok(outcome.into_inner())
    }

    fn handle_dismiss_owed(
        &self,
        principal: &Principal,
        op_id: Option<&str>,
        method: &RpcMethod,
        short_id: &str,
        recipient: Option<&str>,
        now: i64,
    ) -> Result<RpcResult, RpcError> {
        if !principal.is_watch_operator() {
            return Err(RpcError::new(
                ErrorCode::NotOperatorTerminal,
                "dismissing owed requests requires a verified outside operator terminal or enrolled Companion",
            ));
        }
        let digest = canonical_request_digest(method)
            .map_err(|e| RpcError::new(ErrorCode::Internal, e.to_string()))?;
        let outcome = self
            .store
            .execute_idempotent(
                &principal.idempotency_key(),
                op_id,
                &digest,
                now,
                DEFAULT_IDEMPOTENCY_TTL_SECS,
                |tx| {
                    let dismissed =
                        Store::dismiss_owed_obligation_tx(tx, short_id, recipient, now)?;
                    Ok(RpcResult::OwedDismissed {
                        short_id: dismissed.short_id,
                        dismissed_count: dismissed.dismissed_count,
                        in_flight_reminders: dismissed.in_flight_reminders,
                    })
                },
            )
            .map_err(store_to_rpc_err)?;
        if outcome.is_executed() {
            self.drain_committed_events();
        }
        Ok(outcome.into_inner())
    }

    fn handle_mark_operator_reply_read(
        &self,
        principal: &Principal,
        op_id: Option<&str>,
        method: &RpcMethod,
        msg_id: &str,
        dismiss: bool,
        now: i64,
    ) -> Result<RpcResult, RpcError> {
        if !principal.is_watch_operator() {
            return Err(RpcError::new(
                ErrorCode::NotOperatorTerminal,
                "updating operator mailbox replies requires a verified outside operator terminal or enrolled Companion",
            ));
        }
        let digest = canonical_request_digest(method)
            .map_err(|e| RpcError::new(ErrorCode::Internal, e.to_string()))?;
        let outcome = self
            .store
            .execute_idempotent(
                &principal.idempotency_key(),
                op_id,
                &digest,
                now,
                DEFAULT_IDEMPOTENCY_TTL_SECS,
                |tx| {
                    let (resolved_id, read_at, dismissed_at) =
                        Store::mark_operator_reply_read_tx(tx, msg_id, dismiss, now)?;
                    Ok(RpcResult::OperatorReplyUpdated {
                        msg_id: resolved_id,
                        read_at,
                        dismissed_at,
                    })
                },
            )
            .map_err(store_to_rpc_err)?;
        if outcome.is_executed() {
            self.drain_committed_events();
        }
        Ok(outcome.into_inner())
    }

    /// Authenticates a caller strictly from socket channel, kernel peer creds, and verified
    /// single-use call tickets / single-use Codex relay `tool_use_id` / operator terminal proof.
    ///
    /// - `SocketChannel::Broker`: NEVER accepts reusable `hook_token` (`H1`) or `origin_kind: "composer"` (`C3`).
    /// - `SocketChannel::Hook`: ONLY accepts genuine `callyard` outside-sandbox Codex relay calls
    ///   with a single-use `tool_use_id` (`H1`).
    #[allow(clippy::too_many_lines)]
    fn authenticate_caller(
        &self,
        channel: SocketChannel,
        peer: PeerCreds,
        req: &RpcRequest,
    ) -> Result<AuthOutcome, RpcError> {
        let now = self.now_secs();
        let claim = &req.caller;

        match channel {
            SocketChannel::Broker => {
                // Path 1: Single-use `PreToolUse` call ticket (Claude Bash over `broker.sock`, `ADR-0008`/`ADR-0009`).
                // Server computes the command digest from `req.method` AND checks caller PID BEFORE consuming (`M17`)!
                if let Some(ticket) = claim.call_ticket.as_deref() {
                    let cmd_sha = canonical_request_digest(&req.method)
                        .map_err(|e| RpcError::new(ErrorCode::Internal, e.to_string()))?;
                    let consumed = self
                        .store
                        .consume_call_ticket(ticket, &cmd_sha, now, |root_pid| {
                            self.probe.is_pid_descendant_of(root_pid, peer.pid)
                        })
                        .map_err(store_to_rpc_err)?;
                    return match consumed {
                        TicketConsumeResult::Fresh(att) => {
                            // Capture transient RAM-only Antigravity LS credentials strictly from a
                            // cryptographically verified `agy` root ticket call (NEVER persisted to SQLite, `O-M5`, `Opus M2`).
                            if att.harness == "agy" {
                                self.capture_agy_creds_and_nudge(
                                    &att.conversation_id,
                                    att.root_pid,
                                    claim.agy_ls_address.as_deref(),
                                    claim.agy_csrf_token.as_deref(),
                                    now,
                                );
                            }
                            Ok(AuthOutcome::Ready(self.principal_for_attachment(&att)?))
                        }
                        TicketConsumeResult::AlreadyConsumed(att) => Ok(AuthOutcome::ReplayOnly {
                            principal: self.principal_for_attachment(&att)?,
                            request_digest: cmd_sha,
                        }),
                    };
                }

                // Reusable `hook_token` is NEVER accepted on `broker.sock` (`H1`).
                if claim.hook_token.is_some() {
                    return Err(RpcError::new(
                        ErrorCode::Unauthorized,
                        "reusable hook_token is not accepted on broker.sock; use a single-use PreToolUse call ticket (`ADR-0008`)",
                    ));
                }

                // Path 2: Verified outside human operator terminal (`ADR-0007`).
                let verdict = self.probe.check_peer_pid(peer.pid);
                if verdict.is_operator_terminal {
                    return Ok(AuthOutcome::Ready(Principal::Operator {
                        pid: peer.pid,
                        surface: OperatorSurface::OutsideTerminal,
                    }));
                }

                // Path 3: Enrolled, kernel-verified `CallyardCompanion.app` (`ADR-0012` §4, `B1`/`B2`, `H4`).
                let mut companion_err: Option<String> = None;
                if let Ok((Some(enrolled), trust_generation)) = self.load_enrolled_companion_trust()
                {
                    match self.probe.check_companion_peer(peer, &enrolled) {
                        Ok(verified) => {
                            if !companion_rpc_allowed(&req.method) {
                                return Err(RpcError::new(
                                    ErrorCode::Forbidden,
                                    "RPC method is not in the Companion allowlist (`ADR-0012` §4)",
                                ));
                            }
                            return Ok(AuthOutcome::Ready(Principal::Operator {
                                pid: peer.pid,
                                surface: OperatorSurface::Companion {
                                    cdhash: verified.cdhash,
                                    bundle_path: verified.bundle_path,
                                    trust_generation,
                                },
                            }));
                        }
                        Err(comp_err) => {
                            companion_err = Some(comp_err);
                        }
                    }
                } else if verdict.reason.contains("CallyardCompanion")
                    || self
                        .load_enrolled_companion_trust()
                        .is_ok_and(|(t, _)| t.is_none())
                {
                    eprintln!(
                        "callyard daemon: companion_auth_rejected pid={} reason=unenrolled_or_untrusted ({})",
                        peer.pid, verdict.reason
                    );
                }

                // Path 4: Coding-agent `!` bang-shell / non-hook subshell inspection (`ADR-0008`).
                // Default is STRICT (`auth.bang-shell-session-auth = false`): explain why `!` shell
                // escapes bypass hooks and guide the user to `/callyard ...`, an outside terminal,
                // or the explicit host-level override (`callyard config set auth.bang-shell-session-auth true`).
                // When opted in by the operator on this host, bind strictly as a speaking session
                // (UnjoinedRoot / JoinedRoot) via kernel PID ancestry + kernel OS env — NEVER operator!
                if let Some(agent_id) = self.probe.inspect_peer_agent_identity(peer.pid) {
                    let allow_bang = self
                        .store
                        .bang_shell_session_auth()
                        .map_err(store_to_rpc_err)?;
                    if !allow_bang {
                        return Err(RpcError::new(
                            ErrorCode::NotOperatorTerminal,
                            format!(
                                "direct `!` shell escapes inside `{}` bypass harness auth hooks (`ADR-0008`). Use `/callyard ...` inside `{}` (restart sessions opened before `callyard install`) or run `cyrd ...` from an outside terminal. To opt in to host-level bang-shell session auth (separate from `yolo`), run `callyard config set auth.bang-shell-session-auth true` from an outside operator terminal.",
                                agent_id.harness, agent_id.harness
                            ),
                        ));
                    }
                    if !agent_id.env_readable {
                        return Err(RpcError::new(
                            ErrorCode::Forbidden,
                            format!(
                                "bang-shell session auth refused: unable to read kernel environment for `{}` peer pid {}",
                                agent_id.harness, peer.pid
                            ),
                        ));
                    }
                    if agent_id.is_subagent {
                        return Err(RpcError::new(
                            ErrorCode::Forbidden,
                            format!(
                                "subagents inside `{}` cannot authenticate via bang-shell session auth (`ADR-0009`)",
                                agent_id.harness
                            ),
                        ));
                    }
                    let att = if let Some(native_sid) = agent_id.native_session_id.as_deref() {
                        if let Some(existing) = self
                            .store
                            .get_active_attachment_by_native(&agent_id.harness, native_sid)
                            .map_err(store_to_rpc_err)?
                        {
                            if existing.root_pid > 1
                                && !self.probe.is_pid_descendant_of(existing.root_pid, peer.pid)
                            {
                                return Err(RpcError::new(
                                    ErrorCode::PeerPidMismatch,
                                    format!(
                                        "bang-shell peer pid {} is not a descendant of active `{}` session root_pid {}",
                                        peer.pid, agent_id.harness, existing.root_pid
                                    ),
                                ));
                            }
                            existing
                        } else {
                            // Restrict unhooked auto-registration strictly to `JoinAs` (which still
                            // enforces `join_proposal` OOB confirmation in `standard`/`relaxed`), so
                            // arbitrary non-join subshells cannot create unverified attachments.
                            if !matches!(&req.method, RpcMethod::JoinAs { .. }) {
                                return Err(RpcError::new(
                                    ErrorCode::NotFound,
                                    format!(
                                        "no active registered `{}` session `{native_sid}` for bang-shell auth; run `cyrd joinas <name> -- <desc>` first or restart the session to load hooks",
                                        agent_id.harness
                                    ),
                                ));
                            }
                            // H3: Never auto-register over an existing `offline` membership before
                            // `JoinAs` OOB authorization completes (otherwise `register_session`
                            // would reactivate the offline membership prior to approval!).
                            if self
                                .store
                                .has_offline_membership_by_native(&agent_id.harness, native_sid)
                                .map_err(store_to_rpc_err)?
                            {
                                return Err(RpcError::new(
                                    ErrorCode::Forbidden,
                                    format!(
                                        "offline membership for `{}` session `{native_sid}` cannot be reactivated via unhooked bang-shell auto-registration; resume the session with hooks loaded or join via `/callyard joinas`",
                                        agent_id.harness
                                    ),
                                ));
                            }
                            if agent_id.root_pid <= 1
                                || !self
                                    .probe
                                    .verify_harness_executable(agent_id.root_pid, &agent_id.harness)
                            {
                                return Err(RpcError::new(
                                    ErrorCode::Forbidden,
                                    format!(
                                        "bang-shell auto-registration refused: unverified `{}` ancestor pid {}",
                                        agent_id.harness, agent_id.root_pid
                                    ),
                                ));
                            }
                            let mut meta = serde_json::Map::new();
                            meta.insert(
                                "auth_origin".to_string(),
                                serde_json::json!("bang_shell_session_auth"),
                            );
                            if let Some(start_ts) = self.probe.pid_start_time(agent_id.root_pid) {
                                meta.insert(
                                    "root_pid_start_time".to_string(),
                                    serde_json::json!(start_ts),
                                );
                            }
                            let reg = self
                                .store
                                .register_session(
                                    &RegisterSessionParams {
                                        harness: agent_id.harness.clone(),
                                        profile_ns: "default".to_string(),
                                        native_session_id: native_sid.to_string(),
                                        root_pid: agent_id.root_pid,
                                        harness_version: "unknown".to_string(),
                                        sandbox_mode: "bang-shell-opt-in".to_string(),
                                        permission_mode: "bang-shell-opt-in".to_string(),
                                        cwd: agent_id.cwd.clone(),
                                        git_branch: None,
                                        model: None,
                                        endpoint_meta: serde_json::Value::Object(meta),
                                        start_source: Some("bang_shell_opt_in".to_string()),
                                        derived_from_session_id: None,
                                        now,
                                    },
                                    false,
                                )
                                .map_err(store_to_rpc_err)?;
                            self.store
                                .get_attachment(&reg.attachment_id)
                                .map_err(store_to_rpc_err)?
                                .ok_or_else(|| {
                                    RpcError::new(
                                        ErrorCode::StaleAttachment,
                                        "bang-shell registered attachment missing",
                                    )
                                })?
                        }
                    } else {
                        // Unique active-`root_pid` ancestry fallback ONLY for single-session-per-PID
                        // CLI harnesses (`claude`, `codex`, `pi`, `omp`, `devin`) whose `!` subshell
                        // omits a session-ID env var. Multi-session shared-process hosts (`agy`,
                        // `opencode`) MUST always present a verified session ID (`H2`).
                        if !matches!(
                            agent_id.harness.as_str(),
                            "claude" | "codex" | "pi" | "omp" | "devin"
                        ) {
                            return Err(RpcError::new(
                                ErrorCode::NotOperatorTerminal,
                                format!(
                                    "bang-shell session auth requires a session ID environment variable inside multi-session harness `{}` (PID-only fallback is disabled)",
                                    agent_id.harness
                                ),
                            ));
                        }
                        if agent_id.root_pid <= 1
                            || !self
                                .probe
                                .verify_harness_executable(agent_id.root_pid, &agent_id.harness)
                            || !self.probe.is_pid_descendant_of(agent_id.root_pid, peer.pid)
                        {
                            return Err(RpcError::new(
                                ErrorCode::PeerPidMismatch,
                                format!(
                                    "bang-shell peer pid {} lacks verified `{}` ancestor pid {}",
                                    peer.pid, agent_id.harness, agent_id.root_pid
                                ),
                            ));
                        }
                        match self
                            .store
                            .get_unique_active_attachment_by_root_pid(
                                &agent_id.harness,
                                agent_id.root_pid,
                            )
                            .map_err(store_to_rpc_err)?
                        {
                            callyard_store::UniqueRootPidAttachment::Found {
                                attachment,
                                root_pid_start_time,
                            } => {
                                // H1: Fail closed unless BOTH recorded and live start times exist
                                // and agree within ±2s (never skip PID-reuse protection on NULL).
                                let Some(recorded_start) = root_pid_start_time else {
                                    return Err(RpcError::new(
                                        ErrorCode::PeerPidMismatch,
                                        format!(
                                            "bang-shell ancestor pid {} lacks recorded start time on active `{}` attachment (fail-closed against PID reuse)",
                                            agent_id.root_pid, agent_id.harness
                                        ),
                                    ));
                                };
                                let live_start = self.probe.pid_start_time(agent_id.root_pid);
                                if live_start
                                    .is_none_or(|actual| (actual - recorded_start).abs() > 2)
                                {
                                    return Err(RpcError::new(
                                        ErrorCode::PeerPidMismatch,
                                        format!(
                                            "bang-shell ancestor pid {} start time does not match active `{}` attachment (possible PID reuse)",
                                            agent_id.root_pid, agent_id.harness
                                        ),
                                    ));
                                }
                                *attachment
                            }
                            callyard_store::UniqueRootPidAttachment::Ambiguous(count) => {
                                return Err(RpcError::new(
                                    ErrorCode::NotOperatorTerminal,
                                    format!(
                                        "bang-shell session auth is ambiguous: {count} active `{}` sessions share root_pid {} and no session ID environment variable was exposed; use `/callyard ...` or run from an outside terminal",
                                        agent_id.harness, agent_id.root_pid
                                    ),
                                ));
                            }
                            callyard_store::UniqueRootPidAttachment::None => {
                                return Err(RpcError::new(
                                    ErrorCode::NotFound,
                                    format!(
                                        "no active registered `{}` session matches ancestor pid {} (and no session ID environment variable was exposed); join via `/callyard joinas ...` or restart the session to load hooks",
                                        agent_id.harness, agent_id.root_pid
                                    ),
                                ));
                            }
                        }
                    };
                    if att.harness == "agy" {
                        self.capture_agy_creds_and_nudge(
                            &att.conversation_id,
                            att.root_pid,
                            agent_id.agy_ls_address.as_deref(),
                            agent_id.agy_csrf_token.as_deref(),
                            now,
                        );
                    }
                    return Ok(AuthOutcome::Ready(self.principal_for_attachment(&att)?));
                }

                if let Some(comp_err) = companion_err {
                    eprintln!(
                        "callyard daemon: companion_auth_rejected pid={} reason={comp_err}",
                        peer.pid
                    );
                    return Err(RpcError::new(
                        ErrorCode::NotOperatorTerminal,
                        format!(
                            "caller lacks verified session credentials, operator terminal proof ({}), and Companion trust verification ({comp_err})",
                            verdict.reason
                        ),
                    ));
                }

                Err(RpcError::new(
                    ErrorCode::NotOperatorTerminal,
                    format!(
                        "caller lacks both verified session credentials and operator terminal proof ({})",
                        verdict.reason
                    ),
                ))
            }
            SocketChannel::Hook => {
                // Outside-sandbox Codex (`PreToolUse`) and `agy` (`PreToolUse` under `--sandbox`
                // and `PreInvocation` zero-token `/callyard <args>`) relay (`ADR-0005`, `ADR-0008`,
                // `M5-01`, `H1`): authenticates via `hook.sock` + `is_self_callyard_binary` +
                // verified harness root ancestry + atomic single-use `tool_use_id` (zero
                // `hook_token` on disk!). Claude MUST continue to use single-use call tickets on
                // `broker.sock`.
                if !self.probe.is_self_callyard_binary(peer.pid) {
                    return Err(RpcError::new(
                        ErrorCode::Forbidden,
                        "hook.sock member relay requires the genuine `callyard` hook binary",
                    ));
                }
                let harness_lc = claim.harness.as_deref().unwrap_or("").to_ascii_lowercase();
                if !matches!(harness_lc.as_str(), "codex" | "agy" | "devin") {
                    return Err(RpcError::new(
                        ErrorCode::Forbidden,
                        "hook.sock member relay is restricted to Codex/agy/devin outside-sandbox hooks (Claude must use single-use call tickets on broker.sock)",
                    ));
                }
                let sid = claim.native_session_id.as_deref().ok_or_else(|| {
                    RpcError::new(
                        ErrorCode::Unauthorized,
                        "hook relay requires native_session_id",
                    )
                })?;
                let att = self.authenticate_hook_attachment(
                    peer,
                    &harness_lc,
                    sid,
                    claim.attachment_id.as_deref(),
                    claim,
                    now,
                )?;
                let tool_use_id = claim.tool_use_id.as_deref().ok_or_else(|| {
                    RpcError::new(
                        ErrorCode::Unauthorized,
                        "hook relay requires single-use tool_use_id (`H1`)",
                    )
                })?;
                self.store
                    .record_relayed_tool_call(&att.attachment_id, tool_use_id, now)
                    .map_err(store_to_rpc_err)?;
                Ok(AuthOutcome::Ready(self.principal_for_attachment(&att)?))
            }
        }
    }

    /// Validates that a reported Antigravity LS address targets strictly loopback
    /// (`127.0.0.1:<port>`, `[::1]:<port>`, or `localhost:<port>`, optional `http://`/`https://`
    /// scheme, no userinfo/path/query/whitespace) so live push can never be redirected off-host (`M2`).
    fn is_loopback_agy_ls_address(raw: &str) -> bool {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.bytes().any(|b| b.is_ascii_whitespace() || b < 0x20) {
            return false;
        }
        let host_port = trimmed
            .strip_prefix("http://")
            .or_else(|| trimmed.strip_prefix("https://"))
            .unwrap_or(trimmed);
        if host_port.contains(['/', '?', '#', '@']) {
            return false;
        }
        let (host, port_str) = if let Some(rest) = host_port.strip_prefix('[') {
            let Some((h, tail)) = rest.split_once("]:") else {
                return false;
            };
            (h, tail)
        } else {
            let Some((h, p)) = host_port.rsplit_once(':') else {
                return false;
            };
            (h, p)
        };
        let Ok(port) = port_str.parse::<u16>() else {
            return false;
        };
        if port == 0 {
            return false;
        }
        host == "127.0.0.1" || host == "::1" || host.eq_ignore_ascii_case("localhost")
    }

    /// Captures transient RAM-only `(ANTIGRAVITY_LS_ADDRESS, ANTIGRAVITY_CSRF_TOKEN)` credentials
    /// from any verified `agy` hook/call into `self.agy_creds` (loopback-only, NEVER persisted to
    /// SQLite) and immediately wakes any `failed_retryable` deliveries for `conversation_id` when
    /// credentials were missing or changed (`M2`, `L1`).
    fn capture_agy_creds_and_nudge(
        &self,
        conversation_id: &str,
        root_pid: u32,
        ls_addr: Option<&str>,
        csrf: Option<&str>,
        now: i64,
    ) {
        if let (Some(addr), Some(token)) = (
            ls_addr.map(str::trim).filter(|s| !s.is_empty()),
            csrf.map(str::trim).filter(|s| !s.is_empty()),
        ) {
            if !Self::is_loopback_agy_ls_address(addr) {
                return;
            }
            let changed_or_missing = self
                .agy_creds
                .get(conversation_id)
                .is_none_or(|(old_a, old_t)| old_a != addr || old_t != token);
            self.agy_creds.insert_with_pid(
                conversation_id.to_string(),
                addr.to_string(),
                token.to_string(),
                root_pid,
            );
            if changed_or_missing {
                let _ = self
                    .store
                    .nudge_retryable_deliveries_for_conversation(conversation_id, now);
            }
        }
    }

    /// Authenticates an outside-sandbox hook process on `hook.sock` via `LOCAL_PEERCRED` +
    /// `LOCAL_PEERPID` + `is_self_callyard_binary` + verified harness root ancestry (zero
    /// `hook_token` files on disk, eliminating `H1` and `M14`!).
    fn authenticate_hook_attachment(
        &self,
        peer: PeerCreds,
        harness: &str,
        native_session_id: &str,
        attachment_id: Option<&str>,
        claim: &callyard_protocol::CallerClaim,
        now: i64,
    ) -> Result<AttachmentRecord, RpcError> {
        // Check cheap kernel `proc_pidpath` self-binary check FIRST before falling back to
        // subprocess-based operator-terminal check (`Low 2` — keeps hook auth sub-millisecond!).
        let is_self_hook = self.probe.is_self_callyard_binary(peer.pid);
        let is_outside_op =
            !is_self_hook && self.probe.check_peer_pid(peer.pid).is_operator_terminal;
        if !is_self_hook && !is_outside_op {
            return Err(RpcError::new(
                ErrorCode::Forbidden,
                "hook.sock requires the genuine `callyard` hook binary",
            ));
        }

        let att = if let Some(aid) = attachment_id.filter(|s| !s.is_empty()) {
            self.store
                .get_attachment(aid)
                .map_err(store_to_rpc_err)?
                .ok_or_else(|| RpcError::new(ErrorCode::StaleAttachment, "unknown attachment"))?
        } else {
            self.store
                .get_active_attachment_by_native(&harness.to_ascii_lowercase(), native_session_id)
                .map_err(store_to_rpc_err)?
                .ok_or_else(|| {
                    RpcError::new(
                        ErrorCode::StaleAttachment,
                        "no active attachment for session",
                    )
                })?
        };
        if !att.active {
            return Err(RpcError::new(
                ErrorCode::StaleAttachment,
                format!("attachment `{}` is superseded", att.attachment_id),
            ));
        }
        if !att.harness.eq_ignore_ascii_case(harness) || att.native_session_id != native_session_id
        {
            return Err(RpcError::new(
                ErrorCode::Forbidden,
                "harness or session_id does not match authenticated attachment",
            ));
        }
        if !self.probe.verify_harness_executable(att.root_pid, harness) {
            // Return `StaleAttachment` (not `Forbidden`) so hooks transparently re-register when
            // the old root PID exited or was reused, without conflating stale attachments with
            // real command-level `Forbidden` denials (`M1`).
            return Err(RpcError::new(
                ErrorCode::StaleAttachment,
                format!(
                    "registered root_pid {} is not a verified `{harness}` executable",
                    att.root_pid
                ),
            ));
        }
        if !is_outside_op && !self.probe.is_pid_descendant_of(att.root_pid, peer.pid) {
            return Err(RpcError::new(
                ErrorCode::PeerPidMismatch,
                "peer PID does not match registered root ancestry",
            ));
        }
        if !is_outside_op
            && harness.eq_ignore_ascii_case("devin")
            && !self.probe.verify_devin_hook_parent(att.root_pid, peer.pid)
        {
            return Err(RpcError::new(
                ErrorCode::Forbidden,
                "devin hook.sock caller must be a direct devin hook process, not an exec shell script",
            ));
        }
        if att.harness == "agy"
            && (is_outside_op || self.probe.verify_agy_hook_parent(att.root_pid, peer.pid))
        {
            self.capture_agy_creds_and_nudge(
                &att.conversation_id,
                att.root_pid,
                claim.agy_ls_address.as_deref(),
                claim.agy_csrf_token.as_deref(),
                now,
            );
        }
        Ok(att)
    }

    fn principal_for_attachment(&self, att: &AttachmentRecord) -> Result<Principal, RpcError> {
        let live_mem: Option<MembershipRecord> = self
            .store
            .get_live_membership(&att.conversation_id)
            .map_err(store_to_rpc_err)?;
        if let Some(mem) = live_mem {
            Ok(Principal::JoinedRoot {
                conversation_id: att.conversation_id.clone(),
                epoch: mem.epoch,
                member_name: mem.name,
                attachment_id: att.attachment_id.clone(),
                attachment_gen: att.attachment_gen,
                harness: att.harness.clone(),
            })
        } else {
            Ok(Principal::UnjoinedRoot {
                conversation_id: att.conversation_id.clone(),
                attachment_id: att.attachment_id.clone(),
                attachment_gen: att.attachment_gen,
                harness: att.harness.clone(),
            })
        }
    }
}

/// Returns `true` when an existing `devin` attachment points to a daemon socket that explicitly
/// reports `held == false` (or no longer exists), allowing a resumed `devin -r <sid>` session
/// (e.g. in-process with a different PID) to take over cleanly (`M5.5 M1`).
fn devin_attachment_not_held_by_daemon(old: &AttachmentRecord) -> bool {
    let Some(sock_str) = old
        .endpoint_meta
        .get("devin_daemon_sock")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return false;
    };
    let sock_path = std::path::Path::new(sock_str);
    let timeout = Duration::from_millis(500);
    let deadline = Instant::now() + timeout;
    let Ok(mut client) = callyard_harnesses::devin::DevinAcpClient::connect(sock_path, timeout)
    else {
        return !sock_path.exists();
    };
    if client.initialize(deadline).is_err() {
        return false;
    }
    match client.session_held_status(&old.native_session_id, deadline) {
        Ok((_, held, _)) => !held,
        Err(_) => false,
    }
}

fn require_hook_channel(channel: SocketChannel, method_name: &str) -> Result<(), RpcError> {
    if channel != SocketChannel::Hook {
        return Err(RpcError::new(
            ErrorCode::Forbidden,
            format!(
                "`{method_name}` is only accepted on the outside-sandbox hook socket (`hook.sock`)"
            ),
        ));
    }
    Ok(())
}

#[allow(clippy::needless_pass_by_value)]
fn store_to_rpc_err(err: StoreError) -> RpcError {
    RpcError::new(err.error_code(), err.to_string())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Truncates a UTF-8 string strictly to `<= max_bytes` bytes (including a `"..."` suffix when
/// truncated), preserving valid UTF-8 char boundaries so multibyte strings like `"é" * 62` can
/// never defeat byte-budget checks (`Astra R6 L4`).
fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let budget = max_bytes.saturating_sub(3);
    let mut end = 0;
    for (idx, ch) in s.char_indices() {
        let next = idx + ch.len_utf8();
        if next > budget {
            break;
        }
        end = next;
    }
    format!("{}...", &s[..end])
}

#[cfg(test)]
mod l4_tests {
    use super::truncate_utf8_bytes;

    #[test]
    fn truncate_utf8_bytes_strictly_bounds_multibyte_paused_reason() {
        let multibyte = "é".repeat(120);
        let trimmed = truncate_utf8_bytes(&multibyte, 64);
        assert!(
            trimmed.len() <= 64,
            "trimmed multibyte string must be <= 64 UTF-8 bytes, got {}",
            trimmed.len()
        );
        assert!(trimmed.ends_with("..."));
        assert_eq!(truncate_utf8_bytes(&trimmed, 64), trimmed);
    }
}
