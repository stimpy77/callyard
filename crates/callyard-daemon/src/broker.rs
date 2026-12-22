//! Core broker business logic: speaking-session auth, strict 3-socket channel separation
//! (`broker.sock` vs `hook.sock` vs `plugin.sock`), per-principal ACLs, idempotent mutations,
//! outside-terminal `confirm`, `joinas`/`leave`/`list`/`send`/`reply`/`show`/`op`/`inbox`/`config`,
//! and retention sweeping (`ADR-0004`, `ADR-0007`, `ADR-0008`, `ADR-0009`).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use callyard_harnesses::STANDING_GUIDANCE;
use callyard_hosts::{CommandRunner, FocusOutcome, OsCommandRunner, host_for_kind_with_runner};
use callyard_notify::{ConfirmationNotice, NoopNotifier, NotifierBackend};
use callyard_protocol::{
    BrbInitiatorKind, ErrorCode, EventCmdPolicy, GuardrailMode, PROTOCOL_VERSION, RecipientTarget,
    RpcError, RpcMethod, RpcRequest, RpcResponse, RpcResult, canonical_request_digest,
    classify_isolation, parse_recipient_token, parse_short_id, sanitize_inline_text, sha256_hex,
    validate_member_name,
};
use callyard_store::{
    AttachmentRecord, BrbReplyParams, BrbStartParams, CreateMessageParams, DEFAULT_BRB_WAIT_SECS,
    DEFAULT_BROADCAST_TTL_SECS, DEFAULT_CALL_TICKET_TTL_SECS, DEFAULT_CONFIRMATION_TTL_SECS,
    DEFAULT_IDEMPOTENCY_TTL_SECS, MembershipRecord, RateLimitPolicy, RegisterSessionParams, Store,
    StoreError, TicketConsumeResult,
};

use crate::auth::{
    ActionClass, AuthDecision, GuardrailState, OperatorSurface, Principal, authorize_control_action,
};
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
    inflight_notifiers: Arc<AtomicUsize>,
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
        Ok(Self {
            store,
            barrier: Arc::new(DispatchBarrier::new()),
            guardrails: Mutex::new(guardrails),
            probe: cfg.operator_probe,
            clock: cfg.clock,
            rate_limits: RateLimitPolicy::default(),
            event_hub: Arc::new(EventStreamHub::default()),
            event_runner: None,
            notifier: Arc::new(NoopNotifier),
            restart_engine: Arc::new(RestartEngine::new(now, awake)),
            host_runner: Arc::new(OsCommandRunner),
            inflight_notifiers: Arc::new(AtomicUsize::new(0)),
            daemon_gen,
            expected_uid: current_euid(),
        })
    }

    #[must_use]
    pub const fn with_rate_limits(mut self, rate_limits: RateLimitPolicy) -> Self {
        self.rate_limits = rate_limits;
        self
    }

    #[must_use]
    pub fn with_event_hub(mut self, event_hub: Arc<EventStreamHub>) -> Self {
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

    /// Atomically appends a monotonic `event_log` entry and publishes it to all live operator
    /// stream subscribers under ONE shared serialization lock (`M4`), then dispatches matching
    /// operator-configured `execve` event commands asynchronously without blocking callers (`M2b-05`).
    pub fn emit_event(
        &self,
        event_kind: &str,
        payload: serde_json::Value,
        now: i64,
    ) -> Option<i64> {
        let entry = self
            .event_hub
            .append_and_publish(&self.store, event_kind, payload, now)?;
        let seq = entry.seq;
        if let Some(ref runner) = self.event_runner {
            runner.dispatch_event(&entry);
        }
        Some(seq)
    }

    /// Authorizes a live `StreamEvents` connection strictly for verified outside operators (`M2b-05`).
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
        if !principal.is_outside_operator() {
            return Err(RpcError::new(
                ErrorCode::NotOperatorTerminal,
                "operator event stream requires a verified outside operator terminal (`ADR-0004`)",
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

    /// Registers a Claude in-session plugin attachment on `plugin.sock`, verifying:
    /// - `peer.uid == expected_uid`
    /// - `probe.verify_harness_executable(peer.pid, "claude")` (`C2`)
    /// - No unauthorized takeover of a different still-alive `root_pid` (`C2`)
    pub fn register_plugin_session_verified(
        &self,
        peer: PeerCreds,
        params: &RegisterSessionParams,
    ) -> Result<callyard_store::RegisteredAttachment, RpcError> {
        if peer.uid != self.expected_uid {
            return Err(RpcError::new(
                ErrorCode::Unauthorized,
                "peer UID does not match broker owner",
            ));
        }
        if !self.probe.verify_harness_executable(peer.pid, "claude") {
            return Err(RpcError::new(
                ErrorCode::Forbidden,
                format!(
                    "plugin /hello refused: peer PID {} is not a verified `claude` executable",
                    peer.pid
                ),
            ));
        }
        let existing = self
            .store
            .get_active_attachment_by_native(&params.harness, &params.native_session_id)
            .map_err(store_to_rpc_err)?;
        let allow_takeover = match existing.as_ref() {
            None => true,
            Some(old) => {
                old.root_pid == params.root_pid
                    || !self.probe.is_pid_alive(old.root_pid)
                    || !self
                        .probe
                        .verify_harness_executable(old.root_pid, &old.harness)
            }
        };
        let reg = if let Some(old) = existing {
            let _permit = self.barrier.acquire(&old.conversation_id);
            self.store
                .register_plugin_session(params, allow_takeover)
                .map_err(store_to_rpc_err)?
        } else {
            self.store
                .register_plugin_session(params, allow_takeover)
                .map_err(store_to_rpc_err)?
        };
        let _ = self
            .restart_engine
            .on_session_reconnected(self, &reg.conversation_id);
        Ok(reg)
    }

    /// Authenticates a Claude plugin HTTP-over-UDS caller strictly against `plugin_cap_hash` +
    /// `peer.pid == att.root_pid` + verified `claude` executable (`C3`, `ADR-0008`, `ADR-0009`).
    pub fn authenticate_plugin_token(
        &self,
        peer: PeerCreds,
        native_session_id: &str,
        attachment_id: &str,
        plugin_token: &str,
    ) -> Result<AttachmentRecord, RpcError> {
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
        if att.harness != "claude" || att.native_session_id != native_session_id {
            return Err(RpcError::new(
                ErrorCode::Forbidden,
                "session ID or harness does not match authenticated plugin attachment",
            ));
        }
        if peer.pid != att.root_pid || !self.probe.verify_harness_executable(peer.pid, "claude") {
            return Err(RpcError::new(
                ErrorCode::PeerPidMismatch,
                format!(
                    "plugin peer PID {} does not match verified claude root_pid {}",
                    peer.pid, att.root_pid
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

    /// Executes a Claude `/callyard` slash command arriving exclusively over `plugin.sock` (`C3`).
    ///
    /// This is the ONLY code path that can grant [`OperatorSurface::ClaudeComposer`], and only
    /// after [`Self::authenticate_plugin_token`] verified `plugin_cap_hash`, `peer.pid == att.root_pid`,
    /// and a genuine `claude` binary.
    #[allow(clippy::too_many_lines)]
    pub fn handle_plugin_composer_cmd(
        &self,
        peer: PeerCreds,
        att: &AttachmentRecord,
        is_composer_origin: bool,
        op_id: Option<String>,
        method: &RpcMethod,
    ) -> RpcResponse {
        let now = self.now_secs();
        let principal = if is_composer_origin {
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
            RpcMethod::FocusMember { member_name } => {
                self.handle_focus_member(&principal, member_name)
            }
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
        let op_id = req.op_id.clone();
        if req.protocol_version != PROTOCOL_VERSION {
            return RpcResponse::failure(
                op_id,
                RpcError::new(
                    ErrorCode::ProtocolVersionMismatch,
                    format!(
                        "unsupported protocol version {}; broker serves v{PROTOCOL_VERSION}",
                        req.protocol_version
                    ),
                ),
            );
        }
        if peer.uid != self.expected_uid {
            return RpcResponse::failure(
                op_id,
                RpcError::new(
                    ErrorCode::Unauthorized,
                    format!(
                        "peer UID {} does not match broker UID {}",
                        peer.uid, self.expected_uid
                    ),
                ),
            );
        }

        match self.dispatch_method(channel, peer, req) {
            Ok(result) => RpcResponse::success(op_id, result),
            Err(err) => RpcResponse::failure(op_id, err),
        }
    }

    #[allow(clippy::too_many_lines)]
    fn dispatch_method(
        &self,
        channel: SocketChannel,
        peer: PeerCreds,
        req: &RpcRequest,
    ) -> Result<RpcResult, RpcError> {
        let now = self.now_secs();
        match &req.method {
            RpcMethod::Ping => {
                let (eff, persisted, _, _) = self.guardrail_snapshot();
                Ok(RpcResult::Pong {
                    daemon_gen: self.daemon_gen,
                    guardrails_mode: eff,
                    persisted_guardrails_mode: persisted,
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
                let harness_lower = harness.to_ascii_lowercase();
                let existing = self
                    .store
                    .get_active_attachment_by_native(&harness_lower, native_session_id)
                    .map_err(store_to_rpc_err)?;
                // Refuse unauthorized takeover of a live attachment owned by a different still-alive
                // harness process (`C2`), while permitting resume if the old PID exited or was reused
                // by a non-harness process after reboot (`Medium 5`).
                let allow_takeover = is_outside_op
                    || match existing.as_ref() {
                        None => true,
                        Some(old) => {
                            old.root_pid == *root_pid
                                || !self.probe.is_pid_alive(old.root_pid)
                                || !self
                                    .probe
                                    .verify_harness_executable(old.root_pid, &old.harness)
                        }
                    };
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
                        endpoint_meta: endpoint_meta.clone(),
                        start_source: start_source.clone(),
                        derived_from_session_id: derived_from_session_id.clone(),
                        now,
                    },
                    allow_takeover,
                )?;
                self.spawn_async_host_enrichment(&reg.attachment_id, *root_pid, cwd, endpoint_meta);
                let _ = self
                    .restart_engine
                    .on_session_reconnected(self, &reg.conversation_id);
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
                if !principal.is_outside_operator() {
                    return Err(RpcError::new(
                        ErrorCode::NotOperatorTerminal,
                        "polling the operator event stream requires a verified outside operator terminal (`ADR-0004`)",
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
                let outcome = self
                    .store
                    .execute_idempotent(
                        &principal.idempotency_key(),
                        req.op_id.as_deref(),
                        &digest,
                        now,
                        DEFAULT_IDEMPOTENCY_TTL_SECS,
                        |tx| {
                            let (action_kind, summary) =
                                Store::confirm_pending_tx(tx, confirmation_id, peer.pid, now)?;
                            Ok(RpcResult::Confirmed {
                                confirmation_id: confirmation_id.clone(),
                                action_kind,
                                summary,
                            })
                        },
                    )
                    .map_err(store_to_rpc_err)?;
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
                )?;
                let epoch = self
                    .store
                    .record_compaction(&att.conversation_id)
                    .map_err(store_to_rpc_err)?;
                Ok(RpcResult::CompactionRecorded {
                    conversation_id: att.conversation_id,
                    compaction_epoch: epoch,
                })
            }
            RpcMethod::CheckGuidance {
                harness,
                native_session_id,
                attachment_id,
            } => {
                require_hook_channel(channel, "CheckGuidance")?;
                let aid = (!attachment_id.is_empty()).then_some(attachment_id.as_str());
                let att =
                    self.authenticate_hook_attachment(peer, harness, native_session_id, aid)?;
                let (restore, comp, delivered) = self
                    .store
                    .check_guidance(&att.conversation_id)
                    .map_err(store_to_rpc_err)?;
                Ok(RpcResult::GuidanceCheck {
                    restore_guidance: restore,
                    compaction_epoch: comp,
                    guidance_delivered_epoch: delivered,
                    guidance_text: restore.then(|| STANDING_GUIDANCE.to_string()),
                })
            }
            RpcMethod::AckGuidance {
                harness,
                native_session_id,
                attachment_id,
                epoch,
            } => {
                require_hook_channel(channel, "AckGuidance")?;
                let aid = (!attachment_id.is_empty()).then_some(attachment_id.as_str());
                let att =
                    self.authenticate_hook_attachment(peer, harness, native_session_id, aid)?;
                let delivered = self
                    .store
                    .ack_guidance(&att.conversation_id, *epoch)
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
                let att =
                    self.authenticate_hook_attachment(peer, harness, native_session_id, aid)?;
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
                let att =
                    self.authenticate_hook_attachment(peer, harness, native_session_id, None)?;
                let normalized_short = parse_short_id(short_id)
                    .map_err(|e| RpcError::new(ErrorCode::BadRequest, e.to_string()))?;
                let unknowns = self
                    .store
                    .list_observable_deliveries_for_conversation(&att.conversation_id)
                    .map_err(store_to_rpc_err)?;
                for dlv in unknowns {
                    if dlv.rendered_envelope_sha256.as_deref() != Some(envelope_sha256.as_str()) {
                        continue;
                    }
                    let Ok(msg) = self.store.load_message_by_short_id(&normalized_short) else {
                        continue;
                    };
                    if msg.msg_id != dlv.msg_id {
                        continue;
                    }
                    let Some(attempt_id) = dlv
                        .uncertain_attempt_id
                        .as_deref()
                        .or(dlv.attempt_id.as_deref())
                    else {
                        continue;
                    };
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
                if let Some((cid, ak, sha)) = pending {
                    self.store
                        .consume_confirmation(&cid, &ak, &sha, now)
                        .map_err(store_to_rpc_err)?;
                }
                let intent_id = self
                    .store
                    .record_external_intent(kind, target_paths, summary, now)
                    .map_err(store_to_rpc_err)?;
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
                let summary = self.store.sweep_retention(now).map_err(store_to_rpc_err)?;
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
            RpcMethod::FocusMember { member_name } => {
                let principal = self.require_ready_caller(channel, peer, req)?;
                self.handle_focus_member(&principal, member_name)
            }
            RpcMethod::ProbeRestarts => {
                let principal = self.require_ready_caller(channel, peer, req)?;
                self.handle_probe_restarts(&principal)
            }
        }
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

    /// Registers a session attachment while holding the per-conversation [`DispatchBarrier`]
    /// so any in-progress delivery claim sees the updated `attachment_gen` atomically (`ADR-0004`).
    pub fn register_session_with_barrier(
        &self,
        params: &RegisterSessionParams,
        allow_takeover: bool,
    ) -> Result<callyard_store::RegisteredAttachment, RpcError> {
        let existing_conv = self
            .store
            .get_active_attachment_by_native(&params.harness, &params.native_session_id)
            .map_err(store_to_rpc_err)?
            .map(|a| a.conversation_id);

        if let Some(conv_id) = existing_conv {
            let _permit = self.barrier.acquire(&conv_id);
            self.store
                .register_session(params, allow_takeover)
                .map_err(store_to_rpc_err)
        } else {
            self.store
                .register_session(params, allow_takeover)
                .map_err(store_to_rpc_err)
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

    fn handle_config_read(&self) -> Result<RpcResult, RpcError> {
        let (eff, persisted, yolo_override, _) = self.guardrail_snapshot();
        let retention_days = self.store.retention_days().map_err(store_to_rpc_err)?;
        Ok(RpcResult::Config {
            guardrails_mode: eff,
            persisted_guardrails_mode: persisted,
            process_yolo_override: yolo_override,
            retention_days,
        })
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
                        Ok(RpcResult::Config {
                            guardrails_mode: target,
                            persisted_guardrails_mode: target,
                            process_yolo_override: false,
                            retention_days,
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
                        Ok(RpcResult::Config {
                            guardrails_mode: eff,
                            persisted_guardrails_mode: persisted,
                            process_yolo_override: yolo_override,
                            retention_days: days,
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
        now: i64,
    ) -> Result<RpcResult, RpcError> {
        let att =
            self.authenticate_hook_attachment(peer, harness, native_session_id, attachment_id)?;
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
                    let (prompt, is_new) = self
                        .store
                        .create_or_reuse_pending_confirmation(
                            "join_proposal",
                            &binding_sha256,
                            &summary,
                            &payload_json,
                            now,
                            DEFAULT_CONFIRMATION_TTL_SECS,
                        )
                        .map_err(store_to_rpc_err)?;
                    if is_new {
                        self.dispatch_confirmation_notice(&prompt);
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
        if !principal.is_outside_operator() && for_member.is_some() {
            return Err(RpcError::new(
                ErrorCode::Forbidden,
                format!("non-outside callers cannot use `--for` with `{cmd_label}`"),
            ));
        }
        match principal {
            Principal::Operator {
                surface: OperatorSurface::OutsideTerminal,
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
        Ok(outcome.into_inner())
    }

    #[allow(clippy::too_many_arguments)]
    #[allow(clippy::too_many_lines)]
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
        let (sender_conv_id, sender_epoch, sender_name) = match principal {
            Principal::JoinedRoot {
                conversation_id,
                epoch,
                member_name,
                ..
            } => (conversation_id.clone(), *epoch, member_name.clone()),
            Principal::UnjoinedRoot { .. } => {
                return Err(RpcError::new(
                    ErrorCode::NotJoined,
                    "join the yard first before sending messages",
                ));
            }
            _ => {
                return Err(RpcError::new(
                    ErrorCode::Forbidden,
                    "only a joined root session can execute `callyard send`",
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

        let is_broadcast = parsed_targets
            .iter()
            .any(|t| matches!(t, RecipientTarget::All));
        let digest = canonical_request_digest(method)
            .map_err(|e| RpcError::new(ErrorCode::Internal, e.to_string()))?;
        let limits = self.rate_limits;

        // Resolve recipients, check rate/queue limits, and persist deliveries INSIDE the
        // idempotent transaction so retrying the same `op_id` preserves the original frozen
        // recipient set even if a new member joins afterwards (`ADR-0004`, `M2b-03`)!
        let outcome = self
            .store
            .execute_idempotent(
                &principal.idempotency_key(),
                op_id,
                &digest,
                now,
                DEFAULT_IDEMPOTENCY_TTL_SECS,
                |tx| {
                    let resolved = Store::resolve_recipients_tx(
                        tx,
                        &sender_conv_id,
                        sender_epoch,
                        &parsed_targets,
                    )?;
                    Store::check_rate_limits_tx(
                        tx,
                        &sender_conv_id,
                        sender_epoch,
                        &resolved,
                        is_broadcast,
                        0,
                        limits,
                        now,
                    )?;

                    let created = Store::create_message_tx(
                        tx,
                        &CreateMessageParams {
                            sender_conv_id: Some(sender_conv_id.clone()),
                            sender_epoch: Some(sender_epoch),
                            sender_name: sender_name.clone(),
                            msg_type,
                            reply_to_msg_id: None,
                            causal_depth: 0,
                            body: body.to_string(),
                            recipients: resolved,
                            is_broadcast,
                            brb_run_id: None,
                            ttl_secs: is_broadcast.then_some(DEFAULT_BROADCAST_TTL_SECS),
                            now,
                        },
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
        if executed
            && let RpcResult::MessageSent {
                ref msg_id,
                ref short_id,
                msg_type,
                ref sender_name,
                ref recipients,
                ..
            } = result
        {
            self.emit_event(
                "message_sent",
                serde_json::json!({
                    "msg_id": msg_id,
                    "short_id": short_id,
                    "msg_type": msg_type.as_u8(),
                    "sender": sender_name,
                    "recipients": recipients,
                    "body_len": body.len(),
                    "body_preview": sanitize_single_line_bounded(body, MAX_EVENT_BODY_PREVIEW_CHARS),
                }),
                now,
            );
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
        now: i64,
    ) -> Result<RpcResult, RpcError> {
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
                    "only a joined root session can execute `callyard reply`",
                ));
            }
        };

        let normalized_id = parse_short_id(target_short_id)
            .map_err(|e| RpcError::new(ErrorCode::BadRequest, e.to_string()))?;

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
        if executed
            && let RpcResult::Replied {
                ref msg_id,
                ref short_id,
                ref reply_to_short_id,
                ref sender_name,
                ref recipients,
                closed_obligation,
                ..
            } = result
        {
            self.emit_event(
                "message_replied",
                serde_json::json!({
                    "msg_id": msg_id,
                    "short_id": short_id,
                    "reply_to_short_id": reply_to_short_id,
                    "sender": sender_name,
                    "recipients": recipients,
                    "closed_obligation": closed_obligation,
                    "body_len": full_body.len(),
                    "body_preview": sanitize_single_line_bounded(&full_body, MAX_EVENT_BODY_PREVIEW_CHARS),
                }),
                now,
            );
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
                "then_cmd_hash": then_hash,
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

    fn handle_focus_member(
        &self,
        principal: &Principal,
        member: &str,
    ) -> Result<RpcResult, RpcError> {
        if !principal.is_operator() {
            return Err(RpcError::new(
                ErrorCode::NotOperatorTerminal,
                "`callyard focus` requires a verified operator",
            ));
        }
        let clean = member.trim().trim_start_matches('@');
        let att = self
            .store
            .get_member_host_attachment(clean)
            .map_err(store_to_rpc_err)?
            .ok_or_else(|| {
                RpcError::new(ErrorCode::NotFound, format!("member `@{clean}` not found"))
            })?;
        let surface = host_surface_from_attachment(&att);
        let host = host_for_kind_with_runner(surface.host_kind, Arc::clone(&self.host_runner));
        let (outcome_label, detail, resume_cmd) = match host.focus(&surface) {
            Ok(FocusOutcome::Focused) => (
                "focused".to_string(),
                format!(
                    "focused {} surface {}",
                    surface.host_kind, surface.surface_id
                ),
                att.resume_cmd,
            ),
            Ok(FocusOutcome::UnsupportedWithHint {
                location_summary,
                resume_cmd,
            }) => (
                "unsupported_with_hint".to_string(),
                location_summary,
                resume_cmd.or(att.resume_cmd),
            ),
            Ok(FocusOutcome::StaleSurface { reason, resume_cmd }) => (
                "stale_surface".to_string(),
                reason,
                resume_cmd.or(att.resume_cmd),
            ),
            Err(err) => ("failed".to_string(), err.to_string(), att.resume_cmd),
        };
        Ok(RpcResult::MemberFocused {
            member_name: att.member_name.unwrap_or_else(|| clean.to_string()),
            host_kind: surface.host_kind.as_str().to_string(),
            outcome: outcome_label,
            detail,
            resume_cmd,
        })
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

    /// Asynchronously enriches `cmux2`/`rex`/`tmux` host instance, tab/window/pane IDs, and
    /// `os_window_meta_json` from an explicit allowlist of non-executable `host_env_hints`
    /// captured in `SessionStart` (`M1`; runs outside the 150 ms hook budget).
    fn spawn_async_host_enrichment(
        &self,
        attachment_id: &str,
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
        let att_id = attachment_id.to_string();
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
            let _ = store.update_attachment_host_surface(
                &att_id,
                loc.host_kind.as_str(),
                &loc.host_instance,
                &loc.surface_id,
                &ow,
                &extra,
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
                            if let Some(entry) = event_hub.append_and_publish(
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
                            ) && let Some(ref er) = event_runner
                            {
                                er.dispatch_event(&entry);
                            }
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
                    let (prompt, is_new) = self
                        .store
                        .create_or_reuse_pending_confirmation(
                            action_kind,
                            &binding_sha256,
                            &clean_summary,
                            &payload_json,
                            now,
                            DEFAULT_CONFIRMATION_TTL_SECS,
                        )
                        .map_err(store_to_rpc_err)?;
                    if is_new {
                        self.dispatch_confirmation_notice(&prompt);
                    }
                    Err(RpcError::confirmation_required(prompt))
                }
            }
        }
    }

    /// Best-effort asynchronous dispatch of an OOB confirmation prompt to `CallyardNotifier.app`
    /// (bounded to `MAX_INFLIGHT_NOTIFIER_PROMPTS` concurrent prompts so retries can never flood
    /// threads or GUI processes, `M7`).
    fn dispatch_confirmation_notice(&self, prompt: &callyard_protocol::PendingConfirmationPrompt) {
        let prev = self.inflight_notifiers.fetch_add(1, Ordering::SeqCst);
        if prev >= MAX_INFLIGHT_NOTIFIER_PROMPTS {
            self.inflight_notifiers.fetch_sub(1, Ordering::SeqCst);
            return;
        }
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
        };
        let notifier = Arc::clone(&self.notifier);
        let store = Arc::clone(&self.store);
        let clock = Arc::clone(&self.clock);
        let inflight = Arc::clone(&self.inflight_notifiers);
        let cid_for_deny = prompt.confirmation_id.clone();
        std::thread::spawn(move || {
            let outcome = notifier.prompt_confirmation(&notice);
            inflight.fetch_sub(1, Ordering::SeqCst);
            match outcome {
                callyard_notify::ConfirmationOutcome::Approved {
                    confirmation_id,
                    binding_sha256: _,
                } => {
                    let _ = store.confirm_pending(
                        &confirmation_id,
                        std::process::id(),
                        clock.now_secs(),
                    );
                }
                callyard_notify::ConfirmationOutcome::Denied => {
                    // Immediately revoke pending confirmation with denial timestamp (`R2-L3`, `R4-M1`).
                    let _ = store.revoke_pending_confirmation(&cid_for_deny, clock.now_secs());
                }
                callyard_notify::ConfirmationOutcome::TimedOut
                | callyard_notify::ConfirmationOutcome::Unavailable(_) => {}
            }
        });
    }

    /// Authenticates a caller strictly from socket channel, kernel peer creds, and verified
    /// single-use call tickets / single-use Codex relay `tool_use_id` / operator terminal proof.
    ///
    /// - `SocketChannel::Broker`: NEVER accepts reusable `hook_token` (`H1`) or `origin_kind: "composer"` (`C3`).
    /// - `SocketChannel::Hook`: ONLY accepts genuine `callyard` outside-sandbox Codex relay calls
    ///   with a single-use `tool_use_id` (`H1`).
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

                Err(RpcError::new(
                    ErrorCode::NotOperatorTerminal,
                    format!(
                        "caller lacks both verified session credentials and operator terminal proof ({})",
                        verdict.reason
                    ),
                ))
            }
            SocketChannel::Hook => {
                // Outside-sandbox Codex `PreToolUse` relay (`ADR-0005`, `ADR-0008`, `H1`):
                // authenticates via `hook.sock` + `is_self_callyard_binary` + verified `codex`
                // root ancestry + atomic single-use `tool_use_id` (zero `hook_token` on disk!).
                if !self.probe.is_self_callyard_binary(peer.pid) {
                    return Err(RpcError::new(
                        ErrorCode::Forbidden,
                        "hook.sock member relay requires the genuine `callyard` hook binary",
                    ));
                }
                let harness = claim.harness.as_deref().unwrap_or("");
                if !harness.eq_ignore_ascii_case("codex") {
                    return Err(RpcError::new(
                        ErrorCode::Forbidden,
                        "hook.sock member relay is restricted to Codex outside-sandbox PreToolUse hooks (Claude must use single-use call tickets on broker.sock)",
                    ));
                }
                let sid = claim.native_session_id.as_deref().ok_or_else(|| {
                    RpcError::new(
                        ErrorCode::Unauthorized,
                        "Codex hook relay requires native_session_id",
                    )
                })?;
                let att = self.authenticate_hook_attachment(
                    peer,
                    "codex",
                    sid,
                    claim.attachment_id.as_deref(),
                )?;
                let tool_use_id = claim.tool_use_id.as_deref().ok_or_else(|| {
                    RpcError::new(
                        ErrorCode::Unauthorized,
                        "Codex hook relay requires single-use tool_use_id (`H1`)",
                    )
                })?;
                self.store
                    .record_relayed_tool_call(&att.attachment_id, tool_use_id, now)
                    .map_err(store_to_rpc_err)?;
                Ok(AuthOutcome::Ready(self.principal_for_attachment(&att)?))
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
            return Err(RpcError::new(
                ErrorCode::Forbidden,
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
