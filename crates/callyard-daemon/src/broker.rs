//! Core broker business logic: speaking-session auth, strict 3-socket channel separation
//! (`broker.sock` vs `hook.sock` vs `plugin.sock`), per-principal ACLs, idempotent mutations,
//! outside-terminal `confirm`, `joinas`/`leave`/`list`/`send`/`reply`/`show`/`op`/`inbox`/`config`,
//! and retention sweeping (`ADR-0004`, `ADR-0007`, `ADR-0008`, `ADR-0009`).

use std::sync::{Arc, Mutex};

use callyard_harnesses::STANDING_GUIDANCE;
use callyard_protocol::{
    ErrorCode, GuardrailMode, PROTOCOL_VERSION, RecipientTarget, RpcError, RpcMethod, RpcRequest,
    RpcResponse, RpcResult, canonical_request_digest, classify_isolation, parse_recipient_token,
    parse_short_id, sha256_hex, validate_member_name,
};
use callyard_store::{
    AttachmentRecord, CreateMessageParams, DEFAULT_CALL_TICKET_TTL_SECS,
    DEFAULT_CONFIRMATION_TTL_SECS, DEFAULT_IDEMPOTENCY_TTL_SECS, MembershipRecord,
    RegisterSessionParams, Store, StoreError, TicketConsumeResult,
};

use crate::auth::{
    ActionClass, AuthDecision, GuardrailState, OperatorSurface, Principal, authorize_control_action,
};
use crate::sys::{OperatorProbe, OsOperatorProbe, PeerCreds, current_euid, now_epoch_secs};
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

/// Injectable wall clock for deterministic retention-sweep and TTL tests.
pub trait Clock: Send + Sync {
    fn now_secs(&self) -> i64;
}

/// Real system wall clock.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_secs(&self) -> i64 {
        now_epoch_secs()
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

/// Thread-safe Callyard broker core shared by the UDS JSON-RPC servers (`broker.sock` +
/// `hook.sock`), the Claude HTTP-over-UDS server (`plugin.sock`), the background delivery workers,
/// and in-process `M2a-05` failure-mode tests.
pub struct Broker {
    store: Arc<Store>,
    barrier: Arc<DispatchBarrier>,
    guardrails: Mutex<GuardrailState>,
    probe: Arc<dyn OperatorProbe>,
    clock: Arc<dyn Clock>,
    daemon_gen: i64,
    expected_uid: u32,
}

impl Broker {
    /// Initializes a broker over `store`, bumping `daemon_gen`, running startup crash recovery
    /// (`claimed -> stored`, `attempting -> unknown`), and validating cold-start guardrails.
    pub fn new(store: Arc<Store>, cfg: BrokerConfig) -> Result<Self, StoreError> {
        let now = cfg.clock.now_secs();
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
            daemon_gen,
            expected_uid: current_euid(),
        })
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
        if let Some(old) = existing {
            let _permit = self.barrier.acquire(&old.conversation_id);
            self.store
                .register_plugin_session(params, allow_takeover)
                .map_err(store_to_rpc_err)
        } else {
            self.store
                .register_plugin_session(params, allow_takeover)
                .map_err(store_to_rpc_err)
        }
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
            RpcMethod::Inbox => self.handle_inbox(&principal, now),
            RpcMethod::Show { short_id } => self.handle_show(&principal, short_id),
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
                self.handle_set_guardrails(&principal, *mode, confirmation_id.as_deref(), now)
            }
            RpcMethod::ConfigSetRetentionDays {
                days,
                confirmation_id,
            } => {
                let principal = self.require_ready_caller(channel, peer, req)?;
                self.handle_set_retention(&principal, *days, confirmation_id.as_deref(), now)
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
                        now,
                    },
                    allow_takeover,
                )?;
                Ok(RpcResult::RegisteredSession {
                    conversation_id: reg.conversation_id,
                    attachment_id: reg.attachment_id,
                    attachment_gen: reg.attachment_gen,
                    hook_token: reg.hook_token,
                    already_joined_as: reg.already_joined_as,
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
                    now,
                ),
            },
            RpcMethod::Show { short_id } => {
                let principal = self.require_ready_caller(channel, peer, req)?;
                self.handle_show(&principal, short_id)
            }
            RpcMethod::OpLookup { op_id } => {
                let principal = self.require_ready_caller(channel, peer, req)?;
                self.handle_op_lookup(&principal, op_id, now)
            }
            RpcMethod::Inbox => {
                let principal = self.require_ready_caller(channel, peer, req)?;
                self.handle_inbox(&principal, now)
            }
            RpcMethod::Confirm { confirmation_id } => {
                let principal = self.require_ready_caller(channel, peer, req)?;
                if !principal.is_outside_operator() {
                    return Err(RpcError::new(
                        ErrorCode::NotOperatorTerminal,
                        "`callyard confirm` must be executed from a verified outside operator terminal",
                    ));
                }
                let (action_kind, summary) = self
                    .store
                    .confirm_pending(confirmation_id, peer.pid, now)
                    .map_err(store_to_rpc_err)?;
                Ok(RpcResult::Confirmed {
                    confirmation_id: confirmation_id.clone(),
                    action_kind,
                    summary,
                })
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
                self.enforce_control_with_confirmation_locked(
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
        target: GuardrailMode,
        confirmation_id: Option<&str>,
        now: i64,
    ) -> Result<RpcResult, RpcError> {
        {
            let mut g = self
                .guardrails
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            self.enforce_control_with_confirmation_locked(
                &g,
                principal,
                ActionClass::GuardrailsChange { target },
                "config_set_guardrails",
                &serde_json::json!({ "target": target.as_str() }),
                &format!("switch guardrails mode to `{target}`"),
                confirmation_id,
                now,
            )?;
            g.apply_mode_change(&self.store, target, now)
                .map_err(store_to_rpc_err)?;
        }
        let _ = self.store.append_event_log(
            "guardrails_changed",
            &serde_json::json!({ "mode": target.as_str() }),
            now,
        );
        self.handle_config_read()
    }

    fn handle_set_retention(
        &self,
        principal: &Principal,
        days: u32,
        confirmation_id: Option<&str>,
        now: i64,
    ) -> Result<RpcResult, RpcError> {
        {
            let g = self
                .guardrails
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            self.enforce_control_with_confirmation_locked(
                &g,
                principal,
                ActionClass::HighImpactHostControl,
                "config_set_retention_days",
                &serde_json::json!({ "days": days }),
                &format!("set retention window to {days} days"),
                confirmation_id,
                now,
            )?;
            self.store
                .set_retention_days(days)
                .map_err(store_to_rpc_err)?;
        }
        self.handle_config_read()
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

        let raw_name = name.ok_or_else(|| {
            RpcError::new(
                ErrorCode::BadRequest,
                "joinas requires an explicit member name in M2a (e.g. `callyard joinas claude`)",
            )
        })?;
        let valid_name = validate_member_name(raw_name)
            .map_err(|e| RpcError::new(ErrorCode::BadRequest, e.to_string()))?;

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

        // Acquire per-conversation barrier FIRST, then `guardrails` (`H-C`: lock order
        // `barrier -> guardrails -> store`), so waiting on one hung conversation's barrier
        // NEVER stalls global `ping`, `list`, `status`, or `config set guardrails standard`!
        let _permit = self.barrier.acquire(&target_conv_id);
        let g = self
            .guardrails
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.enforce_control_with_confirmation_locked(
            &g,
            principal,
            ActionClass::OwnSessionControl,
            "joinas",
            &serde_json::json!({ "name": valid_name, "conversation_id": target_conv_id }),
            &format!("join session `{target_conv_id}` as `@{valid_name}`"),
            confirmation_id,
            now,
        )?;
        let eff_mode = g.effective_mode();
        let isolation = classify_isolation(
            &target_att.harness,
            &target_att.sandbox_mode,
            &target_att.permission_mode,
        );

        let outcome = self
            .store
            .execute_idempotent(
                &principal.idempotency_key(),
                op_id,
                &digest,
                now,
                DEFAULT_IDEMPOTENCY_TTL_SECS,
                |tx| {
                    let rec = Store::join_conversation_tx(
                        tx,
                        &target_conv_id,
                        &valid_name,
                        description,
                        reclaim,
                        now,
                    )?;
                    Ok(RpcResult::Joined {
                        name: rec.name,
                        conversation_id: rec.conversation_id,
                        membership_epoch: rec.epoch,
                        description: rec.description,
                        guardrails_mode: eff_mode,
                        isolation,
                    })
                },
            )
            .map_err(store_to_rpc_err)?;

        Ok(outcome.into_inner())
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
        let g = self
            .guardrails
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.enforce_control_with_confirmation_locked(
            &g,
            principal,
            ActionClass::OwnSessionControl,
            "leave",
            &serde_json::json!({ "conversation_id": target_conv_id }),
            &format!("leave conversation `{target_conv_id}`"),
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
                    let rec = Store::leave_conversation_tx(tx, &target_conv_id, now)?;
                    Ok(RpcResult::Left {
                        name: rec.name,
                        conversation_id: rec.conversation_id,
                        membership_epoch: rec.epoch,
                    })
                },
            )
            .map_err(store_to_rpc_err)?;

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

        let digest = canonical_request_digest(method)
            .map_err(|e| RpcError::new(ErrorCode::Internal, e.to_string()))?;

        // Resolve recipients INSIDE the idempotent transaction so retrying the same `op_id`
        // preserves the original frozen recipient set even if a new member joins afterwards!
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
                            brb_run_id: None,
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

        Ok(outcome.into_inner())
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_reply(
        &self,
        principal: &Principal,
        op_id: Option<&str>,
        method: &RpcMethod,
        target_short_id: &str,
        body: &str,
        note: Option<&str>,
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
                    let rec = Store::record_reply_tx(
                        tx,
                        &caller_conv_id,
                        caller_epoch,
                        &caller_name,
                        &normalized_id,
                        &full_body,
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

        Ok(outcome.into_inner())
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

    fn handle_inbox(&self, principal: &Principal, now: i64) -> Result<RpcResult, RpcError> {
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

        let items = self
            .store
            .fetch_inbox(conv_id, epoch, now)
            .map_err(store_to_rpc_err)?;
        Ok(RpcResult::Inbox { member_name, items })
    }

    #[allow(clippy::too_many_arguments)]
    fn enforce_control_with_confirmation_locked(
        &self,
        guardrails: &GuardrailState,
        principal: &Principal,
        action: ActionClass,
        action_kind: &str,
        binding_payload: &serde_json::Value,
        summary: &str,
        confirmation_id: Option<&str>,
        now: i64,
    ) -> Result<(), RpcError> {
        let eff_mode = guardrails.effective_mode();
        let payload_json = serde_json::to_string(binding_payload)
            .map_err(|e| RpcError::new(ErrorCode::Internal, e.to_string()))?;
        let binding_sha256 = sha256_hex(format!("{action_kind}:{payload_json}").as_bytes());

        // Check decision without confirmation first to see whether OOB confirmation is required.
        match authorize_control_action(eff_mode, action, principal, false) {
            AuthDecision::Allowed => Ok(()),
            AuthDecision::Denied(err) => Err(err),
            AuthDecision::NeedsOobConfirmation => {
                if let Some(cid) = confirmation_id {
                    self.store
                        .consume_confirmation(cid, action_kind, &binding_sha256, now)
                        .map_err(store_to_rpc_err)?;
                    Ok(())
                } else {
                    let prompt = self
                        .store
                        .create_pending_confirmation(
                            action_kind,
                            &binding_sha256,
                            summary,
                            &payload_json,
                            now,
                            DEFAULT_CONFIRMATION_TTL_SECS,
                        )
                        .map_err(store_to_rpc_err)?;
                    Err(RpcError::confirmation_required(prompt))
                }
            }
        }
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
