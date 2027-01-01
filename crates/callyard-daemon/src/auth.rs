//! Hybrid operator authority gate, bounded `standard`/`relaxed`/`yolo` permissions table,
//! cold-start `--dangerously-skip-guardrails` authorization, and per-principal ACLs
//! (`ADR-0004`, `ADR-0007`, `ADR-0008`, `ADR-0009`).

use callyard_protocol::{ErrorCode, GuardrailMode, RpcError, RpcMethod};
use callyard_store::Store;

use crate::sys::OperatorProbe;

/// Surface from which an operator command arrived.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OperatorSurface {
    /// Verified outside interactive operator terminal (`ADR-0007`).
    OutsideTerminal,
    /// Verified Claude Code `/callyard` slash command with `origin.kind == "composer"`.
    ClaudeComposer {
        conversation_id: String,
        attachment_id: String,
    },
    /// Enrolled, kernel-verified `CallyardCompanion.app` desktop companion (`ADR-0012` §4).
    Companion {
        cdhash: String,
        bundle_path: String,
        trust_generation: u64,
    },
}

/// Authenticated caller principal derived strictly by the broker (NEVER trusted from CLI flags).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Principal {
    /// Human operator on a verified terminal or Claude composer surface.
    Operator { pid: u32, surface: OperatorSurface },
    /// Authenticated joined top-level root session.
    JoinedRoot {
        conversation_id: String,
        epoch: i64,
        member_name: String,
        attachment_id: String,
        attachment_gen: i64,
        harness: String,
    },
    /// Authenticated unjoined top-level root session.
    UnjoinedRoot {
        conversation_id: String,
        attachment_id: String,
        attachment_gen: i64,
        harness: String,
    },
    /// Authenticated harness lifecycle hook bound to a specific attachment.
    Hook {
        conversation_id: String,
        attachment_id: String,
        harness: String,
    },
}

impl Principal {
    /// Stable principal key used to scope `idempotency_ops (caller_principal, op_id)`.
    ///
    /// Uses `session:{conversation_id}` for both `JoinedRoot` and `UnjoinedRoot` so
    /// `joinas` and `leave` retries remain strictly idempotent across membership transitions (`H7`),
    /// and separates `operator:companion` from outside-terminal `"operator"` (`ADR-0012` §5).
    pub fn idempotency_key(&self) -> String {
        match self {
            Self::Operator {
                surface: OperatorSurface::Companion { .. },
                ..
            } => "operator:companion".to_string(),
            Self::Operator { .. } => "operator:terminal".to_string(),
            Self::JoinedRoot {
                conversation_id, ..
            }
            | Self::UnjoinedRoot {
                conversation_id, ..
            } => format!("session:{conversation_id}"),
            Self::Hook {
                conversation_id,
                attachment_id,
                ..
            } => format!("hook:{conversation_id}:{attachment_id}"),
        }
    }

    pub const fn surface_name(&self) -> &'static str {
        match self {
            Self::Operator {
                surface: OperatorSurface::OutsideTerminal,
                ..
            } => "outside_terminal",
            Self::Operator {
                surface: OperatorSurface::ClaudeComposer { .. },
                ..
            } => "claude_composer",
            Self::Operator {
                surface: OperatorSurface::Companion { .. },
                ..
            } => "companion",
            Self::JoinedRoot { .. } | Self::UnjoinedRoot { .. } => "agent",
            Self::Hook { .. } => "hook",
        }
    }

    pub const fn is_operator(&self) -> bool {
        matches!(self, Self::Operator { .. })
    }

    pub const fn is_outside_operator(&self) -> bool {
        matches!(
            self,
            Self::Operator {
                surface: OperatorSurface::OutsideTerminal,
                ..
            }
        )
    }

    pub const fn is_companion(&self) -> bool {
        matches!(
            self,
            Self::Operator {
                surface: OperatorSurface::Companion { .. },
                ..
            }
        )
    }

    pub const fn companion_trust_generation(&self) -> Option<u64> {
        match self {
            Self::Operator {
                surface:
                    OperatorSurface::Companion {
                        trust_generation, ..
                    },
                ..
            } => Some(*trust_generation),
            _ => None,
        }
    }

    /// Returns `true` for operator surfaces authorized to read live yard watch snapshots and
    /// event streams (verified outside terminal OR enrolled kernel-verified Companion, `ADR-0012`).
    pub const fn is_watch_operator(&self) -> bool {
        matches!(
            self,
            Self::Operator {
                surface: OperatorSurface::OutsideTerminal | OperatorSurface::Companion { .. },
                ..
            }
        )
    }

    pub const fn is_local_root(&self) -> bool {
        matches!(self, Self::JoinedRoot { .. } | Self::UnjoinedRoot { .. })
    }

    pub const fn is_joined_root(&self) -> bool {
        matches!(self, Self::JoinedRoot { .. })
    }
}

/// Explicit, fail-closed RPC allowlist for `OperatorSurface::Companion` (`ADR-0012` §4, `I2`).
///
/// High-impact host controls (`Purge`, `GuardrailsSet`, `EventCmdAdd/Remove`, `BrbStart`,
/// `CompanionTrust`, `RecordExternalIntent`, `ConfigSetRetentionDays`, `SetUrgentAllowed`,
/// etc.) are NEVER callable from Companion!
pub const fn companion_rpc_allowed(method: &RpcMethod) -> bool {
    matches!(
        method,
        RpcMethod::Ping
            | RpcMethod::DaemonStatus
            | RpcMethod::ConfigList
            | RpcMethod::ConfigGet { .. }
            | RpcMethod::List
            | RpcMethod::ListOwed { .. }
            | RpcMethod::Find { .. }
            | RpcMethod::Show { .. }
            | RpcMethod::OpLookup { .. }
            | RpcMethod::WatchSnapshot
            | RpcMethod::StreamEvents { .. }
            | RpcMethod::PollEvents { .. }
            | RpcMethod::Send { .. }
            | RpcMethod::SendValidated { .. }
            | RpcMethod::PreviewRecipients { .. }
            | RpcMethod::PreviewReply { .. }
            | RpcMethod::Reply { .. }
            | RpcMethod::ReplyValidated { .. }
            | RpcMethod::Pause { .. }
            | RpcMethod::Resume { .. }
            | RpcMethod::SetMute { .. }
            | RpcMethod::SetDnd { .. }
            | RpcMethod::SetQuietHours { .. }
            | RpcMethod::SetAlertConfig { .. }
            | RpcMethod::DismissAlert { .. }
            | RpcMethod::NagOwed { .. }
            | RpcMethod::DismissOwed { .. }
            | RpcMethod::MarkOperatorReplyRead { .. }
            | RpcMethod::FocusMember { .. }
            | RpcMethod::FocusAlert { .. }
            | RpcMethod::BrbStatus { .. }
            | RpcMethod::BrbCancel { .. }
            | RpcMethod::GetConfirmationDetail { .. }
            | RpcMethod::ConfirmDecision { .. }
            | RpcMethod::RevokeConfirmation { .. }
            | RpcMethod::CompanionTrustStatus
            | RpcMethod::CreateGroup { .. }
            | RpcMethod::UpdateGroup { .. }
            | RpcMethod::DeleteGroup { .. }
            | RpcMethod::SetGroupMembers { .. }
            | RpcMethod::ReorderGroups { .. }
            | RpcMethod::ListGroups
    )
}

/// Action categories matching the locked `ADR-0004` permissions table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionClass {
    /// Own `joinas`, `leave`, `rename`, `describe`, `subscribe`, `unsubscribe`, `dnd`, `mute`.
    OwnSessionControl,
    /// Yard `pause`, `resume`, `quiet-hours`, ordinary `brb` without `--then`.
    YardControl,
    /// Host-impacting controls: `brb --then`, `purge`, daemon event commands, telemetry,
    /// `install`/`dev-install`/`uninstall`, urgent ACLs, `config set retention-days`.
    /// NEVER agent-callable, even in `yolo` mode!
    HighImpactHostControl,
    /// Security-policy overrides orthogonal to `guardrails` (e.g. enabling
    /// `auth.bang-shell-session-auth`): strictly outside-operator-only AND requires OOB
    /// confirmation in EVERY guardrail mode (`standard`, `relaxed`, and `yolo`).
    AlwaysConfirmedHostControl,
    /// Changing `guardrails` mode (`standard` / `relaxed` / `yolo`).
    /// Operator ONLY; returning to `standard` directly allowed without friction.
    GuardrailsChange { target: GuardrailMode },
}

/// Decision returned by [`authorize_control_action`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthDecision {
    Allowed,
    NeedsOobConfirmation,
    Denied(RpcError),
}

/// Evaluates the exact `ADR-0004` permissions table across `standard`, `relaxed`, and `yolo`.
#[allow(clippy::too_many_lines)]
pub fn authorize_control_action(
    mode: GuardrailMode,
    action: ActionClass,
    principal: &Principal,
    has_valid_oob_confirmation: bool,
) -> AuthDecision {
    match action {
        ActionClass::OwnSessionControl => match mode {
            GuardrailMode::Standard | GuardrailMode::Relaxed => {
                if principal.is_operator() {
                    AuthDecision::Allowed
                } else {
                    AuthDecision::Denied(RpcError::new(
                        ErrorCode::GuardrailsDenied,
                        format!(
                            "action requires a verified human operator in `{mode}` mode (run from an outside operator terminal, `/callyard` in Claude, or enable local `yolo`)"
                        ),
                    ))
                }
            }
            GuardrailMode::Yolo => {
                if principal.is_operator() || principal.is_local_root() {
                    AuthDecision::Allowed
                } else {
                    AuthDecision::Denied(RpcError::new(
                        ErrorCode::Forbidden,
                        "caller is neither an operator nor an authenticated local root",
                    ))
                }
            }
        },
        ActionClass::YardControl => match mode {
            GuardrailMode::Standard | GuardrailMode::Relaxed => {
                if principal.is_operator() {
                    AuthDecision::Allowed
                } else {
                    AuthDecision::Denied(RpcError::new(
                        ErrorCode::GuardrailsDenied,
                        format!(
                            "yard control requires a verified human operator in `{mode}` mode (run from an outside operator terminal, `/callyard` in Claude, or enable local `yolo`)"
                        ),
                    ))
                }
            }
            GuardrailMode::Yolo => {
                // `M2` (`ADR-0004`): unjoined sessions are limited to their own join flow and
                // MUST NOT pause/resume or control the whole yard even in `yolo`!
                if principal.is_operator() || principal.is_joined_root() {
                    AuthDecision::Allowed
                } else if principal.is_local_root() {
                    AuthDecision::Denied(RpcError::new(
                        ErrorCode::NotJoined,
                        "unjoined session cannot run yard-wide controls (join the yard first)",
                    ))
                } else {
                    AuthDecision::Denied(RpcError::new(
                        ErrorCode::Forbidden,
                        "caller is neither an operator nor a joined local root",
                    ))
                }
            }
        },
        ActionClass::HighImpactHostControl => {
            // Host-impacting controls are ALWAYS operator-only — NEVER agent-callable even in `yolo`!
            if !principal.is_outside_operator() {
                return AuthDecision::Denied(RpcError::new(
                    ErrorCode::NotOperatorTerminal,
                    "host-impacting control requires a verified outside operator terminal (never callable by agents, even in `yolo` mode)",
                ));
            }
            match mode {
                GuardrailMode::Standard => {
                    if has_valid_oob_confirmation {
                        AuthDecision::Allowed
                    } else {
                        AuthDecision::NeedsOobConfirmation
                    }
                }
                GuardrailMode::Relaxed | GuardrailMode::Yolo => AuthDecision::Allowed,
            }
        }
        ActionClass::AlwaysConfirmedHostControl => {
            if !principal.is_outside_operator() {
                return AuthDecision::Denied(RpcError::new(
                    ErrorCode::NotOperatorTerminal,
                    "host security override requires a verified outside operator terminal (never callable by agents, even in `yolo` mode)",
                ));
            }
            if has_valid_oob_confirmation {
                AuthDecision::Allowed
            } else {
                AuthDecision::NeedsOobConfirmation
            }
        }
        ActionClass::GuardrailsChange { target } => {
            if !principal.is_outside_operator() {
                return AuthDecision::Denied(RpcError::new(
                    ErrorCode::NotOperatorTerminal,
                    "changing guardrails mode requires a verified outside operator terminal",
                ));
            }
            if target == GuardrailMode::Standard {
                // Returning to `standard` is always allowed directly without friction (`ADR-0004`).
                return AuthDecision::Allowed;
            }
            match mode {
                GuardrailMode::Standard | GuardrailMode::Relaxed => {
                    if has_valid_oob_confirmation {
                        AuthDecision::Allowed
                    } else {
                        AuthDecision::NeedsOobConfirmation
                    }
                }
                GuardrailMode::Yolo => AuthDecision::Allowed,
            }
        }
    }
}

/// Live runtime guardrail state (persisted mode + process-only cold-start `--dangerously-skip-guardrails` override).
#[derive(Debug, Clone)]
pub struct GuardrailState {
    persisted_mode: GuardrailMode,
    process_yolo_override: bool,
    forced_standard_fallback: bool,
    startup_warning: Option<String>,
}

impl GuardrailState {
    /// Evaluates cold-start `--dangerously-skip-guardrails` per `ADR-0004`:
    /// - Process-only override (never overwrites `meta.guardrails_mode`).
    /// - Requires verified operator terminal (`probe.check_current_process()`).
    /// - If unverified (e.g., agent shell or detached `ppid == 1`), refuses the flag,
    ///   starts strictly in `standard`, and records an explicit warning.
    pub fn initialize(
        store: &Store,
        dangerously_skip_guardrails: bool,
        probe: &dyn OperatorProbe,
    ) -> Result<Self, callyard_store::StoreError> {
        let persisted_mode = store.persisted_guardrails_mode()?;
        if !dangerously_skip_guardrails {
            return Ok(Self {
                persisted_mode,
                process_yolo_override: false,
                forced_standard_fallback: false,
                startup_warning: None,
            });
        }

        let verdict = probe.check_current_process();
        if verdict.is_operator_terminal {
            Ok(Self {
                persisted_mode,
                process_yolo_override: true,
                forced_standard_fallback: false,
                startup_warning: None,
            })
        } else {
            Ok(Self {
                persisted_mode,
                process_yolo_override: false,
                forced_standard_fallback: true,
                startup_warning: Some(format!(
                    "REFUSED `--dangerously-skip-guardrails` on cold start ({}); starting in `standard` mode",
                    verdict.reason
                )),
            })
        }
    }

    /// Returns the active effective guardrail mode enforced by the running daemon.
    pub const fn effective_mode(&self) -> GuardrailMode {
        if self.forced_standard_fallback {
            GuardrailMode::Standard
        } else if self.process_yolo_override {
            GuardrailMode::Yolo
        } else {
            self.persisted_mode
        }
    }

    pub const fn persisted_mode(&self) -> GuardrailMode {
        self.persisted_mode
    }

    pub const fn process_yolo_override(&self) -> bool {
        self.process_yolo_override
    }

    pub fn startup_warning(&self) -> Option<&str> {
        self.startup_warning.as_deref()
    }

    /// Persists a mode change, clears any process-only `--dangerously-skip-guardrails` override
    /// (`M3`), and immediately revokes non-standard grants when returning to `standard` (`ADR-0004`).
    ///
    /// When `consume_confirm` is `Some((cid, action_kind, binding_sha))`, consumes the OOB
    /// confirmation atomically in the EXACT same SQLite transaction as the mode change (`Low #1`).
    /// Updates in-memory guardrail state after a transactionally committed mode change (`R4-M6`).
    pub const fn commit_mode_change_in_memory(&mut self, new_mode: GuardrailMode) {
        self.persisted_mode = new_mode;
        self.forced_standard_fallback = false;
        self.process_yolo_override = false;
    }

    pub fn apply_mode_change_with_confirm(
        &mut self,
        store: &Store,
        new_mode: GuardrailMode,
        consume_confirm: Option<(&str, &str, &str)>,
        now: i64,
    ) -> Result<usize, callyard_store::StoreError> {
        let revoked = store.apply_guardrails_mode_tx(new_mode, consume_confirm, now)?;
        self.commit_mode_change_in_memory(new_mode);
        Ok(revoked)
    }

    pub fn apply_mode_change(
        &mut self,
        store: &Store,
        new_mode: GuardrailMode,
        now: i64,
    ) -> Result<usize, callyard_store::StoreError> {
        self.apply_mode_change_with_confirm(store, new_mode, None, now)
    }
}
