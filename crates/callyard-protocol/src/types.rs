//! Core domain types, guardrail modes, numeric wire types, and delivery state transitions.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use thiserror::Error;

/// Current Callyard wire protocol version.
pub const PROTOCOL_VERSION: u16 = 1;

/// Lifecycle state of a durable `callyard brb` (`prepare-restart`) run (`M3-03`, `ADR-0004`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrbRunStatus {
    Active,
    LaunchingThen,
    ThenLaunched,
    ThenUncertain,
    AwaitingOperator,
    Cancelled,
    Completed,
    PostBootMonitoring,
    Finished,
}

impl BrbRunStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::LaunchingThen => "launching_then",
            Self::ThenLaunched => "then_launched",
            Self::ThenUncertain => "then_uncertain",
            Self::AwaitingOperator => "awaiting_operator",
            Self::Cancelled => "cancelled",
            Self::Completed => "completed",
            Self::PostBootMonitoring => "post_boot_monitoring",
            Self::Finished => "finished",
        }
    }

    pub const fn is_open_for_replies(self) -> bool {
        matches!(self, Self::Active | Self::AwaitingOperator)
    }
}

impl FromStr for BrbRunStatus {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "active" => Ok(Self::Active),
            "launching_then" => Ok(Self::LaunchingThen),
            "then_launched" => Ok(Self::ThenLaunched),
            "then_uncertain" => Ok(Self::ThenUncertain),
            "awaiting_operator" => Ok(Self::AwaitingOperator),
            "cancelled" => Ok(Self::Cancelled),
            "completed" => Ok(Self::Completed),
            "post_boot_monitoring" => Ok(Self::PostBootMonitoring),
            "finished" => Ok(Self::Finished),
            other => Err(format!("unknown brb run status `{other}`")),
        }
    }
}

/// Per-member readiness decision within a `brb` run (`ADR-0004`, `M3-03`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrbDecision {
    Pending,
    Ready,
    Whatever,
    WaitPls,
    DepartedMidRun,
}

impl BrbDecision {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Ready => "ready",
            Self::Whatever => "whatever",
            Self::WaitPls => "wait_pls",
            Self::DepartedMidRun => "departed_mid_run",
        }
    }

    pub const fn is_ready_or_whatever(self) -> bool {
        matches!(self, Self::Ready | Self::Whatever)
    }
}

impl FromStr for BrbDecision {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "pending" => Ok(Self::Pending),
            "ready" => Ok(Self::Ready),
            "whatever" => Ok(Self::Whatever),
            "wait_pls" => Ok(Self::WaitPls),
            "departed_mid_run" => Ok(Self::DepartedMidRun),
            other => Err(format!("unknown brb decision `{other}`")),
        }
    }
}

/// Who initiated a `brb` run (`ADR-0004`: bounded `yolo` agent `brb` NEVER spoofs `operator`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrbInitiatorKind {
    Operator,
    AgentYolo,
}

impl BrbInitiatorKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Operator => "operator",
            Self::AgentYolo => "agent_yolo",
        }
    }
}

/// Classified restart cause determined from boot ID, host instance, attachment PID/start-time,
/// and daemon UUID (`SPEC.md` L81, `M3-02`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RestartCause {
    MachineReboot,
    HostQuit,
    SessionReplaced,
    ServiceRestart,
    Uncertain,
}

impl RestartCause {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MachineReboot => "machine_reboot",
            Self::HostQuit => "host_quit",
            Self::SessionReplaced => "session_replaced",
            Self::ServiceRestart => "service_restart",
            Self::Uncertain => "uncertain",
        }
    }

    pub const fn human_label(self) -> &'static str {
        match self {
            Self::MachineReboot => "machine reboot",
            Self::HostQuit => "terminal host quit",
            Self::SessionReplaced => "session replaced",
            Self::ServiceRestart => "service restart",
            Self::Uncertain => "uncertain restart",
        }
    }
}

/// Stable per-machine identifier (`UUIDv4` string), ready for `@name@machine` federation.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct MachineId(pub String);

/// Broker-owned canonical conversation identifier (`UUIDv7` string).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ConversationId(pub String);

/// Monotonic membership epoch per conversation.
///
/// Replies and registry events bind strictly to `(ConversationId, MembershipEpoch)`
/// so renaming or transferring a name never routes a reply to a different member.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct MembershipEpoch(pub i64);

/// Monotonic attachment generation per live running process.
///
/// Used to fence competing windows attached to the same conversation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct AttachmentGen(pub i64);

/// Operator guardrail strictness mode (`ADR-0004`).
///
/// Switching into `Relaxed` or `Yolo` is always an operator-only action and never
/// extends to remote `M7` federated peers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardrailMode {
    /// Default: hybrid operator gating + OOB confirmation for high-impact actions.
    #[default]
    Standard,
    /// Keeps agent-vs-operator separation while skipping extra OOB popups on operator terminals.
    Relaxed,
    /// Explicit opt-in bounded local YOLO mode (`--dangerously-skip-guardrails`).
    Yolo,
}

#[derive(Debug, Error, PartialEq, Eq)]
#[error("invalid guardrail mode `{0}` (expected `standard`, `relaxed`, or `yolo`)")]
pub struct InvalidGuardrailMode(pub String);

impl GuardrailMode {
    /// Canonical lowercase mode identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::Relaxed => "relaxed",
            Self::Yolo => "yolo",
        }
    }

    /// Visible banner badge shown in `list`, `watch`, and `doctor` when non-standard.
    pub const fn status_badge(self) -> Option<&'static str> {
        match self {
            Self::Standard => None,
            Self::Relaxed => Some("[GUARDRAILS: RELAXED]"),
            Self::Yolo => Some("[GUARDRAILS: YOLO]"),
        }
    }
}

impl fmt::Display for GuardrailMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for GuardrailMode {
    type Err = InvalidGuardrailMode;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "standard" | "default" => Ok(Self::Standard),
            "relaxed" => Ok(Self::Relaxed),
            "yolo" => Ok(Self::Yolo),
            other => Err(InvalidGuardrailMode(other.to_string())),
        }
    }
}

/// Callyard message types (`1..=6`) per `docs/SPEC.md`.
///
/// Serializes and deserializes on the wire as its integer code (`1`..=`6`), never as a word.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum MessageType {
    /// Type 1: informational FYI (no auto-acknowledgement).
    Fyi = 1,
    /// Type 2: actionable request expecting a reply.
    Request = 2,
    /// Type 3: reply linked to a parent message or event.
    Reply = 3,
    /// Type 4: human alert (notification, not peer mail).
    Alert = 4,
    /// Type 5: human operator notice (e.g., `brb` restart countdown).
    Operator = 5,
    /// Type 6: registry event (e.g., `join`).
    Event = 6,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum InvalidMessageType {
    #[error("invalid message type `{0}` (expected 1..=6)")]
    OutOfRange(u8),
    #[error("message type `{0}` cannot be sent via `callyard send` (allowed: 1..=3)")]
    NotSendable(u8),
}

impl MessageType {
    /// Numeric type code (`1`..=`6`).
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Returns `true` if agents may specify this type on `callyard send --type` (`1..=3`).
    ///
    /// Types `4` (alert), `5` (operator), and `6` (event) are broker-originated or
    /// dedicated commands (`callyard alert`, `callyard brb`) and cannot be forged via `send`.
    pub const fn is_sendable(self) -> bool {
        matches!(self, Self::Fyi | Self::Request | Self::Reply)
    }

    /// Parses a message type allowed for `callyard send --type` (`1..=3`).
    pub fn try_sendable(value: u8) -> Result<Self, InvalidMessageType> {
        let ty = Self::try_from(value)?;
        if ty.is_sendable() {
            Ok(ty)
        } else {
            Err(InvalidMessageType::NotSendable(value))
        }
    }

    /// Short human-readable label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Fyi => "FYI",
            Self::Request => "request",
            Self::Reply => "reply",
            Self::Alert => "alert",
            Self::Operator => "operator",
            Self::Event => "event",
        }
    }

    /// Corresponding `--doc` topic key.
    pub const fn doc_topic(self) -> &'static str {
        match self {
            Self::Fyi => "type:1",
            Self::Request => "type:2",
            Self::Reply => "type:3",
            Self::Alert => "type:4",
            Self::Operator => "type:5",
            Self::Event => "type:6",
        }
    }
}

impl Serialize for MessageType {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u8(self.as_u8())
    }
}

impl<'de> Deserialize<'de> for MessageType {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct MessageTypeVisitor;

        impl de::Visitor<'_> for MessageTypeVisitor {
            type Value = MessageType;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("an integer message type code in 1..=6")
            }

            fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
                let code = u8::try_from(value)
                    .map_err(|_| E::custom(format!("message type `{value}` out of range 1..=6")))?;
                MessageType::try_from(code).map_err(E::custom)
            }

            fn visit_i64<E: de::Error>(self, value: i64) -> Result<Self::Value, E> {
                let code = u8::try_from(value)
                    .map_err(|_| E::custom(format!("message type `{value}` out of range 1..=6")))?;
                MessageType::try_from(code).map_err(E::custom)
            }
        }

        deserializer.deserialize_u8(MessageTypeVisitor)
    }
}

impl TryFrom<u8> for MessageType {
    type Error = InvalidMessageType;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Fyi),
            2 => Ok(Self::Request),
            3 => Ok(Self::Reply),
            4 => Ok(Self::Alert),
            5 => Ok(Self::Operator),
            6 => Ok(Self::Event),
            other => Err(InvalidMessageType::OutOfRange(other)),
        }
    }
}

impl fmt::Display for MessageType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "type {}", self.as_u8())
    }
}

/// Independent hold flags tracked orthogonally to [`DeliveryStatus`] (`ADR-0004`).
///
/// Storing holds as separate flags (rather than duplicating them as status variants)
/// guarantees clearing `pause` can never release `dnd`-held mail or transiently expose
/// a held delivery as claimable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct HoldFlags {
    pub paused: bool,
    pub dnd: bool,
}

impl HoldFlags {
    /// Returns `true` if any hold currently prevents delivery dispatch.
    pub const fn is_held(self) -> bool {
        self.paused || self.dnd
    }

    /// Returns `true` if `callyard resume --drop-held` should drop a `Stored` delivery
    /// with these flags. By default only `paused`-held deliveries without `dnd` are dropped
    /// unless `include_dnd` is explicitly set.
    pub const fn should_drop_on_resume(self, include_dnd: bool) -> bool {
        if include_dnd {
            self.paused || self.dnd
        } else {
            self.paused && !self.dnd
        }
    }
}

/// Honest per-recipient transport delivery lifecycle status (`ADR-0004`).
///
/// - Holds (`pause` and `dnd`) are tracked independently via [`HoldFlags`] so display state
///   is derived cleanly without duplicate state machines.
/// - `Unknown` is never automatically retried after a crash across an external I/O boundary.
/// - `Claimed` crashes safely recover back to `Stored` (no native I/O occurred).
/// - `Stored → Replied` supports inbox-only retrieval handoffs.
/// - `Unknown → Accepted` is permitted ONLY on an authenticated, attempt-bound native
///   observation (preserving the original uncertain attempt record alongside the observation).
/// - `Replied`, `Expired`, and `Dropped` are terminal so late callbacks never erase evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryStatus {
    Stored,
    Claimed,
    Attempting,
    Accepted,
    Replied,
    Expired,
    Unknown,
    FailedRetryable,
    Dropped,
}

impl DeliveryStatus {
    /// Returns `true` if this status must never be automatically resent.
    pub const fn is_no_auto_retry(self) -> bool {
        matches!(
            self,
            Self::Accepted | Self::Replied | Self::Expired | Self::Unknown | Self::Dropped
        )
    }

    /// Returns `true` if a worker may claim this delivery given its [`HoldFlags`].
    pub const fn is_claimable(self, holds: HoldFlags) -> bool {
        matches!(self, Self::Stored) && !holds.is_held()
    }

    /// Derives the human-readable status label combining transport state and [`HoldFlags`].
    ///
    /// Never renders `Accepted` as "seen" or "read".
    pub const fn display_label(self, holds: HoldFlags) -> &'static str {
        if matches!(self, Self::Stored) {
            return match (holds.paused, holds.dnd) {
                (true, true) => "held (paused+dnd)",
                (true, false) => "held (paused)",
                (false, true) => "held (dnd)",
                (false, false) => "stored",
            };
        }
        match self {
            Self::Stored => "stored",
            Self::Claimed => "claimed",
            Self::Attempting => "attempting",
            Self::Accepted => "accepted",
            Self::Replied => "replied",
            Self::Expired => "expired",
            Self::Unknown => "unknown",
            Self::FailedRetryable => "failed_retryable",
            Self::Dropped => "dropped",
        }
    }

    /// Returns `true` if transitioning from `self` to `next` is legal under `ADR-0004`.
    pub const fn can_transition_to(self, next: Self) -> bool {
        match self {
            // `Stored -> Replied` supports inbox-only retrieval handoff (`SPEC.md` L48-L50).
            Self::Stored => matches!(
                next,
                Self::Claimed | Self::Replied | Self::Expired | Self::Dropped
            ),
            // Safe crash recovery before native I/O returns `Claimed` to `Stored`.
            Self::Claimed => matches!(
                next,
                Self::Attempting | Self::Stored | Self::Expired | Self::Dropped
            ),
            // Correlated reply can arrive before the worker finishes committing its callback;
            // explicit pre-queue failure after recipient left drops atomically in one transaction.
            Self::Attempting => matches!(
                next,
                Self::Accepted
                    | Self::FailedRetryable
                    | Self::Unknown
                    | Self::Replied
                    | Self::Dropped
            ),
            Self::FailedRetryable => matches!(next, Self::Stored | Self::Expired | Self::Dropped),
            Self::Accepted => matches!(next, Self::Replied),
            // `Unknown -> Accepted` requires an authenticated, attempt-bound native observation
            // preserving the original uncertain attempt; `Unknown -> Replied` records a reply.
            Self::Unknown => matches!(next, Self::Accepted | Self::Replied),
            // Terminal states: late callbacks must never overwrite `Replied`, `Expired`, or `Dropped`.
            Self::Replied | Self::Expired | Self::Dropped => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guardrail_mode_parsing_and_badges() {
        assert_eq!(GuardrailMode::default(), GuardrailMode::Standard);
        assert_eq!(GuardrailMode::Standard.status_badge(), None);
        assert_eq!(
            GuardrailMode::Relaxed.status_badge(),
            Some("[GUARDRAILS: RELAXED]")
        );
        assert_eq!(
            GuardrailMode::Yolo.status_badge(),
            Some("[GUARDRAILS: YOLO]")
        );
        assert_eq!("standard".parse(), Ok(GuardrailMode::Standard));
        assert_eq!("relaxed".parse(), Ok(GuardrailMode::Relaxed));
        assert_eq!("YOLO".parse(), Ok(GuardrailMode::Yolo));
        assert!("bogus".parse::<GuardrailMode>().is_err());
    }

    #[test]
    fn message_type_round_trip_and_numeric_json() {
        for code in 1..=6u8 {
            let ty = MessageType::try_from(code).expect("valid message type");
            assert_eq!(ty.as_u8(), code);
            assert_eq!(ty.to_string(), format!("type {code}"));

            let wire = serde_json::to_string(&ty).expect("serialize numeric");
            assert_eq!(wire, code.to_string());
            let decoded: MessageType = serde_json::from_str(&wire).expect("deserialize numeric");
            assert_eq!(decoded, ty);
        }
        assert_eq!(
            MessageType::try_from(0),
            Err(InvalidMessageType::OutOfRange(0))
        );
        assert_eq!(
            MessageType::try_from(7),
            Err(InvalidMessageType::OutOfRange(7))
        );
        assert!(serde_json::from_str::<MessageType>("\"Request\"").is_err());
        assert!(serde_json::from_str::<MessageType>("0").is_err());
        assert!(serde_json::from_str::<MessageType>("7").is_err());
        assert!(serde_json::from_str::<MessageType>("-1").is_err());
    }

    #[test]
    fn sendable_message_types_limited_to_1_through_3() {
        assert_eq!(MessageType::try_sendable(1), Ok(MessageType::Fyi));
        assert_eq!(MessageType::try_sendable(2), Ok(MessageType::Request));
        assert_eq!(MessageType::try_sendable(3), Ok(MessageType::Reply));
        assert_eq!(
            MessageType::try_sendable(0),
            Err(InvalidMessageType::OutOfRange(0))
        );
        assert_eq!(
            MessageType::try_sendable(4),
            Err(InvalidMessageType::NotSendable(4))
        );
        assert_eq!(
            MessageType::try_sendable(5),
            Err(InvalidMessageType::NotSendable(5))
        );
        assert_eq!(
            MessageType::try_sendable(6),
            Err(InvalidMessageType::NotSendable(6))
        );
    }

    #[test]
    fn delivery_state_transitions_and_orthogonal_holds() {
        assert!(DeliveryStatus::Unknown.is_no_auto_retry());
        assert!(DeliveryStatus::Accepted.is_no_auto_retry());
        assert!(!DeliveryStatus::Stored.is_no_auto_retry());
        assert!(!DeliveryStatus::FailedRetryable.is_no_auto_retry());

        // Crash recovery, inbox-only reply, attempt-bound observation & reply preservation
        assert!(DeliveryStatus::Stored.can_transition_to(DeliveryStatus::Replied));
        assert!(DeliveryStatus::Claimed.can_transition_to(DeliveryStatus::Stored));
        assert!(DeliveryStatus::Attempting.can_transition_to(DeliveryStatus::Unknown));
        assert!(DeliveryStatus::Attempting.can_transition_to(DeliveryStatus::Replied));
        assert!(DeliveryStatus::Unknown.can_transition_to(DeliveryStatus::Accepted));
        assert!(DeliveryStatus::Unknown.can_transition_to(DeliveryStatus::Replied));
        assert!(DeliveryStatus::Accepted.can_transition_to(DeliveryStatus::Replied));

        // Unknown must never re-enter retry or submission states
        assert!(!DeliveryStatus::Unknown.can_transition_to(DeliveryStatus::Stored));
        assert!(!DeliveryStatus::Unknown.can_transition_to(DeliveryStatus::Claimed));
        assert!(!DeliveryStatus::Unknown.can_transition_to(DeliveryStatus::Attempting));

        // Terminal states cannot be overwritten by late callbacks
        assert!(!DeliveryStatus::Replied.can_transition_to(DeliveryStatus::Unknown));
        assert!(!DeliveryStatus::Replied.can_transition_to(DeliveryStatus::Accepted));

        // Orthogonal 4-way pause/dnd hold matrix
        let none = HoldFlags {
            paused: false,
            dnd: false,
        };
        let paused_only = HoldFlags {
            paused: true,
            dnd: false,
        };
        let dnd_only = HoldFlags {
            paused: false,
            dnd: true,
        };
        let both = HoldFlags {
            paused: true,
            dnd: true,
        };

        assert!(DeliveryStatus::Stored.is_claimable(none));
        assert!(!DeliveryStatus::Stored.is_claimable(paused_only));
        assert!(!DeliveryStatus::Stored.is_claimable(dnd_only));
        assert!(!DeliveryStatus::Stored.is_claimable(both));

        assert_eq!(DeliveryStatus::Stored.display_label(none), "stored");
        assert_eq!(
            DeliveryStatus::Stored.display_label(paused_only),
            "held (paused)"
        );
        assert_eq!(DeliveryStatus::Stored.display_label(dnd_only), "held (dnd)");
        assert_eq!(
            DeliveryStatus::Stored.display_label(both),
            "held (paused+dnd)"
        );

        // Clearing pause while DND is active leaves delivery held, never claimable
        let after_resume = HoldFlags {
            paused: false,
            ..both
        };
        assert!(!DeliveryStatus::Stored.is_claimable(after_resume));

        // resume --drop-held vs --drop-held --include-dnd
        assert!(paused_only.should_drop_on_resume(false));
        assert!(!dnd_only.should_drop_on_resume(false));
        assert!(!both.should_drop_on_resume(false));
        assert!(both.should_drop_on_resume(true));
        assert!(dnd_only.should_drop_on_resume(true));
    }

    #[test]
    fn delivery_status_serializes_as_snake_case() {
        let json = serde_json::to_string(&DeliveryStatus::FailedRetryable).expect("serialize");
        assert_eq!(json, "\"failed_retryable\"");
        let parsed: DeliveryStatus = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed, DeliveryStatus::FailedRetryable);
    }
}
