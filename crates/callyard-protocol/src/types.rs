//! Core domain types and identifiers for the Callyard wire protocol.

use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Current Callyard wire protocol version.
pub const PROTOCOL_VERSION: u16 = 1;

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

/// Callyard message types (1..=6) per `docs/SPEC.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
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
#[error("invalid message type `{0}` (expected 1..=6)")]
pub struct InvalidMessageType(pub u8);

impl MessageType {
    /// Numeric type code (`1`..=`6`).
    pub const fn as_u8(self) -> u8 {
        self as u8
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
            other => Err(InvalidMessageType(other)),
        }
    }
}

impl fmt::Display for MessageType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "type {}", self.as_u8())
    }
}

/// Honest per-recipient delivery lifecycle status.
///
/// `Unknown` is never automatically retried after a crash across an external I/O boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryStatus {
    Stored,
    HeldPaused,
    HeldDnd,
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_type_round_trip() {
        for code in 1..=6u8 {
            let ty = MessageType::try_from(code).expect("valid message type");
            assert_eq!(ty.as_u8(), code);
            assert_eq!(ty.to_string(), format!("type {code}"));
        }
        assert_eq!(MessageType::try_from(0), Err(InvalidMessageType(0)));
        assert_eq!(MessageType::try_from(7), Err(InvalidMessageType(7)));
    }

    #[test]
    fn unknown_delivery_never_auto_retries() {
        assert!(DeliveryStatus::Unknown.is_no_auto_retry());
        assert!(DeliveryStatus::Accepted.is_no_auto_retry());
        assert!(!DeliveryStatus::Stored.is_no_auto_retry());
        assert!(!DeliveryStatus::FailedRetryable.is_no_auto_retry());
    }

    #[test]
    fn delivery_status_serializes_as_snake_case() {
        let json = serde_json::to_string(&DeliveryStatus::FailedRetryable).expect("serialize");
        assert_eq!(json, "\"failed_retryable\"");
        let parsed: DeliveryStatus = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed, DeliveryStatus::FailedRetryable);
    }
}
