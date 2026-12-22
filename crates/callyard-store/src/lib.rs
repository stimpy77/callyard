//! SQLite storage layer (`WAL`, `synchronous=FULL`, `foreign_keys=ON`, macOS `fullfsync`)
//! for Callyard (`M2a-02`).

pub mod error;
pub mod migrations;
pub mod store;

pub use error::StoreError;
pub use migrations::{DEFAULT_RETENTION_DAYS, DurabilityReport, SCHEMA_VERSION, StoreConfig};
pub use store::{
    AttachmentRecord, ClaimedDelivery, CreateMessageParams, CreatedMessage,
    DEFAULT_BROADCAST_TTL_SECS, DEFAULT_CALL_TICKET_TTL_SECS, DEFAULT_CONFIRMATION_TTL_SECS,
    DEFAULT_EVENT_TTL_SECS, DEFAULT_GONE_AFTER_DAYS, DEFAULT_IDEMPOTENCY_TTL_SECS, DeliveryLane,
    DeliveryRecord, IdempotentOutcome, InboxPage, JoinedOutcome, MembershipRecord, PauseOutcome,
    RateLimitPolicy, RecordedReply, RecoveryReport, RegisterSessionParams, RegisteredAttachment,
    ResumeOutcome, SessionEndOutcome, ShownMessageRecord, Store, TicketConsumeResult,
};
