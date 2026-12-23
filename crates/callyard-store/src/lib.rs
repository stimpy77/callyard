//! SQLite storage layer (`WAL`, `synchronous=FULL`, `foreign_keys=ON`, macOS `fullfsync`)
//! for Callyard (`M2a-02`).

pub mod brb_store;
pub mod error;
pub mod m4_store;
pub mod migrations;
pub mod store;

pub use brb_store::{
    BrbReplyOutcome, BrbReplyParams, BrbStartParams, BrbThenGrant, DEFAULT_BRB_WAIT_SECS,
    DEFAULT_POST_BOOT_MONITOR_SECS, HostAttachmentRecord, PostBootOperatorSummary,
    ReconnectNoticeOutcome, parse_brb_reply_decision,
};
pub use error::StoreError;
pub use m4_store::{
    ALERT_COALESCE_WINDOW_SECS, AlertConfig, AlertPlanOutcome, AlertRecord, AlertRecoveryReport,
    AttachmentStateUpdate, DEFAULT_OWED_REMINDER_SECS, DndOutcome, FiredOwedReminder,
    GLOBAL_URGENT_RATE_CAP_PER_MIN, MAX_OWED_RESPONSE_BYTES, OwedListPage, OwedQueryScope,
    PendingAlertDispatch, PlanAlertParams, WatchSnapshotData,
};
pub use migrations::{DEFAULT_RETENTION_DAYS, DurabilityReport, SCHEMA_VERSION, StoreConfig};
pub use store::{
    AttachmentRecord, ClaimedDelivery, CreateMessageParams, CreatedMessage,
    DEFAULT_BROADCAST_TTL_SECS, DEFAULT_CALL_TICKET_TTL_SECS, DEFAULT_CONFIRMATION_TTL_SECS,
    DEFAULT_EVENT_TTL_SECS, DEFAULT_GONE_AFTER_DAYS, DEFAULT_IDEMPOTENCY_TTL_SECS, DeliveryLane,
    DeliveryRecord, IdempotentOutcome, InboxPage, JoinedOutcome, MembershipRecord, PauseOutcome,
    RateLimitPolicy, RecordedReply, RecoveryReport, RegisterSessionParams, RegisteredAttachment,
    ResumeOutcome, SessionEndOutcome, ShownMessageRecord, Store, TicketConsumeResult,
};
