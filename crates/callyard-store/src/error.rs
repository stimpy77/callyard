//! Error types for `callyard-store`.

use std::io;

use callyard_protocol::ErrorCode;
use thiserror::Error;

/// Storage-layer error variants mapped cleanly to broker RPC error codes.
#[derive(Debug, Error)]
pub enum StoreError {
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("invalid request or state: {0}")]
    InvalidState(String),
    #[error("idempotency conflict for op_id `{op_id}`: request digest mismatch")]
    IdempotencyConflict { op_id: String },
    #[error("not found: {0}")]
    NotFound(String),
    #[error("short ID `{short_id}` has been tombstoned after purge/retention")]
    TombstonedId { short_id: String },
    #[error("member name `{name}` is already registered in the yard")]
    NameConflict { name: String },
    #[error("stale or inactive attachment `{attachment_id}`")]
    StaleAttachment { attachment_id: String },
    #[error("call ticket is missing, expired, or already consumed")]
    InvalidOrReplayedTicket,
    #[error("call ticket command hash mismatch")]
    CommandHashMismatch,
    #[error("peer PID is not a descendant of registered root PID {root_pid}")]
    PeerPidMismatch { root_pid: u32 },
    #[error("confirmation `{confirmation_id}` is missing, expired, unconfirmed, or mismatched")]
    ConfirmationInvalid { confirmation_id: String },
    #[error("forbidden: {0}")]
    Forbidden(String),
    #[error("operator terminal required: {0}")]
    NotOperatorTerminal(String),
    #[error("predecessor conversation `{conversation_id}` still has an active attachment")]
    PredecessorStillActive { conversation_id: String },
    #[error("rate limit exceeded: {0}")]
    RateLimited(String),
    #[error("reply causal depth limit exceeded ({depth} > {max_depth})")]
    CausalDepthExceeded { depth: i64, max_depth: i64 },
    #[error("too late: {0}")]
    TooLate(String),
    #[error("brb run is not active: {0}")]
    BrbInactive(String),
    #[error("injected fault: {0}")]
    InjectedFault(String),
}

impl StoreError {
    /// Maps a storage error to its canonical wire [`ErrorCode`].
    pub const fn error_code(&self) -> ErrorCode {
        match self {
            Self::InvalidState(_) => ErrorCode::BadRequest,
            Self::IdempotencyConflict { .. } => ErrorCode::IdempotencyConflict,
            Self::NotFound(_) => ErrorCode::NotFound,
            Self::TombstonedId { .. } => ErrorCode::TombstonedId,
            Self::NameConflict { .. } => ErrorCode::NameConflict,
            Self::StaleAttachment { .. } => ErrorCode::StaleAttachment,
            Self::InvalidOrReplayedTicket => ErrorCode::InvalidOrReplayedTicket,
            Self::CommandHashMismatch => ErrorCode::CommandHashMismatch,
            Self::PeerPidMismatch { .. } => ErrorCode::PeerPidMismatch,
            Self::ConfirmationInvalid { .. } => ErrorCode::ConfirmationInvalid,
            Self::Forbidden(_) => ErrorCode::Forbidden,
            Self::NotOperatorTerminal(_) => ErrorCode::NotOperatorTerminal,
            Self::PredecessorStillActive { .. } => ErrorCode::PredecessorStillActive,
            Self::RateLimited(_) => ErrorCode::RateLimited,
            Self::CausalDepthExceeded { .. } => ErrorCode::CausalDepthExceeded,
            Self::TooLate(_) => ErrorCode::TooLate,
            Self::BrbInactive(_) => ErrorCode::BrbInactive,
            Self::Sqlite(_) | Self::Json(_) | Self::Io(_) | Self::InjectedFault(_) => {
                ErrorCode::Internal
            }
        }
    }
}
