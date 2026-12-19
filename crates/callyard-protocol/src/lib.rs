//! Core protocol types, name validation, message formatting, and embedded `--doc` catalog.
//!
//! This crate intentionally has no OS-UI or runtime I/O dependencies so it can be
//! shared cleanly across the daemon, CLI, hooks, and tests.

pub mod docs;
pub mod format;
pub mod name;
pub mod types;

pub use docs::{DocTopic, list_doc_topics, render_doc};
pub use format::{
    DEFAULT_INLINE_BODY_LIMIT, format_incoming_message, format_join_event, format_operator_notice,
    sanitize_inline_text, truncate_body_preview,
};
pub use name::{
    NameError, RecipientTarget, parse_recipient_token, validate_member_name, wildcard_matches,
};
pub use types::{
    AttachmentGen, ConversationId, DeliveryStatus, MachineId, MembershipEpoch, MessageType,
    PROTOCOL_VERSION,
};
