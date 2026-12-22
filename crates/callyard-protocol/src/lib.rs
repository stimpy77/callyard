//! Core protocol types, name/ID validation, message formatting, and embedded `--doc` catalog.
//!
//! This crate intentionally has no OS-UI or runtime I/O dependencies so it can be
//! shared cleanly across the daemon, CLI, hooks, and tests.

pub mod docs;
pub mod format;
pub mod name;
pub mod rpc;
pub mod types;

pub use docs::{DocTopic, list_doc_topics, render_doc};
pub use format::{
    CONTINUATION_PREFIX, DEFAULT_INLINE_BODY_LIMIT, MAX_INLINE_RECIPIENTS, MAX_JOIN_DESC_BYTES,
    format_agent_brb_notice, format_incoming_message, format_join_event, format_operator_notice,
    indent_continuation_lines, sanitize_inline_text, truncate_body_preview,
};
pub use name::{
    NameError, RecipientTarget, parse_recipient_token, parse_short_id, validate_member_name,
    wildcard_matches,
};
pub use rpc::{
    CallerClaim, ErrorCode, EventCmdPolicy, EventCommandSpec, EventLogEntry, EventStreamPacket,
    FrameError, InboxItem, IsolationBoundary, MAX_FRAME_BYTES, MemberSummary,
    PendingConfirmationPrompt, PluginAckRequest, PluginCmdRequest, PluginCmdResponse,
    PluginHelloRequest, PluginHelloResponse, PluginOutboundEvent, RecipientDeliveryView,
    ReclaimCandidate, RetentionSweepSummary, RpcError, RpcMethod, RpcRequest, RpcResponse,
    RpcResult, canonical_command_sha256, canonical_request_digest, classify_isolation, read_frame,
    sha256_hex, write_frame,
};
pub use types::{
    AttachmentGen, ConversationId, DeliveryStatus, GuardrailMode, HoldFlags, InvalidGuardrailMode,
    InvalidMessageType, MachineId, MembershipEpoch, MessageType, PROTOCOL_VERSION,
};
