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
    build_brb_cancel_body, build_brb_countdown_body, build_brb_welcome_back_body,
    build_unplanned_restart_body, format_agent_brb_notice, format_brb_cancel_notice,
    format_brb_notice, format_brb_welcome_back, format_incoming_message, format_join_event,
    format_message_envelope, format_operator_incoming_message, format_operator_notice,
    format_safe_resume_cmd, format_unplanned_restart_notice, indent_continuation_lines,
    sanitize_inline_text, truncate_body_preview,
};
pub use name::{
    NameError, RESERVED_BROADCAST_NAME, RESERVED_OPERATOR_NAME, RESERVED_SYSTEM_NAME,
    RecipientTarget, parse_recipient_token, parse_short_id, validate_group_name,
    validate_member_name, wildcard_matches,
};
pub use rpc::{
    AlertRecordView, BrbMemberView, BrbRunView, CallerClaim, CompanionTrustView,
    ConfirmationDecisionKind, ConfirmationDetailView, ConfirmationSummaryView, ErrorCode,
    EventCmdPolicy, EventCommandSpec, EventLogEntry, EventStreamPacket, ExpectedMemberMove,
    FocusedWindowHint, FrameError, GroupSummary, InboxItem, IsolationBoundary, MAX_FRAME_BYTES,
    MemberSummary, OperatorMailboxEntryView, OwedObligationState, OwedObligationView,
    PendingConfirmationPrompt, PendingFallbackMailItem, PluginAckRequest, PluginCmdRequest,
    PluginCmdResponse, PluginHelloRequest, PluginHelloResponse, PluginOutboundEvent, PurgeSummary,
    RecipientDeliveryView, RecipientPreviewView, ReclaimCandidate, ResolvedRecipientSummary,
    RetentionSweepSummary, RpcError, RpcMethod, RpcRequest, RpcResponse, RpcResult,
    SelfCheckHarnessEntry, SelfCheckReport, TelemetryConfigView, WatchSnapshot,
    canonical_command_sha256, canonical_request_digest, classify_isolation, read_frame, sha256_hex,
    write_frame,
};
pub use types::{
    AttachmentGen, BrbDecision, BrbInitiatorKind, BrbRunStatus, ConversationId, DeliveryStatus,
    GuardrailMode, HoldFlags, InvalidGuardrailMode, InvalidMessageType, MachineId, MembershipEpoch,
    MessageType, PROTOCOL_VERSION, RestartCause,
};
