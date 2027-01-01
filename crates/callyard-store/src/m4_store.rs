//! Transactional SQLite persistence for Milestone M4:
//! - Per-member Do Not Disturb (`HoldFlags::dnd` orthogonal to `HoldFlags::paused`, `M4-03`)
//! - Open Type-2 `request_obligations` tracking, per-principal ACL `owed` queries, and single
//!   sleep-aware reminder dispatch with pre-submit reply recheck (`M4-04`, `ADR-0004`)
//! - Human `alerts` audit, 10s per-conversation coalescing, 3/min global urgent rate cap,
//!   mute, urgent allowlist, quiet hours, alert config, and stale-surface-safe click-to-focus (`M4-02`)

use callyard_protocol::{
    AlertRecordView, BrbRunView, ConfirmationSummaryView, DeliveryStatus, EventLogEntry,
    GroupSummary, GuardrailMode, HoldFlags, MemberSummary, OperatorMailboxEntryView,
    OwedObligationState, OwedObligationView, format_safe_resume_cmd, sanitize_inline_text,
    sha256_hex, truncate_body_preview,
};
use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};
use uuid::Uuid;

use crate::error::StoreError;
use crate::store::{Store, allocate_short_id_tx};

/// Per-conversation alert coalescing window in seconds (`M4-02`).
pub const ALERT_COALESCE_WINDOW_SECS: i64 = 10;

/// Global rolling-minute cap on delivered urgent alerts (`M4-02`: 3/min).
pub const GLOBAL_URGENT_RATE_CAP_PER_MIN: i64 = 3;

/// Default delay (in awake seconds) after non-approval-pending Type-2 delivery before a single
/// sleep-aware reminder is eligible to fire (`M4-04`: 30 minutes).
pub const DEFAULT_OWED_REMINDER_SECS: u64 = 1800;

/// Maximum serialized byte budget for a `callyard owed` response so frames stay far below the
/// 1 MiB UDS JSON-RPC wire cap (`Add-M3`).
pub const MAX_OWED_RESPONSE_BYTES: usize = 256 * 1024;

/// Maximum serialized byte budget for the `open_owed` slice embedded in `WatchSnapshot`.
const MAX_WATCH_OWED_BYTES: usize = 128 * 1024;
/// Maximum serialized byte budget for the `members` slice embedded in `WatchSnapshot`.
const MAX_WATCH_MEMBERS_BYTES: usize = 128 * 1024;

/// Paginated/bounded result of `list_owed_obligations` (`Add-M3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwedListPage {
    pub items: Vec<OwedObligationView>,
    pub total_count: usize,
    pub truncated: bool,
}

/// Durable background alert dispatch payload claimed from SQLite `alerts` (`Add-H2`, `Add-H3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingAlertDispatch {
    pub alert_id: String,
    pub sender_conv_id: Option<String>,
    pub sender_name: String,
    pub urgent: bool,
    pub clean_body: String,
    pub target_resume_cmd: Option<String>,
}

/// Startup recovery summary for durable alert dispatches (`Add-H2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AlertRecoveryReport {
    pub marked_uncertain: usize,
    pub pending_queued: usize,
}

/// Outcome of enabling, clearing, expiring, or inspecting per-member DND (`M4-03`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DndOutcome {
    pub conversation_id: String,
    pub membership_epoch: i64,
    pub member_name: String,
    pub active: bool,
    pub dnd_until: Option<i64>,
    pub held_count: usize,
    pub released_count: usize,
    pub expired_count: usize,
    pub paused_preserved_count: usize,
}

/// Caller ACL scope for `callyard owed` (`ADR-0004`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwedQueryScope {
    /// Verified operator terminal sees all yard obligations.
    OperatorAll,
    /// Joined root sees ONLY obligations where it is sender or recipient.
    MemberSelf { conversation_id: String, epoch: i64 },
}

/// Outcome of updating an active attachment's state (`M4-04`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttachmentStateUpdate {
    /// Whether the targeted active attachment existed.
    pub exists: bool,
    /// Whether the attachment's stored state actually transitioned.
    pub state_changed: bool,
    /// Number of open Type-2 obligations newly armed with `reminder_due_at`.
    pub armed_owed_reminders: usize,
}

/// Metadata for a single fired Type-2 owed reminder (`M4-04`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FiredOwedReminder {
    pub parent_msg_id: String,
    pub parent_short_id: String,
    pub reminder_msg_id: String,
    pub reminder_short_id: String,
    pub recipient_conv_id: String,
    pub recipient_epoch: i64,
    pub recipient_name: String,
}

/// Outcome of an operator-initiated immediate owed reminder ("nag").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NaggedOwedResult {
    pub parent_msg_id: String,
    pub parent_short_id: String,
    pub reminder_msg_id: String,
    pub reminder_short_id: String,
    pub recipient_conv_id: String,
    pub recipient_epoch: i64,
    pub recipient_name: String,
    pub held: bool,
}

/// Outcome of an operator-initiated dismissal of one or more open owed obligations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DismissedOwedResult {
    pub parent_msg_id: String,
    pub short_id: String,
    pub dismissed_count: usize,
    pub dismissed_recipients: Vec<String>,
    pub in_flight_reminders: usize,
}

/// Stored alert configuration (`meta` keys added in V4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertConfig {
    pub urgent_sound: String,
    pub paired_audio_fallback: bool,
    pub muted: bool,
    pub muted_until: Option<i64>,
    pub quiet_hours_spec: Option<String>,
    pub quiet_hours_tz_offset_mins: Option<i32>,
    pub owed_reminder_secs: u64,
}

/// Full stored alert record used for stale-surface-safe click-to-focus verification (`M4-02`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertRecord {
    pub alert_id: String,
    pub sender_conv_id: Option<String>,
    pub sender_epoch: Option<i64>,
    pub sender_name: String,
    pub urgency: String,
    pub message: String,
    pub target_attachment_id: Option<String>,
    pub target_attachment_gen: Option<i64>,
    pub target_host_kind: Option<String>,
    pub target_host_instance: Option<String>,
    pub target_host_surface: Option<String>,
    pub target_resume_cmd: Option<String>,
    pub route_taken: String,
    pub suppressed_reason: Option<String>,
    pub coalesced_count: i64,
    pub created_at: i64,
}

/// Parameters for planning and persisting a human alert (`callyard alert`).
#[derive(Debug, Clone)]
pub struct PlanAlertParams {
    pub sender_conv_id: Option<String>,
    pub sender_epoch: Option<i64>,
    pub sender_name: String,
    pub is_operator: bool,
    pub urgent: bool,
    pub message: String,
    pub quiet_hours_active: bool,
    pub now: i64,
}

/// Result of transactional alert policy evaluation & persistence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertPlanOutcome {
    pub alert_id: String,
    pub should_deliver: bool,
    pub coalesced: bool,
    pub coalesced_count: i64,
    pub suppressed_reason: Option<String>,
    pub quiet_hours_silenced: bool,
    pub target_host_kind: Option<String>,
    pub target_host_instance: Option<String>,
    pub target_host_surface: Option<String>,
    pub target_resume_cmd: Option<String>,
}

/// Consistent read-only transactional snapshot for `callyard watch` & Companion (`M4`/`M4.5a`).
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone)]
pub struct WatchSnapshotData {
    pub machine_id: String,
    pub persisted_guardrails_mode: GuardrailMode,
    pub paused: bool,
    pub pause_reason: Option<String>,
    pub alert_config: AlertConfig,
    pub members: Vec<MemberSummary>,
    pub total_members: usize,
    pub members_truncated: bool,
    pub open_owed: Vec<OwedObligationView>,
    pub total_open_owed: usize,
    pub open_owed_truncated: bool,
    pub active_brb: Option<BrbRunView>,
    pub recent_alerts: Vec<AlertRecordView>,
    pub alerts_truncated: bool,
    pub recent_events: Vec<EventLogEntry>,
    pub latest_seq: i64,
    pub groups: Vec<GroupSummary>,
    pub total_groups: usize,
    pub groups_truncated: bool,
    pub pending_confirmations: Vec<ConfirmationSummaryView>,
    pub total_pending_confirmations: usize,
    pub pending_confirmations_truncated: bool,
    pub operator_mailbox: Vec<OperatorMailboxEntryView>,
    pub operator_mailbox_truncated: bool,
    pub unread_operator_replies: usize,
    pub attention_total_count: usize,
    pub companion_trusted: bool,
}

fn parse_obligation_state(raw: &str) -> OwedObligationState {
    match raw {
        "replied" => OwedObligationState::Replied,
        "closed_unreplied" => OwedObligationState::ClosedUnreplied,
        _ => OwedObligationState::Open,
    }
}

fn parse_delivery_status_lossy(raw: &str) -> DeliveryStatus {
    match raw {
        "stored" => DeliveryStatus::Stored,
        "claimed" => DeliveryStatus::Claimed,
        "attempting" => DeliveryStatus::Attempting,
        "accepted" => DeliveryStatus::Accepted,
        "replied" => DeliveryStatus::Replied,
        "expired" => DeliveryStatus::Expired,
        "failed_retryable" => DeliveryStatus::FailedRetryable,
        "dropped" => DeliveryStatus::Dropped,
        _ => DeliveryStatus::Unknown,
    }
}

/// Closes any `open` `request_obligations` whose underlying delivery has become `expired` or
/// `dropped`, or whose parent Type-2 message TTL has elapsed without a reply (`M4-04`).
pub(crate) fn sync_closed_request_obligations_tx(
    tx: &Transaction<'_>,
    now: i64,
) -> Result<usize, StoreError> {
    let mut closed = 0usize;
    closed += tx.execute(
        "UPDATE request_obligations
         SET state = 'closed_unreplied',
             closed_reason = COALESCE(closed_reason, 'expired'),
             reminder_due_at = NULL,
             updated_at = ?1
         WHERE state = 'open'
           AND (
               EXISTS (
                   SELECT 1 FROM deliveries d
                   WHERE d.msg_id = request_obligations.msg_id
                     AND d.recipient_conv_id = request_obligations.recipient_conv_id
                     AND d.recipient_epoch = request_obligations.recipient_epoch
                     AND d.status = 'expired'
               )
               OR EXISTS (
                   SELECT 1 FROM messages m
                   WHERE m.msg_id = request_obligations.msg_id
                     AND m.expires_at <= ?1
               )
           )",
        [now],
    )?;
    closed += tx.execute(
        "UPDATE request_obligations
         SET state = 'closed_unreplied',
             closed_reason = COALESCE(closed_reason, 'dropped'),
             reminder_due_at = NULL,
             updated_at = ?1
         WHERE state = 'open'
           AND EXISTS (
               SELECT 1 FROM deliveries d
               WHERE d.msg_id = request_obligations.msg_id
                 AND d.recipient_conv_id = request_obligations.recipient_conv_id
                 AND d.recipient_epoch = request_obligations.recipient_epoch
                 AND d.status = 'dropped'
           )",
        [now],
    )?;
    closed += tx.execute(
        "UPDATE request_obligations
         SET state = 'closed_unreplied',
             closed_reason = COALESCE(closed_reason, 'member_gone'),
             reminder_due_at = NULL,
             updated_at = ?1
         WHERE state = 'open'
           AND EXISTS (
               SELECT 1 FROM memberships m
               WHERE m.conversation_id = request_obligations.recipient_conv_id
                 AND m.epoch = request_obligations.recipient_epoch
                 AND m.status = 'gone'
           )",
        [now],
    )?;
    closed += tx.execute(
        "UPDATE request_obligations
         SET state = 'closed_unreplied',
             closed_reason = COALESCE(closed_reason, 'member_left'),
             reminder_due_at = NULL,
             updated_at = ?1
         WHERE state = 'open'
           AND NOT EXISTS (
               SELECT 1 FROM memberships m
               WHERE m.conversation_id = request_obligations.recipient_conv_id
                 AND m.epoch = request_obligations.recipient_epoch
                 AND m.status IN ('active', 'offline', 'gone')
           )",
        [now],
    )?;
    Ok(closed)
}

/// Starts the sleep-aware Type-2 reminder clock ONLY after a non-approval-pending delivery reaches
/// `accepted` (`Codex M2b–M4`, `M4-04`). Never starts the clock if the active attachment is
/// `waiting_approval` or if the delivery previously entered `unknown`.
pub(crate) fn start_owed_reminder_clock_tx(
    tx: &Transaction<'_>,
    delivery_id: &str,
    now: i64,
) -> Result<bool, StoreError> {
    let row: Option<(String, String, i64, Option<String>)> = tx
        .query_row(
            "SELECT d.msg_id, d.recipient_conv_id, d.recipient_epoch, d.uncertain_attempt_id
             FROM deliveries d
             JOIN messages m ON m.msg_id = d.msg_id
             WHERE d.delivery_id = ?1 AND m.msg_type = 2",
            [delivery_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    let Some((msg_id, conv_id, epoch, uncertain_attempt_id)) = row else {
        return Ok(false);
    };
    if uncertain_attempt_id.is_some() {
        return Ok(false);
    }

    // Never start a reminder clock while the recipient's active attachment is awaiting harness
    // approval (`Codex M2b–M4`)!
    let waiting_approval: bool = tx.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM attachments
            WHERE conversation_id = ?1 AND active = 1 AND state = 'waiting_approval'
        )",
        [&conv_id],
        |r| r.get(0),
    )?;
    if waiting_approval {
        return Ok(false);
    }

    let delay_secs: i64 = tx
        .query_row(
            "SELECT value FROM meta WHERE key = 'owed_reminder_secs'",
            [],
            |r| r.get::<_, String>(0),
        )
        .optional()?
        .and_then(|s| s.parse::<u64>().ok())
        .and_then(|u| i64::try_from(u).ok())
        .filter(|&v| v > 0)
        .unwrap_or(i64::try_from(DEFAULT_OWED_REMINDER_SECS).unwrap_or(1800));

    let due_at = now.saturating_add(delay_secs);
    let updated = tx.execute(
        "UPDATE request_obligations
         SET delivered_at = COALESCE(delivered_at, ?1),
             reminder_due_at = COALESCE(reminder_due_at, ?2),
             updated_at = ?1
         WHERE msg_id = ?3 AND recipient_conv_id = ?4 AND recipient_epoch = ?5
           AND state = 'open'
           AND reminder_sent_at IS NULL",
        params![now, due_at, msg_id, conv_id, epoch],
    )?;
    Ok(updated > 0)
}

/// Suppresses any future Type-2 reminder when a delivery settles as `unknown` (`ADR-0004`, `M4-04`).
pub(crate) fn suppress_owed_reminder_on_unknown_tx(
    tx: &Transaction<'_>,
    delivery_id: &str,
    now: i64,
) -> Result<(), StoreError> {
    tx.execute(
        "UPDATE request_obligations
         SET reminder_due_at = NULL, updated_at = ?1
         WHERE state = 'open'
           AND EXISTS (
               SELECT 1 FROM deliveries d
               WHERE d.delivery_id = ?2
                 AND d.msg_id = request_obligations.msg_id
                 AND d.recipient_conv_id = request_obligations.recipient_conv_id
                 AND d.recipient_epoch = request_obligations.recipient_epoch
           )",
        params![now, delivery_id],
    )?;
    Ok(())
}

/// Pre-submission race guard executed INSIDE `commit_attempting`'s immediate transaction (`H2`):
/// if `delivery_id` carries a scheduled Type-2 reminder whose parent obligation was ALREADY
/// Checks whether `delivery_id` (`msg_id`) is an unsubmitted Type-2 owed reminder whose parent
/// request is no longer eligible (`state != 'open'`, expired, replied, parent delivery no longer
/// cleanly `accepted` without uncertainty, or recipient currently `waiting_approval`). If so,
/// atomically drops the stale reminder delivery so a reply or uncertainty always wins (`H2`, `H3`).
#[allow(clippy::type_complexity)]
pub(crate) fn drop_if_stale_owed_reminder_tx(
    tx: &Transaction<'_>,
    delivery_id: &str,
    msg_id: &str,
    now: i64,
) -> Result<bool, StoreError> {
    let parent: Option<(String, String, i64, String, i64, String, Option<String>)> = tx
        .query_row(
            "SELECT o.msg_id, o.recipient_conv_id, o.recipient_epoch, o.state, pm.expires_at,
                    pd.status, pd.uncertain_attempt_id
             FROM request_obligations o
             JOIN messages pm ON pm.msg_id = o.msg_id
             JOIN deliveries pd
               ON pd.msg_id = o.msg_id
              AND pd.recipient_conv_id = o.recipient_conv_id
              AND pd.recipient_epoch = o.recipient_epoch
             WHERE o.reminder_msg_id = ?1
             LIMIT 1",
            [msg_id],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                ))
            },
        )
        .optional()?;
    let Some((
        parent_msg_id,
        recip_conv_id,
        recip_epoch,
        state,
        parent_expires_at,
        parent_delivery_status,
        parent_uncertain_attempt,
    )) = parent
    else {
        return Ok(false);
    };

    let reply_exists: bool = tx.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM messages rep
            WHERE rep.reply_to_msg_id = ?1
              AND rep.sender_conv_id = ?2
              AND rep.sender_epoch = ?3
              AND rep.msg_type = 3
        )",
        params![parent_msg_id, recip_conv_id, recip_epoch],
        |r| r.get(0),
    )?;
    let waiting_approval: bool = tx.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM attachments
            WHERE conversation_id = ?1 AND active = 1 AND state = 'waiting_approval'
        )",
        [&recip_conv_id],
        |r| r.get(0),
    )?;

    let should_drop = state != "open"
        || parent_expires_at <= now
        || parent_delivery_status != "accepted"
        || parent_uncertain_attempt.is_some()
        || reply_exists
        || waiting_approval;
    if !should_drop {
        return Ok(false);
    }

    let dropped = tx.execute(
        "UPDATE deliveries
         SET status = 'dropped', held_paused = 0, held_dnd = 0, claim_owner = NULL,
             daemon_gen = NULL, expected_attachment_gen = NULL,
             last_error = 'parent Type-2 request no longer reminder-eligible',
             updated_at = ?1
         WHERE delivery_id = ?2 AND status IN ('stored', 'claimed', 'failed_retryable')",
        params![now, delivery_id],
    )?;
    Ok(dropped > 0)
}

/// Auto-drops any unsubmitted (`stored`, `claimed`, or `failed_retryable`) stale Type-2 owed
/// reminders for `(conv_id, epoch)` inside `fetch_inbox`'s transaction using the EXACT SAME
/// eligibility predicate as `commit_attempting` (`H2`, `H3`).
pub(crate) fn drop_stale_owed_reminders_for_recipient_tx(
    tx: &Transaction<'_>,
    conv_id: &str,
    epoch: i64,
    now: i64,
) -> Result<usize, StoreError> {
    let dropped = tx.execute(
        "UPDATE deliveries
         SET status = 'dropped', held_paused = 0, held_dnd = 0,
             claim_owner = NULL, daemon_gen = NULL, expected_attachment_gen = NULL,
             last_error = 'parent Type-2 request no longer reminder-eligible',
             updated_at = ?1
         WHERE recipient_conv_id = ?2
           AND recipient_epoch = ?3
           AND status IN ('stored', 'claimed', 'failed_retryable')
           AND EXISTS (
               SELECT 1
               FROM request_obligations o
               JOIN messages pm ON pm.msg_id = o.msg_id
               JOIN deliveries pd
                 ON pd.msg_id = o.msg_id
                AND pd.recipient_conv_id = o.recipient_conv_id
                AND pd.recipient_epoch = o.recipient_epoch
               WHERE o.reminder_msg_id = deliveries.msg_id
                 AND (
                     o.state != 'open'
                     OR pm.expires_at <= ?1
                     OR pd.status != 'accepted'
                     OR pd.uncertain_attempt_id IS NOT NULL
                     OR EXISTS (
                         SELECT 1 FROM attachments a
                         WHERE a.conversation_id = o.recipient_conv_id
                           AND a.active = 1
                           AND a.state = 'waiting_approval'
                     )
                     OR EXISTS (
                         SELECT 1 FROM messages rep
                         WHERE rep.reply_to_msg_id = o.msg_id
                           AND rep.sender_conv_id = o.recipient_conv_id
                           AND rep.sender_epoch = o.recipient_epoch
                           AND rep.msg_type = 3
                     )
                 )
           )",
        params![now, conv_id, epoch],
    )?;
    Ok(dropped)
}

/// When a delivery records an uncertain attempt (`record_attempt_unknown`, even after an earlier
/// `ObservePrompt` marked `Accepted`), permanently disarms any open Type-2 `reminder_due_at` and
/// drops any unsubmitted reminder delivery for that obligation (`H3`).
pub(crate) fn disarm_owed_reminder_for_uncertain_delivery_tx(
    tx: &Transaction<'_>,
    delivery_id: &str,
    now: i64,
) -> Result<usize, StoreError> {
    let row: Option<(String, String, i64)> = tx
        .query_row(
            "SELECT msg_id, recipient_conv_id, recipient_epoch
             FROM deliveries WHERE delivery_id = ?1",
            [delivery_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let Some((msg_id, recip_conv_id, recip_epoch)) = row else {
        return Ok(0);
    };

    let rem_msg_id: Option<String> = tx
        .query_row(
            "SELECT reminder_msg_id FROM request_obligations
             WHERE msg_id = ?1 AND recipient_conv_id = ?2 AND recipient_epoch = ?3",
            params![msg_id, recip_conv_id, recip_epoch],
            |r| r.get(0),
        )
        .optional()?
        .flatten();

    tx.execute(
        "UPDATE request_obligations
         SET reminder_due_at = NULL, updated_at = ?1
         WHERE msg_id = ?2 AND recipient_conv_id = ?3 AND recipient_epoch = ?4
           AND state = 'open'",
        params![now, msg_id, recip_conv_id, recip_epoch],
    )?;

    if let Some(rmid) = rem_msg_id {
        let dropped = tx.execute(
            "UPDATE deliveries
             SET status = 'dropped', held_paused = 0, held_dnd = 0,
                 claim_owner = NULL, daemon_gen = NULL, expected_attachment_gen = NULL,
                 last_error = 'parent Type-2 delivery recorded uncertain attempt',
                 updated_at = ?1
             WHERE msg_id = ?2
               AND status IN ('stored', 'claimed', 'failed_retryable')",
            params![now, rmid],
        )?;
        return Ok(dropped);
    }
    Ok(0)
}

/// Resolves a live/offline member target `(conv_id, epoch, name, dnd_until)` by optional `@name`
/// or caller conversation ID inside `tx`.
fn resolve_dnd_target_tx(
    tx: &Transaction<'_>,
    target_name_or_conv: &str,
    is_conv_id: bool,
) -> Result<(String, i64, String, Option<i64>), StoreError> {
    if is_conv_id {
        tx.query_row(
            "SELECT conversation_id, epoch, name, dnd_until
             FROM memberships
             WHERE conversation_id = ?1 AND status IN ('active', 'offline')
             ORDER BY epoch DESC LIMIT 1",
            [target_name_or_conv],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?
        .ok_or_else(|| StoreError::NotFound("caller is not currently joined".to_string()))
    } else {
        let clean = target_name_or_conv.trim().trim_start_matches('@');
        tx.query_row(
            "SELECT conversation_id, epoch, name, dnd_until
             FROM memberships
             WHERE name = ?1 AND status IN ('active', 'offline')
             ORDER BY epoch DESC LIMIT 1",
            [clean],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?
        .ok_or_else(|| StoreError::NotFound(format!("member `@{clean}` not found")))
    }
}

fn clear_single_member_dnd_tx(
    tx: &Transaction<'_>,
    conv_id: &str,
    epoch: i64,
    member_name: &str,
    now: i64,
) -> Result<DndOutcome, StoreError> {
    tx.execute(
        "UPDATE memberships SET dnd_until = NULL
         WHERE conversation_id = ?1 AND epoch = ?2",
        params![conv_id, epoch],
    )?;

    // 1. Expire any DND-held peer deliveries whose parent message TTL has already elapsed.
    let expired_count = tx.execute(
        "UPDATE deliveries
         SET status = 'expired', held_paused = 0, held_dnd = 0, claim_owner = NULL,
             daemon_gen = NULL, expected_attachment_gen = NULL, updated_at = ?1
         WHERE lane = 'peer'
           AND recipient_conv_id = ?2 AND recipient_epoch = ?3
           AND status IN ('stored', 'claimed', 'failed_retryable')
           AND held_dnd = 1
           AND EXISTS (
               SELECT 1 FROM messages m
               WHERE m.msg_id = deliveries.msg_id AND m.expires_at <= ?1
           )",
        params![now, conv_id, epoch],
    )?;

    // 2. Release ONLY deliveries where `held_paused == 0`!
    let released_count = tx.execute(
        "UPDATE deliveries
         SET held_dnd = 0, updated_at = ?1
         WHERE lane = 'peer'
           AND recipient_conv_id = ?2 AND recipient_epoch = ?3
           AND status IN ('stored', 'claimed', 'failed_retryable')
           AND held_dnd = 1
           AND held_paused = 0",
        params![now, conv_id, epoch],
    )?;

    // 3. Clear `held_dnd = 0` on `paused && dnd` rows while strictly preserving `held_paused = 1`!
    let paused_preserved_count = tx.execute(
        "UPDATE deliveries
         SET held_dnd = 0, updated_at = ?1
         WHERE lane = 'peer'
           AND recipient_conv_id = ?2 AND recipient_epoch = ?3
           AND status IN ('stored', 'claimed', 'failed_retryable')
           AND held_dnd = 1
           AND held_paused = 1",
        params![now, conv_id, epoch],
    )?;

    let _ = sync_closed_request_obligations_tx(tx, now)?;

    Ok(DndOutcome {
        conversation_id: conv_id.to_string(),
        membership_epoch: epoch,
        member_name: member_name.to_string(),
        active: false,
        dnd_until: None,
        held_count: 0,
        released_count,
        expired_count,
        paused_preserved_count,
    })
}

/// Normalizes all expired timed DND memberships (`dnd_until <= now`) inside an existing
/// write transaction, clearing `dnd_until` and `held_dnd` so subsequent hold-matrix operations
/// (including `resume --drop-held`) never mistake expired DND for active DND (`Add-H1`).
pub(crate) fn normalize_expired_dnd_tx(
    tx: &Transaction<'_>,
    now: i64,
) -> Result<Vec<DndOutcome>, StoreError> {
    let mut stmt = tx.prepare(
        "SELECT conversation_id, epoch, name
         FROM memberships
         WHERE status IN ('active', 'offline')
           AND dnd_until IS NOT NULL
           AND dnd_until <= ?1",
    )?;
    let due: Vec<(String, i64, String)> = stmt
        .query_map([now], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<Result<Vec<_>, _>>()?;
    drop(stmt);

    let mut outcomes = Vec::with_capacity(due.len());
    for (cid, ep, name) in due {
        outcomes.push(clear_single_member_dnd_tx(tx, &cid, ep, &name, now)?);
    }
    Ok(outcomes)
}

impl Store {
    // -----------------------------------------------------------------------
    // M4-03: Per-Member Do Not Disturb (Orthogonal `HoldFlags::dnd`)
    // -----------------------------------------------------------------------

    /// Enables per-member DND inside an existing transaction (`M4-03`), setting `dnd_until` and
    /// marking existing pre-attempting `peer` deliveries with `held_dnd = 1` without disturbing
    /// `held_paused` or Type-5 `operator_priority` notices.
    pub fn set_member_dnd_tx(
        tx: &Transaction<'_>,
        target: &str,
        is_conv_id: bool,
        duration_secs: Option<u64>,
        now: i64,
    ) -> Result<DndOutcome, StoreError> {
        let (conv_id, epoch, name, _) = resolve_dnd_target_tx(tx, target, is_conv_id)?;
        let until = match duration_secs {
            Some(secs) => {
                let s = i64::try_from(secs.max(1)).unwrap_or(i64::MAX / 2);
                now.saturating_add(s)
            }
            None => i64::MAX,
        };
        tx.execute(
            "UPDATE memberships SET dnd_until = ?1
             WHERE conversation_id = ?2 AND epoch = ?3",
            params![until, conv_id, epoch],
        )?;
        let held_count = tx.execute(
            "UPDATE deliveries
             SET held_dnd = 1, updated_at = ?1
             WHERE lane = 'peer'
               AND recipient_conv_id = ?2 AND recipient_epoch = ?3
               AND status IN ('stored', 'claimed', 'failed_retryable')
               AND held_dnd = 0",
            params![now, conv_id, epoch],
        )?;
        Ok(DndOutcome {
            conversation_id: conv_id,
            membership_epoch: epoch,
            member_name: name,
            active: true,
            dnd_until: (until < i64::MAX).then_some(until),
            held_count,
            released_count: 0,
            expired_count: 0,
            paused_preserved_count: 0,
        })
    }

    /// Clears per-member DND inside an existing transaction (`M4-03`), preserving `held_paused`!
    pub fn clear_member_dnd_tx(
        tx: &Transaction<'_>,
        target: &str,
        is_conv_id: bool,
        now: i64,
    ) -> Result<DndOutcome, StoreError> {
        let (conv_id, epoch, name, _) = resolve_dnd_target_tx(tx, target, is_conv_id)?;
        clear_single_member_dnd_tx(tx, &conv_id, epoch, &name, now)
    }

    /// Inspects current per-member DND status (auto-expiring if `dnd_until <= now`).
    pub fn get_member_dnd(
        &self,
        target: &str,
        is_conv_id: bool,
        now: i64,
    ) -> Result<DndOutcome, StoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (conv_id, epoch, name, dnd_until) = resolve_dnd_target_tx(&tx, target, is_conv_id)?;
        let out = match dnd_until {
            Some(until) if until <= now => {
                clear_single_member_dnd_tx(&tx, &conv_id, epoch, &name, now)?
            }
            Some(until) => {
                let held_count: usize = usize::try_from(tx.query_row(
                    "SELECT COUNT(*) FROM deliveries
                     WHERE lane = 'peer'
                       AND recipient_conv_id = ?1 AND recipient_epoch = ?2
                       AND status IN ('stored', 'claimed', 'failed_retryable')
                       AND held_dnd = 1",
                    params![conv_id, epoch],
                    |r| r.get::<_, i64>(0),
                )?)
                .unwrap_or(0);
                DndOutcome {
                    conversation_id: conv_id,
                    membership_epoch: epoch,
                    member_name: name,
                    active: true,
                    dnd_until: (until < i64::MAX).then_some(until),
                    held_count,
                    released_count: 0,
                    expired_count: 0,
                    paused_preserved_count: 0,
                }
            }
            None => DndOutcome {
                conversation_id: conv_id,
                membership_epoch: epoch,
                member_name: name,
                active: false,
                dnd_until: None,
                held_count: 0,
                released_count: 0,
                expired_count: 0,
                paused_preserved_count: 0,
            },
        };
        tx.commit()?;
        Ok(out)
    }

    /// Expires all timed DND memberships whose `dnd_until <= now`, releasing non-paused peer
    /// deliveries while preserving `held_paused = 1` on paused deliveries (`M4-03`).
    pub fn expire_dnd_members(&self, now: i64) -> Result<Vec<DndOutcome>, StoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let outcomes = normalize_expired_dnd_tx(&tx, now)?;
        tx.commit()?;
        Ok(outcomes)
    }

    /// Resolves a member's `conversation_id` by `@name` (used to acquire `DispatchBarrier` before DND mutation).
    pub fn resolve_live_member_conv_id(
        &self,
        member_name: &str,
    ) -> Result<Option<String>, StoreError> {
        let clean = member_name.trim().trim_start_matches('@');
        let conn = self.lock_conn()?;
        conn.query_row(
            "SELECT conversation_id FROM memberships
             WHERE name = ?1 AND status IN ('active', 'offline')
             ORDER BY epoch DESC LIMIT 1",
            [clean],
            |r| r.get(0),
        )
        .optional()
        .map_err(StoreError::from)
    }

    // -----------------------------------------------------------------------
    // M4-04: `request_obligations`, `callyard owed`, & Single Sleep-Aware Reminder
    // -----------------------------------------------------------------------

    /// Lists Type-2 request obligations strictly scoped to `scope` (`ADR-0004`, `M4-04`),
    /// enforcing byte-bounded wire limits (`Add-M3`) and suppressing incoming held body previews
    /// for the recipient until release (`Add-M1`).
    pub fn list_owed_obligations_paged(
        &self,
        scope: &OwedQueryScope,
        include_closed: bool,
        now: i64,
        max_bytes: usize,
    ) -> Result<OwedListPage, StoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let _ = sync_closed_request_obligations_tx(&tx, now)?;
        let page = Self::list_owed_obligations_readonly_tx(
            &tx,
            scope,
            include_closed,
            now,
            max_bytes,
            false,
        )?;
        tx.commit()?;
        Ok(page)
    }

    /// Convenience wrapper returning the bounded obligations list (`MAX_OWED_RESPONSE_BYTES`).
    pub fn list_owed_obligations(
        &self,
        scope: &OwedQueryScope,
        include_closed: bool,
        now: i64,
    ) -> Result<Vec<OwedObligationView>, StoreError> {
        Ok(self
            .list_owed_obligations_paged(scope, include_closed, now, MAX_OWED_RESPONSE_BYTES)?
            .items)
    }

    /// Pure read-only query for `request_obligations` (zero SQLite writes — safe inside
    /// `TransactionBehavior::Deferred` snapshots like `read_watch_snapshot_data`, `M4`),
    /// suppressing incoming held body previews for the recipient (`Add-M1`) and bounding the
    /// returned page to `max_bytes` (`Add-M3`).
    #[allow(clippy::too_many_lines)]
    pub(crate) fn list_owed_obligations_readonly_tx(
        tx: &Transaction<'_>,
        scope: &OwedQueryScope,
        include_closed: bool,
        now: i64,
        max_bytes: usize,
        filter_live_open_only: bool,
    ) -> Result<OwedListPage, StoreError> {
        let sql = match (scope, include_closed) {
            (OwedQueryScope::OperatorAll, false) => {
                if filter_live_open_only {
                    "SELECT o.msg_id, m.short_id, m.sender_name, m.sender_conv_id,
                            rm.name, o.recipient_conv_id, o.recipient_epoch,
                            o.state, o.closed_reason, rep.short_id, COALESCE(m.body, ''),
                            d.status, d.held_paused, d.held_dnd,
                            o.delivered_at, o.reminder_due_at, o.reminder_sent_at, o.created_at
                     FROM request_obligations o
                     JOIN messages m ON m.msg_id = o.msg_id
                     JOIN memberships rm
                       ON rm.conversation_id = o.recipient_conv_id AND rm.epoch = o.recipient_epoch
                     JOIN deliveries d
                       ON d.msg_id = o.msg_id
                      AND d.recipient_conv_id = o.recipient_conv_id
                      AND d.recipient_epoch = o.recipient_epoch
                     LEFT JOIN messages rep ON rep.msg_id = o.reply_msg_id
                     WHERE o.state = 'open'
                       AND m.expires_at > ?1
                       AND d.status NOT IN ('expired', 'dropped')
                       AND rm.status IN ('active', 'offline')
                     ORDER BY o.created_at ASC, rm.name ASC"
                } else {
                    "SELECT o.msg_id, m.short_id, m.sender_name, m.sender_conv_id,
                            rm.name, o.recipient_conv_id, o.recipient_epoch,
                            o.state, o.closed_reason, rep.short_id, COALESCE(m.body, ''),
                            d.status, d.held_paused, d.held_dnd,
                            o.delivered_at, o.reminder_due_at, o.reminder_sent_at, o.created_at
                     FROM request_obligations o
                     JOIN messages m ON m.msg_id = o.msg_id
                     JOIN memberships rm
                       ON rm.conversation_id = o.recipient_conv_id AND rm.epoch = o.recipient_epoch
                     JOIN deliveries d
                       ON d.msg_id = o.msg_id
                      AND d.recipient_conv_id = o.recipient_conv_id
                      AND d.recipient_epoch = o.recipient_epoch
                     LEFT JOIN messages rep ON rep.msg_id = o.reply_msg_id
                     WHERE o.state = 'open'
                     ORDER BY o.created_at ASC, rm.name ASC"
                }
            }
            (OwedQueryScope::OperatorAll, true) => {
                "SELECT o.msg_id, m.short_id, m.sender_name, m.sender_conv_id,
                        rm.name, o.recipient_conv_id, o.recipient_epoch,
                        o.state, o.closed_reason, rep.short_id, COALESCE(m.body, ''),
                        d.status, d.held_paused, d.held_dnd,
                        o.delivered_at, o.reminder_due_at, o.reminder_sent_at, o.created_at
                 FROM request_obligations o
                 JOIN messages m ON m.msg_id = o.msg_id
                 JOIN memberships rm
                   ON rm.conversation_id = o.recipient_conv_id AND rm.epoch = o.recipient_epoch
                 JOIN deliveries d
                   ON d.msg_id = o.msg_id
                  AND d.recipient_conv_id = o.recipient_conv_id
                  AND d.recipient_epoch = o.recipient_epoch
                 LEFT JOIN messages rep ON rep.msg_id = o.reply_msg_id
                 ORDER BY CASE WHEN o.state = 'open' THEN 0 ELSE 1 END ASC, o.created_at DESC, rm.name ASC"
            }
            (OwedQueryScope::MemberSelf { .. }, false) => {
                "SELECT o.msg_id, m.short_id, m.sender_name, m.sender_conv_id,
                        rm.name, o.recipient_conv_id, o.recipient_epoch,
                        o.state, o.closed_reason, rep.short_id, COALESCE(m.body, ''),
                        d.status, d.held_paused, d.held_dnd,
                        o.delivered_at, o.reminder_due_at, o.reminder_sent_at, o.created_at
                 FROM request_obligations o
                 JOIN messages m ON m.msg_id = o.msg_id
                 JOIN memberships rm
                   ON rm.conversation_id = o.recipient_conv_id AND rm.epoch = o.recipient_epoch
                 JOIN deliveries d
                   ON d.msg_id = o.msg_id
                  AND d.recipient_conv_id = o.recipient_conv_id
                  AND d.recipient_epoch = o.recipient_epoch
                 LEFT JOIN messages rep ON rep.msg_id = o.reply_msg_id
                 WHERE o.state = 'open'
                   AND (
                       (o.recipient_conv_id = ?1 AND o.recipient_epoch = ?2)
                       OR (m.sender_conv_id = ?1 AND m.sender_epoch = ?2)
                   )
                 ORDER BY o.created_at ASC, rm.name ASC"
            }
            (OwedQueryScope::MemberSelf { .. }, true) => {
                "SELECT o.msg_id, m.short_id, m.sender_name, m.sender_conv_id,
                        rm.name, o.recipient_conv_id, o.recipient_epoch,
                        o.state, o.closed_reason, rep.short_id, COALESCE(m.body, ''),
                        d.status, d.held_paused, d.held_dnd,
                        o.delivered_at, o.reminder_due_at, o.reminder_sent_at, o.created_at
                 FROM request_obligations o
                 JOIN messages m ON m.msg_id = o.msg_id
                 JOIN memberships rm
                   ON rm.conversation_id = o.recipient_conv_id AND rm.epoch = o.recipient_epoch
                 JOIN deliveries d
                   ON d.msg_id = o.msg_id
                  AND d.recipient_conv_id = o.recipient_conv_id
                  AND d.recipient_epoch = o.recipient_epoch
                 LEFT JOIN messages rep ON rep.msg_id = o.reply_msg_id
                 WHERE (
                     (o.recipient_conv_id = ?1 AND o.recipient_epoch = ?2)
                     OR (m.sender_conv_id = ?1 AND m.sender_epoch = ?2)
                 )
                 ORDER BY CASE WHEN o.state = 'open' THEN 0 ELSE 1 END ASC, o.created_at DESC, rm.name ASC"
            }
        };

        let caller_conv_id = match scope {
            OwedQueryScope::MemberSelf {
                conversation_id, ..
            } => Some(conversation_id.as_str()),
            OwedQueryScope::OperatorAll => None,
        };

        let map_row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<OwedObligationView> {
            let short_id: String = r.get(1)?;
            let sender_conv_id: Option<String> = r.get(3)?;
            let recipient_conv_id: String = r.get(5)?;
            let state_str: String = r.get(7)?;
            let raw_body: String = r.get(10)?;
            let dstatus_str: String = r.get(11)?;
            let holds = HoldFlags {
                paused: r.get::<_, i64>(12)? != 0,
                dnd: r.get::<_, i64>(13)? != 0,
            };
            // Suppress incoming held body previews for the recipient while preserving the
            // sender's and operator's visibility (`Add-M1`).
            let hide_preview = (holds.paused || holds.dnd)
                && caller_conv_id.is_some_and(|cid| {
                    cid == recipient_conv_id && sender_conv_id.as_deref() != Some(cid)
                });
            let preview = if hide_preview {
                "[held — preview available upon delivery]".to_string()
            } else {
                sanitize_inline_text(&truncate_body_preview(&raw_body, &short_id, 140))
            };
            Ok(OwedObligationView {
                msg_id: r.get(0)?,
                short_id,
                sender_name: r.get(2)?,
                sender_conv_id,
                recipient_name: r.get(4)?,
                recipient_conv_id,
                recipient_epoch: r.get(6)?,
                state: parse_obligation_state(&state_str),
                closed_reason: r.get(8)?,
                reply_short_id: r.get(9)?,
                body_preview: preview,
                delivery_status: parse_delivery_status_lossy(&dstatus_str),
                holds,
                delivered_at: r.get(14)?,
                reminder_due_at: r.get(15)?,
                reminder_sent_at: r.get(16)?,
                created_at: r.get(17)?,
            })
        };

        let mut stmt = tx.prepare(sql)?;
        let all_items = match (scope, include_closed) {
            (OwedQueryScope::OperatorAll, false) if filter_live_open_only => stmt
                .query_map([now], map_row)?
                .collect::<Result<Vec<_>, _>>()?,
            (OwedQueryScope::OperatorAll, _) => stmt
                .query_map([], map_row)?
                .collect::<Result<Vec<_>, _>>()?,
            (
                OwedQueryScope::MemberSelf {
                    conversation_id,
                    epoch,
                },
                _,
            ) => stmt
                .query_map(params![conversation_id, epoch], map_row)?
                .collect::<Result<Vec<_>, _>>()?,
        };
        drop(stmt);

        let total_count = all_items.len();
        let mut items = Vec::with_capacity(all_items.len().min(256));
        let mut used_bytes = 2usize;
        let mut truncated = false;
        for item in all_items {
            let item_bytes =
                serde_json::to_vec(&item).map_or(item.body_preview.len() + 384, |v| v.len());
            if !items.is_empty() && used_bytes.saturating_add(item_bytes + 1) > max_bytes {
                truncated = true;
                break;
            }
            used_bytes = used_bytes.saturating_add(item_bytes + 1);
            items.push(item);
        }

        Ok(OwedListPage {
            items,
            total_count,
            truncated,
        })
    }

    /// Atomically fires AT MOST ONE sleep-aware Type-2 reminder per eligible open obligation
    /// whose delivery reached non-approval-pending `accepted` and whose `reminder_due_at <= now`
    /// (`M4-04`, `ADR-0004`, `SPEC.md` L111).
    ///
    /// Suppressed when:
    /// - yard is `paused` (`SPEC.md` L111),
    /// - recipient is offline, departed, on DND, or has an attachment in `waiting_approval`,
    /// - delivery is unsubmitted, approval-pending, `unknown`, expired, dropped, or held,
    /// - parent message has expired,
    /// - a Type-3 reply from this recipient already exists (rechecked immediately before enqueue!),
    /// - a reminder was already scheduled (`reminder_sent_at IS NOT NULL`).
    #[allow(clippy::too_many_lines, clippy::type_complexity)]
    pub fn fire_due_owed_reminders(&self, now: i64) -> Result<Vec<FiredOwedReminder>, StoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let _ = sync_closed_request_obligations_tx(&tx, now)?;

        // `SPEC.md` L111: `callyard pause` stops reminders immediately!
        let paused: bool = tx
            .query_row("SELECT value FROM meta WHERE key = 'paused'", [], |r| {
                r.get::<_, String>(0)
            })
            .optional()?
            .is_some_and(|v| v == "1");
        if paused {
            tx.commit()?;
            return Ok(Vec::new());
        }

        let mut stmt = tx.prepare(
            "SELECT o.msg_id, pm.short_id, pm.sender_conv_id, pm.sender_name,
                    o.recipient_conv_id, o.recipient_epoch, mem.name
             FROM request_obligations o
             JOIN messages pm ON pm.msg_id = o.msg_id
             JOIN deliveries d
               ON d.msg_id = o.msg_id
              AND d.recipient_conv_id = o.recipient_conv_id
              AND d.recipient_epoch = o.recipient_epoch
             JOIN memberships mem
               ON mem.conversation_id = o.recipient_conv_id
              AND mem.epoch = o.recipient_epoch
             WHERE o.state = 'open'
               AND o.reminder_sent_at IS NULL
               AND o.reminder_due_at IS NOT NULL
               AND o.reminder_due_at <= ?1
               AND pm.expires_at > ?1
               AND d.status = 'accepted'
               AND d.uncertain_attempt_id IS NULL
               AND d.held_paused = 0
               AND d.held_dnd = 0
               AND mem.status = 'active'
               AND (mem.dnd_until IS NULL OR mem.dnd_until <= ?1)
               AND EXISTS (
                   SELECT 1 FROM attachments a
                   WHERE a.conversation_id = o.recipient_conv_id
                     AND a.active = 1
                     AND a.state != 'waiting_approval'
               )
               AND NOT EXISTS (
                   SELECT 1 FROM messages rep
                   WHERE rep.reply_to_msg_id = o.msg_id
                     AND rep.sender_conv_id = o.recipient_conv_id
                     AND rep.sender_epoch = o.recipient_epoch
                     AND rep.msg_type = 3
               )
             ORDER BY o.reminder_due_at ASC, o.created_at ASC",
        )?;
        let candidates: Vec<(String, String, Option<String>, String, String, i64, String)> = stmt
            .query_map([now], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        drop(stmt);

        if candidates.is_empty() {
            tx.commit()?;
            return Ok(Vec::new());
        }

        let machine_id: String =
            tx.query_row("SELECT value FROM meta WHERE key = 'machine_id'", [], |r| {
                r.get(0)
            })?;

        let mut fired = Vec::new();
        for (
            parent_msg_id,
            parent_short_id,
            sender_conv_id,
            sender_name,
            recip_conv_id,
            recip_epoch,
            recip_name,
        ) in candidates
        {
            let rem_msg_id = Uuid::now_v7().to_string();
            let rem_short_id = allocate_short_id_tx(&tx, "message", &rem_msg_id, now)?;
            let sender_display = if sender_conv_id.is_none() {
                "callyard operator".to_string()
            } else {
                format!("@{sender_name}")
            };
            let body = format!(
                "Reminder: request #{parent_short_id} from {sender_display} is still awaiting your reply (`callyard reply {parent_short_id} ...`)."
            );
            let body_sha = sha256_hex(body.as_bytes());
            let recip_json = serde_json::to_string(&[&recip_name])?;
            let expires_at = now.saturating_add(12 * 60 * 60);

            // Atomically claim the at-most-once obligation reminder slot BEFORE inserting delivery.
            let claimed = tx.execute(
                "UPDATE request_obligations
                 SET reminder_sent_at = ?1, reminder_msg_id = ?2, updated_at = ?1
                 WHERE msg_id = ?3 AND recipient_conv_id = ?4 AND recipient_epoch = ?5
                   AND state = 'open'
                   AND reminder_sent_at IS NULL",
                params![now, rem_msg_id, parent_msg_id, recip_conv_id, recip_epoch],
            )?;
            if claimed != 1 {
                continue;
            }

            tx.execute(
                "INSERT INTO messages
                    (msg_id, short_id, origin_machine_id, sender_conv_id, sender_epoch, sender_name,
                     msg_type, reply_to_msg_id, causal_depth, body, body_sha256, created_at, expires_at,
                     brb_run_id, recipient_names_json)
                 VALUES (?1, ?2, ?3, NULL, NULL, 'operator', 5, ?4, 0, ?5, ?6, ?7, ?8, NULL, ?9)",
                params![
                    rem_msg_id,
                    rem_short_id,
                    machine_id,
                    parent_msg_id,
                    body,
                    body_sha,
                    now,
                    expires_at,
                    recip_json
                ],
            )?;

            // Enqueue on the `peer` lane so `callyard pause` and `dnd` hold reminders (`SPEC.md` L111).
            let next_seq: i64 = tx.query_row(
                "SELECT COALESCE(MAX(recipient_seq), 0) + 1
                 FROM deliveries
                 WHERE recipient_conv_id = ?1 AND recipient_epoch = ?2 AND lane = 'peer'",
                params![recip_conv_id, recip_epoch],
                |r| r.get(0),
            )?;
            let dlv_id = format!("dlv-{}", Uuid::now_v7().simple());
            tx.execute(
                "INSERT INTO deliveries
                    (delivery_id, msg_id, recipient_conv_id, recipient_epoch, recipient_seq,
                     lane, status, held_paused, held_dnd, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, 'peer', 'stored', 0, 0, ?6, ?6)",
                params![
                    dlv_id,
                    rem_msg_id,
                    recip_conv_id,
                    recip_epoch,
                    next_seq,
                    now
                ],
            )?;

            fired.push(FiredOwedReminder {
                parent_msg_id,
                parent_short_id,
                reminder_msg_id: rem_msg_id,
                reminder_short_id: rem_short_id,
                recipient_conv_id: recip_conv_id,
                recipient_epoch: recip_epoch,
                recipient_name: recip_name,
            });
        }

        tx.commit()?;
        Ok(fired)
    }

    /// Operator-initiated immediate reminder ("nag") for an open Type-2 request obligation.
    ///
    /// Unlike the automatic background timer (`fire_due_owed_reminders`), this fires immediately
    /// before `owed_reminder_secs` elapses and allows re-nagging after a previous reminder has
    /// already been accepted/completed or read via `callyard inbox`. It supersedes the automatic
    /// single-reminder timer (`reminder_due_at = NULL`) and strictly preserves:
    /// - multi-recipient disambiguation (`InvalidState` / `BadRequest` when omitted and >1 open recipients owe `#id`),
    /// - `H2`/`H3` safety (refuses if already replied, offline, waiting for tool approval,
    ///   original delivery not yet `accepted`, or original delivery `unknown`),
    /// - at-most-one queued/in-flight reminder per obligation so `o.reminder_msg_id` stays exact,
    /// - `callyard pause` and per-member `dnd` holds (`held_paused` / `held_dnd` on `peer` lane).
    #[allow(clippy::too_many_lines, clippy::type_complexity)]
    pub fn nag_owed_obligation_tx(
        tx: &Transaction<'_>,
        short_id_or_msg_id: &str,
        recipient_filter: Option<&str>,
        now: i64,
    ) -> Result<NaggedOwedResult, StoreError> {
        let _ = sync_closed_request_obligations_tx(tx, now)?;

        let id = short_id_or_msg_id.trim().trim_start_matches('#');
        if id.is_empty() {
            return Err(StoreError::InvalidState(
                "request ID cannot be empty".to_string(),
            ));
        }
        let recip_filter = recipient_filter.map(str::trim).filter(|s| !s.is_empty());

        let mut stmt = tx.prepare(
            "SELECT o.msg_id, pm.short_id, pm.sender_conv_id, pm.sender_name,
                    o.recipient_conv_id, o.recipient_epoch, rm.name, rm.status, rm.dnd_until,
                    o.state, o.reminder_msg_id, pd.status, pd.uncertain_attempt_id,
                    pd.inbox_fetched_at
             FROM request_obligations o
             JOIN messages pm ON pm.msg_id = o.msg_id
             JOIN memberships rm
               ON rm.conversation_id = o.recipient_conv_id AND rm.epoch = o.recipient_epoch
             JOIN deliveries pd
               ON pd.msg_id = o.msg_id
              AND pd.recipient_conv_id = o.recipient_conv_id
              AND pd.recipient_epoch = o.recipient_epoch
             WHERE pm.msg_type = 2
               AND (pm.short_id = ?1 OR pm.msg_id = ?1)
             ORDER BY rm.name ASC, o.recipient_epoch DESC",
        )?;
        let all_rows: Vec<(
            String,
            String,
            Option<String>,
            String,
            String,
            i64,
            String,
            String,
            Option<i64>,
            String,
            Option<String>,
            String,
            Option<String>,
            Option<i64>,
        )> = stmt
            .query_map([id], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                    r.get(8)?,
                    r.get(9)?,
                    r.get(10)?,
                    r.get(11)?,
                    r.get(12)?,
                    r.get(13)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        drop(stmt);

        if all_rows.is_empty() {
            return Err(StoreError::NotFound(format!(
                "no Type-2 request obligation found for `{id}`"
            )));
        }
        let canonical_short_id = all_rows[0].1.clone();

        let matched: Vec<_> = if let Some(rf) = recip_filter {
            let rf_name = rf.trim_start_matches('@');
            let filtered: Vec<_> = all_rows
                .into_iter()
                .filter(|r| r.4 == rf || r.6.eq_ignore_ascii_case(rf_name))
                .collect();
            if filtered.is_empty() {
                return Err(StoreError::NotFound(format!(
                    "request #{canonical_short_id} has no obligation for recipient `{rf}`"
                )));
            }
            filtered
        } else {
            all_rows
        };

        let open_rows: Vec<_> = matched.into_iter().filter(|r| r.9 == "open").collect();
        if open_rows.is_empty() {
            return Err(StoreError::InvalidState(format!(
                "request #{canonical_short_id} has no open obligation to nag"
            )));
        }
        if open_rows.len() > 1 {
            let names: Vec<String> = open_rows.iter().map(|r| format!("@{}", r.6)).collect();
            return Err(StoreError::InvalidState(format!(
                "request #{canonical_short_id} has multiple open recipients ({}); specify one, e.g. `cyrd owed nag {canonical_short_id} @{}`",
                names.join(", "),
                open_rows[0].6
            )));
        }

        let (
            parent_msg_id,
            parent_short_id,
            sender_conv_id,
            sender_name,
            recip_conv_id,
            recip_epoch,
            recip_name,
            recip_status,
            dnd_until,
            _state,
            prev_rem_msg_id,
            parent_delivery_status,
            parent_uncertain_attempt,
            parent_inbox_fetched_at,
        ) = open_rows.into_iter().next().expect("checked len == 1");

        let reply_exists: bool = tx.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM messages rep
                WHERE rep.reply_to_msg_id = ?1
                  AND rep.sender_conv_id = ?2
                  AND rep.sender_epoch = ?3
                  AND rep.msg_type = 3
            )",
            params![parent_msg_id, recip_conv_id, recip_epoch],
            |r| r.get(0),
        )?;
        if reply_exists {
            return Err(StoreError::InvalidState(format!(
                "@{recip_name} has already replied to #{parent_short_id}"
            )));
        }

        if recip_status != "active" {
            return Err(StoreError::InvalidState(format!(
                "cannot nag @{recip_name} for #{parent_short_id}: recipient is `{recip_status}` (dismiss it or wait for reconnect)"
            )));
        }
        if parent_uncertain_attempt.is_some() {
            return Err(StoreError::InvalidState(format!(
                "cannot nag @{recip_name} for #{parent_short_id}: original delivery is uncertain (`unknown`); inspect or dismiss instead"
            )));
        }
        if parent_delivery_status != "accepted" {
            if parent_inbox_fetched_at.is_some() {
                return Err(StoreError::InvalidState(format!(
                    "cannot nag @{recip_name} for #{parent_short_id}: original request was read via `callyard inbox` rather than pushed (status: `{parent_delivery_status}`)"
                )));
            }
            return Err(StoreError::InvalidState(format!(
                "cannot nag @{recip_name} for #{parent_short_id}: original request has not been accepted yet (status: `{parent_delivery_status}`)"
            )));
        }

        let waiting_approval: bool = tx.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM attachments
                WHERE conversation_id = ?1 AND active = 1 AND state = 'waiting_approval'
            )",
            [&recip_conv_id],
            |r| r.get(0),
        )?;
        if waiting_approval {
            return Err(StoreError::InvalidState(format!(
                "cannot nag @{recip_name} for #{parent_short_id}: @{recip_name} is currently waiting for tool approval"
            )));
        }

        // Prevent duplicate queued or in-flight reminders for the same obligation so
        // `request_obligations.reminder_msg_id` always points to the single live unsubmitted one.
        // Exclude rows already consumed via `callyard inbox` (`inbox_fetched_at IS NOT NULL`)
        // because workers permanently skip inbox-fetched deliveries (`M1`).
        let existing_pending: Option<(String, String, i64, i64)> = tx
            .query_row(
                "SELECT m.short_id, d.status, d.held_paused, d.held_dnd
                 FROM deliveries d
                 JOIN messages m ON m.msg_id = d.msg_id
                 WHERE d.recipient_conv_id = ?1
                   AND d.recipient_epoch = ?2
                   AND d.status IN ('stored', 'claimed', 'attempting', 'failed_retryable')
                   AND NOT (
                       d.status IN ('stored', 'failed_retryable')
                       AND d.inbox_fetched_at IS NOT NULL
                   )
                   AND (
                       (?3 IS NOT NULL AND d.msg_id = ?3)
                       OR (m.msg_type = 5 AND m.reply_to_msg_id = ?4)
                   )
                 LIMIT 1",
                params![recip_conv_id, recip_epoch, prev_rem_msg_id, parent_msg_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        if let Some((ex_short_id, ex_status, ex_hp, ex_hd)) = existing_pending {
            let suffix = if ex_status == "attempting" {
                " is already in flight"
            } else if ex_hp != 0 || ex_hd != 0 {
                " is already queued (held by pause/DND)"
            } else {
                " is already queued"
            };
            return Err(StoreError::InvalidState(format!(
                "a reminder (#{ex_short_id}) for #{parent_short_id}{suffix} for @{recip_name}"
            )));
        }

        let yard_paused: bool = tx
            .query_row("SELECT value FROM meta WHERE key = 'paused'", [], |r| {
                r.get::<_, String>(0)
            })
            .optional()?
            .is_some_and(|v| v == "1");
        let dnd_active = dnd_until.is_some_and(|until| until > now);
        let held_paused = i64::from(yard_paused);
        let held_dnd = i64::from(dnd_active);
        let held = yard_paused || dnd_active;

        let machine_id: String =
            tx.query_row("SELECT value FROM meta WHERE key = 'machine_id'", [], |r| {
                r.get(0)
            })?;
        let rem_msg_id = Uuid::now_v7().to_string();
        let rem_short_id = allocate_short_id_tx(tx, "message", &rem_msg_id, now)?;
        let sender_display = if sender_conv_id.is_none() {
            "callyard operator".to_string()
        } else {
            format!("@{sender_name}")
        };
        let body = format!(
            "Reminder: request #{parent_short_id} from {sender_display} is still awaiting your reply (`callyard reply {parent_short_id} ...`)."
        );
        let body_sha = sha256_hex(body.as_bytes());
        let recip_json = serde_json::to_string(&[&recip_name])?;
        let expires_at = now.saturating_add(12 * 60 * 60);

        tx.execute(
            "UPDATE request_obligations
             SET reminder_sent_at = ?1, reminder_msg_id = ?2, reminder_due_at = NULL, updated_at = ?1
             WHERE msg_id = ?3 AND recipient_conv_id = ?4 AND recipient_epoch = ?5 AND state = 'open'",
            params![now, rem_msg_id, parent_msg_id, recip_conv_id, recip_epoch],
        )?;

        tx.execute(
            "INSERT INTO messages
                (msg_id, short_id, origin_machine_id, sender_conv_id, sender_epoch, sender_name,
                 msg_type, reply_to_msg_id, causal_depth, body, body_sha256, created_at, expires_at,
                 brb_run_id, recipient_names_json)
             VALUES (?1, ?2, ?3, NULL, NULL, 'operator', 5, ?4, 0, ?5, ?6, ?7, ?8, NULL, ?9)",
            params![
                rem_msg_id,
                rem_short_id,
                machine_id,
                parent_msg_id,
                body,
                body_sha,
                now,
                expires_at,
                recip_json
            ],
        )?;

        let next_seq: i64 = tx.query_row(
            "SELECT COALESCE(MAX(recipient_seq), 0) + 1
             FROM deliveries
             WHERE recipient_conv_id = ?1 AND recipient_epoch = ?2 AND lane = 'peer'",
            params![recip_conv_id, recip_epoch],
            |r| r.get(0),
        )?;
        let dlv_id = format!("dlv-{}", Uuid::now_v7().simple());
        tx.execute(
            "INSERT INTO deliveries
                (delivery_id, msg_id, recipient_conv_id, recipient_epoch, recipient_seq,
                 lane, status, held_paused, held_dnd, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, 'peer', 'stored', ?6, ?7, ?8, ?8)",
            params![
                dlv_id,
                rem_msg_id,
                recip_conv_id,
                recip_epoch,
                next_seq,
                held_paused,
                held_dnd,
                now
            ],
        )?;

        Self::append_event_log_tx(
            tx,
            "owed_nagged",
            &serde_json::json!({
                "short_id": parent_short_id,
                "parent_short_id": parent_short_id,
                "reminder_short_id": rem_short_id,
                "reminder_msg_id": rem_msg_id,
                "recipient": recip_name,
                "held": held,
            }),
            now,
        )?;

        Ok(NaggedOwedResult {
            parent_msg_id,
            parent_short_id,
            reminder_msg_id: rem_msg_id,
            reminder_short_id: rem_short_id,
            recipient_conv_id: recip_conv_id,
            recipient_epoch: recip_epoch,
            recipient_name: recip_name,
            held,
        })
    }

    /// Operator-initiated durable dismissal of one or more open Type-2 request obligations.
    ///
    /// Marks matching `open` rows as `state = 'closed_unreplied'`,
    /// `closed_reason = 'dismissed_by_operator'`, disarms `reminder_due_at`, and drops any
    /// unsubmitted pending reminder deliveries for those obligations. Returns `dismissed_count = 0`
    /// idempotently when matching obligations are already replied or closed.
    #[allow(clippy::too_many_lines, clippy::type_complexity)]
    pub fn dismiss_owed_obligation_tx(
        tx: &Transaction<'_>,
        short_id_or_msg_id: &str,
        recipient_filter: Option<&str>,
        now: i64,
    ) -> Result<DismissedOwedResult, StoreError> {
        let _ = sync_closed_request_obligations_tx(tx, now)?;

        let id = short_id_or_msg_id.trim().trim_start_matches('#');
        if id.is_empty() {
            return Err(StoreError::InvalidState(
                "request ID cannot be empty".to_string(),
            ));
        }
        let recip_filter = recipient_filter.map(str::trim).filter(|s| !s.is_empty());

        let mut stmt = tx.prepare(
            "SELECT o.msg_id, pm.short_id, o.recipient_conv_id, o.recipient_epoch,
                    rm.name, o.state, o.reminder_msg_id
             FROM request_obligations o
             JOIN messages pm ON pm.msg_id = o.msg_id
             JOIN memberships rm
               ON rm.conversation_id = o.recipient_conv_id AND rm.epoch = o.recipient_epoch
             WHERE pm.msg_type = 2
               AND (pm.short_id = ?1 OR pm.msg_id = ?1)
             ORDER BY rm.name ASC, o.recipient_epoch DESC",
        )?;
        let all_rows: Vec<(String, String, String, i64, String, String, Option<String>)> = stmt
            .query_map([id], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        drop(stmt);

        if all_rows.is_empty() {
            return Err(StoreError::NotFound(format!(
                "no Type-2 request obligation found for `{id}`"
            )));
        }
        let parent_msg_id = all_rows[0].0.clone();
        let canonical_short_id = all_rows[0].1.clone();

        let matched: Vec<_> = if let Some(rf) = recip_filter {
            let rf_name = rf.trim_start_matches('@');
            let filtered: Vec<_> = all_rows
                .into_iter()
                .filter(|r| r.2 == rf || r.4.eq_ignore_ascii_case(rf_name))
                .collect();
            if filtered.is_empty() {
                return Err(StoreError::NotFound(format!(
                    "request #{canonical_short_id} has no obligation for recipient `{rf}`"
                )));
            }
            filtered
        } else {
            all_rows
        };

        let mut dismissed_recipients = Vec::new();
        let mut in_flight_reminders = 0usize;
        for (msg_id, _short_id, recip_conv_id, recip_epoch, recip_name, state, rem_msg_id) in
            matched
        {
            if state != "open" {
                continue;
            }
            let updated = tx.execute(
                "UPDATE request_obligations
                 SET state = 'closed_unreplied',
                     closed_reason = 'dismissed_by_operator',
                     reminder_due_at = NULL,
                     updated_at = ?1
                 WHERE msg_id = ?2 AND recipient_conv_id = ?3 AND recipient_epoch = ?4 AND state = 'open'",
                params![now, msg_id, recip_conv_id, recip_epoch],
            )?;
            if updated > 0 {
                let _ = tx.execute(
                    "UPDATE deliveries
                     SET status = 'dropped', held_paused = 0, held_dnd = 0,
                         claim_owner = NULL, daemon_gen = NULL, expected_attachment_gen = NULL,
                         last_error = 'parent Type-2 obligation dismissed by operator',
                         updated_at = ?1
                     WHERE recipient_conv_id = ?2
                       AND recipient_epoch = ?3
                       AND status IN ('stored', 'claimed', 'failed_retryable')
                       AND (
                           (?4 IS NOT NULL AND msg_id = ?4)
                           OR msg_id IN (
                               SELECT m.msg_id FROM messages m
                               WHERE m.msg_type = 5 AND m.reply_to_msg_id = ?5
                           )
                       )",
                    params![now, recip_conv_id, recip_epoch, rem_msg_id, msg_id],
                )?;
                let attempting_cnt: i64 = tx.query_row(
                    "SELECT COUNT(*)
                     FROM deliveries
                     WHERE recipient_conv_id = ?1
                       AND recipient_epoch = ?2
                       AND status = 'attempting'
                       AND (
                           (?3 IS NOT NULL AND msg_id = ?3)
                           OR msg_id IN (
                               SELECT m.msg_id FROM messages m
                               WHERE m.msg_type = 5 AND m.reply_to_msg_id = ?4
                           )
                       )",
                    params![recip_conv_id, recip_epoch, rem_msg_id, msg_id],
                    |r| r.get(0),
                )?;
                in_flight_reminders =
                    in_flight_reminders.saturating_add(usize::try_from(attempting_cnt).unwrap_or(0));
                dismissed_recipients.push(recip_name);
            }
        }

        let dismissed_count = dismissed_recipients.len();
        if dismissed_count > 0 {
            Self::append_event_log_tx(
                tx,
                "owed_dismissed",
                &serde_json::json!({
                    "short_id": canonical_short_id,
                    "dismissed_count": dismissed_count,
                    "recipients": dismissed_recipients,
                    "in_flight_reminders": in_flight_reminders,
                }),
                now,
            )?;
        }

        Ok(DismissedOwedResult {
            parent_msg_id,
            short_id: canonical_short_id,
            dismissed_count,
            dismissed_recipients,
            in_flight_reminders,
        })
    }

    /// Pre-submission race guard wrapper for standalone callers/tests (`H2`, `M4-04`).
    pub fn drop_if_stale_owed_reminder(
        &self,
        delivery_id: &str,
        msg_id: &str,
        now: i64,
    ) -> Result<bool, StoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let dropped = drop_if_stale_owed_reminder_tx(&tx, delivery_id, msg_id, now)?;
        if dropped {
            tx.commit()?;
        }
        Ok(dropped)
    }

    /// Updates an active attachment's state (`working`, `idle`, `waiting_approval`) and, when
    /// approval clears (`state != "waiting_approval"`), arms `reminder_due_at` for any open
    /// Type-2 request obligation whose delivery already reached `accepted` while approval was
    /// pending — strictly preserving permanent exclusion for any delivery that ever entered
    /// `unknown` (`uncertain_attempt_id IS NOT NULL`) (`H3`, `M4-04`).
    pub fn update_attachment_state_and_arm_reminders(
        &self,
        attachment_id: &str,
        state: &str,
        now: i64,
    ) -> Result<AttachmentStateUpdate, StoreError> {
        if !matches!(state, "working" | "idle" | "waiting_approval") {
            return Err(StoreError::InvalidState(format!(
                "invalid attachment state `{state}`"
            )));
        }
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let row: Option<(String, String)> = tx
            .query_row(
                "SELECT conversation_id, state FROM attachments WHERE attachment_id = ?1 AND active = 1",
                [attachment_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((conv_id, prev_state)) = row else {
            return Ok(AttachmentStateUpdate {
                exists: false,
                state_changed: false,
                armed_owed_reminders: 0,
            });
        };

        let state_changed = prev_state != state;
        let updated = if state_changed {
            tx.execute(
                "UPDATE attachments SET state = ?1, updated_at = ?2
                 WHERE attachment_id = ?3 AND active = 1",
                params![state, now, attachment_id],
            )?
        } else {
            1
        };
        let mut armed = 0usize;
        if updated == 1 && state != "waiting_approval" {
            let delay_secs: i64 = tx
                .query_row(
                    "SELECT value FROM meta WHERE key = 'owed_reminder_secs'",
                    [],
                    |r| r.get::<_, String>(0),
                )
                .optional()?
                .and_then(|s| s.parse::<u64>().ok())
                .and_then(|u| i64::try_from(u).ok())
                .filter(|&v| v > 0)
                .unwrap_or(i64::try_from(DEFAULT_OWED_REMINDER_SECS).unwrap_or(1800));
            let due_at = now.saturating_add(delay_secs);
            armed = tx.execute(
                "UPDATE request_obligations
                 SET delivered_at = COALESCE(delivered_at, ?1),
                     reminder_due_at = ?2,
                     updated_at = ?1
                 WHERE recipient_conv_id = ?3
                   AND state = 'open'
                   AND reminder_sent_at IS NULL
                   AND reminder_due_at IS NULL
                   AND EXISTS (
                       SELECT 1 FROM deliveries d
                       JOIN messages pm ON pm.msg_id = d.msg_id
                       WHERE d.msg_id = request_obligations.msg_id
                         AND d.recipient_conv_id = request_obligations.recipient_conv_id
                         AND d.recipient_epoch = request_obligations.recipient_epoch
                         AND d.status = 'accepted'
                         AND d.uncertain_attempt_id IS NULL
                         AND pm.expires_at > ?1
                   )",
                params![now, due_at, conv_id],
            )?;
        }
        tx.commit()?;
        Ok(AttachmentStateUpdate {
            exists: updated == 1,
            state_changed,
            armed_owed_reminders: armed,
        })
    }

    /// Updates an active attachment's state (`working`, `idle`, `waiting_approval`), sharing the
    /// exact approval-resolution reminder arming logic (`H3`, `M4-04`).
    pub fn set_attachment_state(
        &self,
        attachment_id: &str,
        state: &str,
        now: i64,
    ) -> Result<bool, StoreError> {
        let outcome = self.update_attachment_state_and_arm_reminders(attachment_id, state, now)?;
        Ok(outcome.exists)
    }

    // -----------------------------------------------------------------------
    // M4-02: Alerts, Mute, Urgent ACLs, Quiet Hours & Click-to-Focus Storage
    // -----------------------------------------------------------------------

    /// Reads the current alert/quiet-hours/reminder configuration from SQLite `meta` using a pure
    /// read transaction (never mutating SQLite on read so sleep reconciliation cannot be preempted,
    /// `H4`, `M4`).
    pub fn get_alert_config(&self, now: i64) -> Result<AlertConfig, StoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Deferred)?;
        let ac = Self::get_alert_config_tx(&tx, now)?;
        tx.commit()?;
        Ok(ac)
    }

    pub fn get_alert_config_tx(tx: &Transaction<'_>, now: i64) -> Result<AlertConfig, StoreError> {
        let read_meta = |key: &str| -> Result<Option<String>, StoreError> {
            tx.query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0))
                .optional()
                .map_err(StoreError::from)
        };

        let urgent_sound = read_meta("alerts_urgent_sound")?
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "default".to_string());
        let paired_audio_fallback =
            read_meta("alerts_paired_audio_fallback")?.is_some_and(|v| v == "1");
        let mut muted = read_meta("alerts_muted")?.is_some_and(|v| v == "1");
        let mut muted_until = read_meta("alerts_muted_until")?
            .filter(|s| !s.trim().is_empty())
            .and_then(|s| s.parse::<i64>().ok());
        // Pure read evaluation of mute expiration (writes happen only inside explicit write/expiry tx).
        if muted
            && let Some(until) = muted_until
            && until <= now
        {
            muted = false;
            muted_until = None;
        }
        let quiet_hours_spec = read_meta("quiet_hours_spec")?
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let quiet_hours_tz_offset_mins = read_meta("quiet_hours_tz_offset_mins")?
            .filter(|s| !s.trim().is_empty())
            .and_then(|s| s.parse::<i32>().ok());
        let owed_reminder_secs = read_meta("owed_reminder_secs")?
            .and_then(|s| s.parse::<u64>().ok())
            .filter(|&v| v > 0)
            .unwrap_or(DEFAULT_OWED_REMINDER_SECS);

        Ok(AlertConfig {
            urgent_sound,
            paired_audio_fallback,
            muted,
            muted_until,
            quiet_hours_spec,
            quiet_hours_tz_offset_mins,
            owed_reminder_secs,
        })
    }

    /// Sets or clears global alert mute inside an existing transaction (`M4-02`).
    pub fn set_alerts_muted_tx(
        tx: &Transaction<'_>,
        muted: bool,
        duration_secs: Option<u64>,
        now: i64,
    ) -> Result<(bool, Option<i64>), StoreError> {
        let until = if muted {
            duration_secs
                .map(|s| now.saturating_add(i64::try_from(s.max(1)).unwrap_or(i64::MAX / 2)))
        } else {
            None
        };
        tx.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES ('alerts_muted', ?1)",
            [if muted { "1" } else { "0" }],
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES ('alerts_muted_until', ?1)",
            [until.map_or_else(String::new, |u| u.to_string())],
        )?;
        Ok((muted, until))
    }

    /// Sets or clears global alert mute (with optional duration in seconds).
    pub fn set_alerts_muted(
        &self,
        muted: bool,
        duration_secs: Option<u64>,
        now: i64,
    ) -> Result<(bool, Option<i64>), StoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let res = Self::set_alerts_muted_tx(&tx, muted, duration_secs, now)?;
        tx.commit()?;
        Ok(res)
    }

    /// Sets or clears human quiet hours (`HH:MM-HH:MM`) inside an existing transaction (`M4-02`).
    pub fn set_quiet_hours_tx(
        tx: &Transaction<'_>,
        spec: Option<&str>,
        tz_offset_mins: Option<i32>,
    ) -> Result<(Option<String>, Option<i32>), StoreError> {
        tx.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES ('quiet_hours_spec', ?1)",
            [spec.unwrap_or("")],
        )?;
        if let Some(off) = tz_offset_mins {
            tx.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES ('quiet_hours_tz_offset_mins', ?1)",
                [off.to_string()],
            )?;
        } else if spec.is_none() {
            tx.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES ('quiet_hours_tz_offset_mins', '')",
                [],
            )?;
        }
        let stored_spec = tx
            .query_row(
                "SELECT value FROM meta WHERE key = 'quiet_hours_spec'",
                [],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let stored_tz = tx
            .query_row(
                "SELECT value FROM meta WHERE key = 'quiet_hours_tz_offset_mins'",
                [],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .filter(|s| !s.trim().is_empty())
            .and_then(|s| s.parse::<i32>().ok());
        Ok((stored_spec, stored_tz))
    }

    /// Sets or clears human quiet hours (`HH:MM-HH:MM`) and optional explicit timezone offset.
    pub fn set_quiet_hours(
        &self,
        spec: Option<&str>,
        tz_offset_mins: Option<i32>,
    ) -> Result<(), StoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let _ = Self::set_quiet_hours_tx(&tx, spec, tz_offset_mins)?;
        tx.commit()?;
        Ok(())
    }

    /// Updates alert sound, paired audio fallback opt-in, and/or owed reminder delay inside `tx`
    /// so callers can compose with `execute_idempotent` (`Add-M2`).
    pub fn set_alert_config_tx(
        tx: &Transaction<'_>,
        urgent_sound: Option<&str>,
        paired_audio_fallback: Option<bool>,
        owed_reminder_secs: Option<u64>,
    ) -> Result<(), StoreError> {
        if let Some(sound) = urgent_sound {
            tx.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES ('alerts_urgent_sound', ?1)",
                [sound.trim()],
            )?;
        }
        if let Some(fb) = paired_audio_fallback {
            tx.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES ('alerts_paired_audio_fallback', ?1)",
                [if fb { "1" } else { "0" }],
            )?;
        }
        if let Some(secs) = owed_reminder_secs {
            tx.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES ('owed_reminder_secs', ?1)",
                [secs.max(1).to_string()],
            )?;
        }
        Ok(())
    }

    /// Updates alert sound, paired audio fallback opt-in, and/or owed reminder delay.
    pub fn set_alert_config(
        &self,
        urgent_sound: Option<&str>,
        paired_audio_fallback: Option<bool>,
        owed_reminder_secs: Option<u64>,
    ) -> Result<(), StoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        Self::set_alert_config_tx(&tx, urgent_sound, paired_audio_fallback, owed_reminder_secs)?;
        tx.commit()?;
        Ok(())
    }

    /// Sets a live/offline member's `urgent_allowed` bit inside `tx` (`ADR-0004` high-impact ACL).
    pub fn set_member_urgent_allowed_tx(
        tx: &Transaction<'_>,
        member_name: &str,
        allowed: bool,
    ) -> Result<(String, bool), StoreError> {
        let clean = member_name.trim().trim_start_matches('@');
        let updated = tx.execute(
            "UPDATE memberships SET urgent_allowed = ?1
             WHERE name = ?2 AND status IN ('active', 'offline')",
            params![i64::from(allowed), clean],
        )?;
        if updated == 0 {
            return Err(StoreError::NotFound(format!("member `@{clean}` not found")));
        }
        Ok((clean.to_string(), allowed))
    }

    /// Atomically evaluates urgent ACL, mute, 10s per-conversation coalescing, and global 3/min
    /// urgent rate cap, snapshotting sender attachment/host identity for stale-surface-safe
    /// click-to-focus (`M4-02`, `H5`, `H6`).
    pub fn plan_and_record_alert(
        &self,
        p: &PlanAlertParams,
    ) -> Result<AlertPlanOutcome, StoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let out = Self::plan_and_record_alert_tx(&tx, p)?;
        tx.commit()?;
        Ok(out)
    }

    /// Transactional alert planning & persistence so `idempotency_ops` commits in the EXACT same
    /// SQLite `IMMEDIATE` transaction as the `alerts` row (`H6`, `H5`).
    #[allow(clippy::too_many_lines, clippy::type_complexity)]
    pub fn plan_and_record_alert_tx(
        tx: &Transaction<'_>,
        p: &PlanAlertParams,
    ) -> Result<AlertPlanOutcome, StoreError> {
        let urgency_str = if p.urgent { "urgent" } else { "normal" };
        let clean_msg = sanitize_inline_text(p.message.trim());
        if clean_msg.is_empty() {
            return Err(StoreError::InvalidState(
                "alert message cannot be empty".to_string(),
            ));
        }

        // 1. Urgent ACL: non-operator members MUST be explicitly allowlisted (`urgent_allowed = 1`)!
        if p.urgent && !p.is_operator {
            let Some((cid, ep)) = p.sender_conv_id.as_deref().zip(p.sender_epoch) else {
                return Err(StoreError::Forbidden(
                    "urgent alerts require an allowlisted joined member or verified operator"
                        .to_string(),
                ));
            };
            let allowed: bool = tx
                .query_row(
                    "SELECT urgent_allowed != 0 FROM memberships
                     WHERE conversation_id = ?1 AND epoch = ?2 AND status IN ('active', 'offline')",
                    params![cid, ep],
                    |r| r.get(0),
                )
                .optional()?
                .unwrap_or(false);
            if !allowed {
                return Err(StoreError::Forbidden(format!(
                    "member `@{}` is not allowlisted for `--urgent` alerts (operator must approve via `callyard alert allow-urgent @{}`)",
                    p.sender_name, p.sender_name
                )));
            }
        }

        // Snapshot sender's live attachment & host surface for stale-surface-safe click-to-focus!
        let snapshot: Option<(
            String,
            i64,
            String,
            Option<String>,
            Option<String>,
            String,
            String,
            Option<String>,
        )> = if let Some(ref cid) = p.sender_conv_id {
            tx.query_row(
                "SELECT a.attachment_id, a.attachment_gen, a.host_kind, a.host_instance,
                        a.host_surface, c.harness, c.native_id, c.resume_cmd
                 FROM attachments a
                 JOIN conversations c ON c.conversation_id = a.conversation_id
                 WHERE a.conversation_id = ?1 AND a.active = 1
                 ORDER BY a.attachment_gen DESC LIMIT 1",
                [cid],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                    ))
                },
            )
            .optional()?
        } else {
            None
        };

        let (
            target_att_id,
            target_att_gen,
            target_host_kind,
            target_host_instance,
            target_host_surface,
            target_resume_cmd,
        ) = match snapshot {
            Some((aid, agen, hk, hi, hs, harness, native_id, saved_resume)) => {
                let rcmd = saved_resume
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| format_safe_resume_cmd(&harness, &native_id));
                (Some(aid), Some(agen), Some(hk), hi, hs, Some(rcmd))
            }
            None => (None, None, None, None, None, None),
        };

        // 2. Check global mute (auto-expiring timed mute).
        let mut muted = tx
            .query_row(
                "SELECT value FROM meta WHERE key = 'alerts_muted'",
                [],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .is_some_and(|v| v == "1");
        if muted {
            let until = tx
                .query_row(
                    "SELECT value FROM meta WHERE key = 'alerts_muted_until'",
                    [],
                    |r| r.get::<_, String>(0),
                )
                .optional()?
                .filter(|s| !s.trim().is_empty())
                .and_then(|s| s.parse::<i64>().ok());
            if let Some(u) = until
                && u <= p.now
            {
                tx.execute(
                    "INSERT OR REPLACE INTO meta (key, value) VALUES ('alerts_muted', '0')",
                    [],
                )?;
                tx.execute(
                    "INSERT OR REPLACE INTO meta (key, value) VALUES ('alerts_muted_until', '')",
                    [],
                )?;
                muted = false;
            }
        }
        if muted {
            let alert_id = format!("alrt-{}", Uuid::now_v7().simple());
            tx.execute(
                "INSERT INTO alerts
                    (alert_id, sender_conv_id, sender_epoch, sender_name, urgency, message,
                     target_attachment_id, target_attachment_gen, target_host_kind,
                     target_host_instance, target_host_surface, target_resume_cmd,
                     route_taken, suppressed_reason, coalesced_count, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, 'suppressed', 'muted', 1, ?13, ?13)",
                params![
                    alert_id,
                    p.sender_conv_id,
                    p.sender_epoch,
                    p.sender_name,
                    urgency_str,
                    clean_msg,
                    target_att_id,
                    target_att_gen,
                    target_host_kind,
                    target_host_instance,
                    target_host_surface,
                    target_resume_cmd,
                    p.now
                ],
            )?;
            Self::append_event_log_tx(
                tx,
                "alert_suppressed",
                &serde_json::json!({
                    "alert_id": alert_id,
                    "sender": p.sender_name,
                    "sender_conv_id": p.sender_conv_id,
                    "urgent": p.urgent,
                    "queued": false,
                    "coalesced_count": 1,
                    "suppressed_reason": "muted",
                    "quiet_hours_silenced": false,
                    "preview": clean_msg.chars().take(120).collect::<String>(),
                }),
                p.now,
            )?;
            return Ok(AlertPlanOutcome {
                alert_id,
                should_deliver: false,
                coalesced: false,
                coalesced_count: 1,
                suppressed_reason: Some("muted".to_string()),
                quiet_hours_silenced: false,
                target_host_kind,
                target_host_instance,
                target_host_surface,
                target_resume_cmd,
            });
        }

        // 3. Per-conversation 10-second coalescing (matching sender + urgency; urgent never
        //    swallowed by an earlier normal alert, and definite delivery failures never consume
        //    the coalesce window, `H5`!).
        let coalesce_cutoff = p.now.saturating_sub(ALERT_COALESCE_WINDOW_SECS);
        let recent_same: Option<(String, i64)> = if let Some(ref cid) = p.sender_conv_id {
            tx.query_row(
                "SELECT alert_id, coalesced_count FROM alerts
                 WHERE sender_conv_id = ?1
                   AND urgency = ?2
                   AND suppressed_reason IS NULL
                   AND dismissed_at IS NULL
                   AND route_taken NOT IN ('delivery_failed', 'notifier_unavailable')
                   AND created_at > ?3
                 ORDER BY created_at DESC LIMIT 1",
                params![cid, urgency_str, coalesce_cutoff],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
        } else {
            tx.query_row(
                "SELECT alert_id, coalesced_count FROM alerts
                 WHERE sender_conv_id IS NULL
                   AND sender_name = ?1
                   AND urgency = ?2
                   AND suppressed_reason IS NULL
                   AND dismissed_at IS NULL
                   AND route_taken NOT IN ('delivery_failed', 'notifier_unavailable')
                   AND created_at > ?3
                 ORDER BY created_at DESC LIMIT 1",
                params![p.sender_name, urgency_str, coalesce_cutoff],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
        };
        if let Some((existing_id, prev_count)) = recent_same {
            let next_count = prev_count.saturating_add(1);
            tx.execute(
                "UPDATE alerts
                 SET coalesced_count = ?1, message = ?2, updated_at = ?3
                 WHERE alert_id = ?4",
                params![next_count, clean_msg, p.now, existing_id],
            )?;
            Self::append_event_log_tx(
                tx,
                "alert_coalesced",
                &serde_json::json!({
                    "alert_id": existing_id,
                    "sender": p.sender_name,
                    "sender_conv_id": p.sender_conv_id,
                    "urgent": p.urgent,
                    "queued": false,
                    "coalesced_count": next_count,
                    "suppressed_reason": "coalesced_10s",
                    "quiet_hours_silenced": p.quiet_hours_active,
                    "preview": clean_msg.chars().take(120).collect::<String>(),
                }),
                p.now,
            )?;
            return Ok(AlertPlanOutcome {
                alert_id: existing_id,
                should_deliver: false,
                coalesced: true,
                coalesced_count: next_count,
                suppressed_reason: Some("coalesced_10s".to_string()),
                quiet_hours_silenced: p.quiet_hours_active,
                target_host_kind,
                target_host_instance,
                target_host_surface,
                target_resume_cmd,
            });
        }

        // 4. Global urgent rate cap: at most 3 delivered/queued/uncertain urgent alerts per rolling
        //    60s window (definite pre-delivery failures & suppressed rows do NOT burn urgent slots,
        //    while crashed `dispatch_uncertain` rows CONTINUE counting so crash recovery never resets
        //    the urgent rate cap, `H5`, `Add-H2`!).
        if p.urgent {
            let minute_cutoff = p.now.saturating_sub(60);
            let recent_urgent: i64 = tx.query_row(
                "SELECT COUNT(*) FROM alerts
                 WHERE urgency = 'urgent'
                   AND (suppressed_reason IS NULL OR route_taken = 'dispatch_uncertain')
                   AND route_taken NOT IN ('suppressed', 'coalesced', 'delivery_failed', 'notifier_unavailable')
                   AND created_at > ?1",
                [minute_cutoff],
                |r| r.get(0),
            )?;
            if recent_urgent >= GLOBAL_URGENT_RATE_CAP_PER_MIN {
                let alert_id = format!("alrt-{}", Uuid::now_v7().simple());
                tx.execute(
                    "INSERT INTO alerts
                        (alert_id, sender_conv_id, sender_epoch, sender_name, urgency, message,
                         target_attachment_id, target_attachment_gen, target_host_kind,
                         target_host_instance, target_host_surface, target_resume_cmd,
                         route_taken, suppressed_reason, coalesced_count, created_at, updated_at)
                     VALUES (?1, ?2, ?3, ?4, 'urgent', ?5, ?6, ?7, ?8, ?9, ?10, ?11, 'suppressed', 'urgent_rate_limit', 1, ?12, ?12)",
                    params![
                        alert_id,
                        p.sender_conv_id,
                        p.sender_epoch,
                        p.sender_name,
                        clean_msg,
                        target_att_id,
                        target_att_gen,
                        target_host_kind,
                        target_host_instance,
                        target_host_surface,
                        target_resume_cmd,
                        p.now
                    ],
                )?;
                Self::append_event_log_tx(
                    tx,
                    "alert_suppressed",
                    &serde_json::json!({
                        "alert_id": alert_id,
                        "sender": p.sender_name,
                        "sender_conv_id": p.sender_conv_id,
                        "urgent": p.urgent,
                        "queued": false,
                        "coalesced_count": 1,
                        "suppressed_reason": "urgent_rate_limit",
                        "quiet_hours_silenced": p.quiet_hours_active,
                        "preview": clean_msg.chars().take(120).collect::<String>(),
                    }),
                    p.now,
                )?;
                return Ok(AlertPlanOutcome {
                    alert_id,
                    should_deliver: false,
                    coalesced: false,
                    coalesced_count: 1,
                    suppressed_reason: Some("urgent_rate_limit".to_string()),
                    quiet_hours_silenced: p.quiet_hours_active,
                    target_host_kind,
                    target_host_instance,
                    target_host_surface,
                    target_resume_cmd,
                });
            }
        }

        // 5. Eligible to deliver! Insert durably queued alert record (`Add-H2`: persists payload
        //    so crash recovery can finish never-started `'queued'` rows while marking crashed
        //    `'dispatching'` rows `'dispatch_uncertain'` without replay).
        let alert_id = format!("alrt-{}", Uuid::now_v7().simple());
        let dispatch_payload = serde_json::json!({
            "sender_name": p.sender_name,
            "sender_conv_id": p.sender_conv_id,
            "urgent": p.urgent,
            "clean_body": clean_msg,
            "target_resume_cmd": target_resume_cmd,
        })
        .to_string();
        tx.execute(
            "INSERT INTO alerts
                (alert_id, sender_conv_id, sender_epoch, sender_name, urgency, message,
                 target_attachment_id, target_attachment_gen, target_host_kind,
                 target_host_instance, target_host_surface, target_resume_cmd,
                 route_taken, suppressed_reason, dispatch_payload_json,
                 coalesced_count, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, 'queued', NULL, ?13, 1, ?14, ?14)",
            params![
                alert_id,
                p.sender_conv_id,
                p.sender_epoch,
                p.sender_name,
                urgency_str,
                clean_msg,
                target_att_id,
                target_att_gen,
                target_host_kind,
                target_host_instance,
                target_host_surface,
                target_resume_cmd,
                dispatch_payload,
                p.now
            ],
        )?;

        Self::append_event_log_tx(
            tx,
            "alert_sent",
            &serde_json::json!({
                "alert_id": alert_id,
                "sender": p.sender_name,
                "sender_conv_id": p.sender_conv_id,
                "urgent": p.urgent,
                "queued": true,
                "coalesced_count": 1,
                "suppressed_reason": serde_json::Value::Null,
                "quiet_hours_silenced": p.quiet_hours_active,
                "preview": clean_msg.chars().take(120).collect::<String>(),
            }),
            p.now,
        )?;

        Ok(AlertPlanOutcome {
            alert_id,
            should_deliver: true,
            coalesced: false,
            coalesced_count: 1,
            suppressed_reason: None,
            quiet_hours_silenced: p.quiet_hours_active,
            target_host_kind,
            target_host_instance,
            target_host_surface,
            target_resume_cmd,
        })
    }

    /// Startup crash recovery for durable alert dispatch (`Add-H2`):
    /// - Any alert still in `'dispatching'` when the prior daemon crashed MAY have already
    ///   invoked `cmux`/`osascript`/`CallyardNotifier.app`, so mark it `'dispatch_uncertain'`
    ///   and clear `dispatch_payload_json` (NEVER auto-replayed!).
    /// - Never-started `'queued'` rows remain queued so the alert dispatcher drains them cleanly.
    pub fn recover_alerts_on_startup(&self, now: i64) -> Result<AlertRecoveryReport, StoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let report = Self::recover_alerts_on_startup_tx(&tx, now)?;
        tx.commit()?;
        Ok(report)
    }

    pub(crate) fn recover_alerts_on_startup_tx(
        tx: &Transaction<'_>,
        now: i64,
    ) -> Result<AlertRecoveryReport, StoreError> {
        // Leave `suppressed_reason` NULL on `'dispatch_uncertain'` rows: the alert was NOT
        // suppressed (external I/O may have already run), so it must remain counted toward the
        // 3/min urgent rate cap across crash recovery (`Add-H2`).
        // Emit per-alert `alert_delivery_completed` events inside the SAME transaction (`M5`).
        let crashed_rows: Vec<(String, Option<String>, String, String, String)> = {
            let mut stmt = tx.prepare(
                "SELECT alert_id, sender_conv_id, sender_name, urgency, message
                 FROM alerts
                 WHERE route_taken = 'dispatching'",
            )?;
            stmt.query_map([], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            })?
            .collect::<Result<Vec<_>, _>>()?
        };
        let marked_uncertain = tx.execute(
            "UPDATE alerts
             SET route_taken = 'dispatch_uncertain',
                 dispatch_payload_json = NULL,
                 updated_at = ?1
             WHERE route_taken = 'dispatching'",
            [now],
        )?;
        for (aid, scid, sname, urg, msg) in crashed_rows {
            Self::append_event_log_tx(
                tx,
                "alert_delivery_completed",
                &serde_json::json!({
                    "alert_id": aid,
                    "sender": sname,
                    "sender_conv_id": scid,
                    "urgent": urg == "urgent",
                    "delivered": false,
                    "uncertain": true,
                    "route": "dispatch_uncertain",
                    "suppressed_reason": serde_json::Value::Null,
                    "preview": msg.chars().take(120).collect::<String>(),
                }),
                now,
            )?;
        }
        let pending_queued = usize::try_from(tx.query_row(
            "SELECT COUNT(*) FROM alerts WHERE route_taken = 'queued'",
            [],
            |r| r.get::<_, i64>(0),
        )?)
        .unwrap_or(0);
        Ok(AlertRecoveryReport {
            marked_uncertain,
            pending_queued,
        })
    }

    /// Atomically claims the oldest durably `'queued'` alert for external dispatch, re-evaluating
    /// live mute & alert configuration inside the SAME `BEGIN IMMEDIATE` transaction right before
    /// external I/O (`Add-H2`, `Add-H3`).
    ///
    /// If the yard became muted while the alert was queued, marks the alert `'suppressed'`
    /// (`suppressed_reason = 'muted'`) without performing any OS/host I/O and loops to the next row.
    /// Otherwise commits `route_taken = 'dispatching'` BEFORE returning the job so a crash during
    /// external I/O can never auto-replay the alert.
    #[allow(clippy::type_complexity)]
    pub fn claim_next_queued_alert(
        &self,
        now: i64,
    ) -> Result<Option<(PendingAlertDispatch, AlertConfig)>, StoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let ac = Self::get_alert_config_tx(&tx, now)?;

        loop {
            let row: Option<(String, Option<String>, String, String, String, Option<String>)> = tx
                .query_row(
                    "SELECT alert_id, sender_conv_id, sender_name, urgency, message, target_resume_cmd
                     FROM alerts
                     WHERE route_taken = 'queued'
                     ORDER BY created_at ASC, rowid ASC
                     LIMIT 1",
                    [],
                    |r| {
                        Ok((
                            r.get(0)?,
                            r.get(1)?,
                            r.get(2)?,
                            r.get(3)?,
                            r.get(4)?,
                            r.get(5)?,
                        ))
                    },
                )
                .optional()?;
            let Some((alert_id, sender_conv_id, sender_name, urgency, message, target_resume_cmd)) =
                row
            else {
                tx.commit()?;
                return Ok(None);
            };

            // Live mute recheck immediately before dispatch (`Add-H3`, `M5`)!
            if ac.muted {
                let updated = tx.execute(
                    "UPDATE alerts
                     SET route_taken = 'suppressed',
                         suppressed_reason = 'muted',
                         dispatch_payload_json = NULL,
                         updated_at = ?1
                     WHERE alert_id = ?2 AND route_taken = 'queued'",
                    params![now, alert_id],
                )?;
                if updated == 1 {
                    Self::append_event_log_tx(
                        &tx,
                        "alert_suppressed",
                        &serde_json::json!({
                            "alert_id": alert_id,
                            "sender": sender_name,
                            "sender_conv_id": sender_conv_id,
                            "urgent": urgency == "urgent",
                            "queued": false,
                            "coalesced_count": 1,
                            "suppressed_reason": "muted",
                            "quiet_hours_silenced": false,
                            "preview": message.chars().take(120).collect::<String>(),
                        }),
                        now,
                    )?;
                }
                continue;
            }

            let claimed = tx.execute(
                "UPDATE alerts
                 SET route_taken = 'dispatching', updated_at = ?1
                 WHERE alert_id = ?2 AND route_taken = 'queued'",
                params![now, alert_id],
            )?;
            if claimed != 1 {
                continue;
            }
            tx.commit()?;
            return Ok(Some((
                PendingAlertDispatch {
                    alert_id,
                    sender_conv_id,
                    sender_name,
                    urgent: urgency == "urgent",
                    clean_body: message,
                    target_resume_cmd,
                },
                ac,
            )));
        }
    }

    /// Atomically updates the final `route_taken` (and optional `suppressed_reason`) on a recorded
    /// alert, clears `dispatch_payload_json`, AND appends `alert_delivery_completed` inside the
    /// same `IMMEDIATE` transaction so completion can never overtake `alert_sent` or publish if
    /// persistence fails (`H5`).
    pub fn update_alert_route_with_event(
        &self,
        alert_id: &str,
        route_taken: &str,
        suppressed_reason: Option<&str>,
        completion_payload: &serde_json::Value,
        now: i64,
    ) -> Result<bool, StoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let updated = tx.execute(
            "UPDATE alerts
             SET route_taken = ?1,
                 suppressed_reason = COALESCE(?2, suppressed_reason),
                 dispatch_payload_json = NULL,
                 updated_at = ?3
             WHERE alert_id = ?4",
            params![route_taken, suppressed_reason, now, alert_id],
        )?;
        if updated == 1 {
            Self::append_event_log_tx(&tx, "alert_delivery_completed", completion_payload, now)?;
        }
        tx.commit()?;
        Ok(updated == 1)
    }

    /// Updates the final `route_taken` (and optional `suppressed_reason`) on a recorded alert and
    /// clears `dispatch_payload_json`.
    pub fn update_alert_route(
        &self,
        alert_id: &str,
        route_taken: &str,
        suppressed_reason: Option<&str>,
        now: i64,
    ) -> Result<(), StoreError> {
        let conn = self.lock_conn()?;
        conn.execute(
            "UPDATE alerts
             SET route_taken = ?1,
                 suppressed_reason = COALESCE(?2, suppressed_reason),
                 dispatch_payload_json = NULL,
                 updated_at = ?3
             WHERE alert_id = ?4",
            params![route_taken, suppressed_reason, now, alert_id],
        )?;
        Ok(())
    }

    /// Loads a recorded alert by ID for stale-surface-safe click-to-focus verification (`M4-02`).
    pub fn get_alert_by_id(&self, alert_id: &str) -> Result<Option<AlertRecord>, StoreError> {
        let conn = self.lock_conn()?;
        conn.query_row(
            "SELECT alert_id, sender_conv_id, sender_epoch, sender_name, urgency, message,
                    target_attachment_id, target_attachment_gen, target_host_kind,
                    target_host_instance, target_host_surface, target_resume_cmd,
                    route_taken, suppressed_reason, coalesced_count, created_at
             FROM alerts WHERE alert_id = ?1",
            [alert_id],
            |r| {
                Ok(AlertRecord {
                    alert_id: r.get(0)?,
                    sender_conv_id: r.get(1)?,
                    sender_epoch: r.get(2)?,
                    sender_name: r.get(3)?,
                    urgency: r.get(4)?,
                    message: r.get(5)?,
                    target_attachment_id: r.get(6)?,
                    target_attachment_gen: r.get(7)?,
                    target_host_kind: r.get(8)?,
                    target_host_instance: r.get(9)?,
                    target_host_surface: r.get(10)?,
                    target_resume_cmd: r.get(11)?,
                    route_taken: r.get(12)?,
                    suppressed_reason: r.get(13)?,
                    coalesced_count: r.get(14)?,
                    created_at: r.get(15)?,
                })
            },
        )
        .optional()
        .map_err(StoreError::from)
    }

    /// Returns another active conversation currently owning `(host_kind, host_instance, host_surface)`
    /// (excluding `expected_conv_id`), if any, so click-to-focus refuses to focus a surface reused
    /// by a DIFFERENT session even if the prior session's attachment has not detached yet or shares
    /// the same integer `updated_at` second (`Codex #9`, `H7`).
    pub fn find_conflicting_surface_owner(
        &self,
        host_kind: &str,
        host_instance: &str,
        host_surface: &str,
        expected_conv_id: &str,
    ) -> Result<Option<(String, Option<String>)>, StoreError> {
        let conn = self.lock_conn()?;
        conn.query_row(
            "SELECT a.conversation_id, m.name
             FROM attachments a
             LEFT JOIN memberships m
               ON m.conversation_id = a.conversation_id AND m.status = 'active'
             WHERE a.active = 1
               AND a.host_kind = ?1
               AND a.host_instance = ?2
               AND a.host_surface = ?3
               AND a.conversation_id != ?4
             ORDER BY a.updated_at DESC, a.rowid DESC LIMIT 1",
            params![host_kind, host_instance, host_surface, expected_conv_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(StoreError::from)
    }

    /// Returns the newest active conversation ID currently owning `(host_kind, host_instance, host_surface)`.
    pub fn find_live_surface_owner(
        &self,
        host_kind: &str,
        host_instance: &str,
        host_surface: &str,
    ) -> Result<Option<(String, Option<String>)>, StoreError> {
        let conn = self.lock_conn()?;
        conn.query_row(
            "SELECT a.conversation_id, m.name
             FROM attachments a
             LEFT JOIN memberships m
               ON m.conversation_id = a.conversation_id AND m.status = 'active'
             WHERE a.active = 1
               AND a.host_kind = ?1
               AND a.host_instance = ?2
               AND a.host_surface = ?3
             ORDER BY a.updated_at DESC, a.rowid DESC LIMIT 1",
            params![host_kind, host_instance, host_surface],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(StoreError::from)
    }

    /// Loads the latest active host attachment for a specific `conversation_id` (used by `FocusAlert`).
    pub fn get_active_host_attachment_for_conv(
        &self,
        conversation_id: &str,
    ) -> Result<Option<crate::HostAttachmentRecord>, StoreError> {
        let conn = self.lock_conn()?;
        conn.query_row(
            "SELECT a.attachment_id, a.conversation_id, m.epoch, m.name,
                    c.harness, c.native_id, a.root_pid, a.root_pid_start_time,
                    a.host_kind, a.host_instance, a.host_surface,
                    a.endpoint_meta_json, a.os_window_meta_json, c.cwd, c.resume_cmd
             FROM attachments a
             JOIN conversations c ON c.conversation_id = a.conversation_id
             LEFT JOIN memberships m
               ON m.conversation_id = a.conversation_id AND m.status IN ('active', 'offline')
             WHERE a.conversation_id = ?1 AND a.active = 1
             ORDER BY a.attachment_gen DESC LIMIT 1",
            [conversation_id],
            |r| {
                let em_str: String = r.get(11)?;
                let ow_str: String = r.get(12)?;
                Ok(crate::HostAttachmentRecord {
                    attachment_id: r.get(0)?,
                    conversation_id: r.get(1)?,
                    membership_epoch: r.get(2)?,
                    member_name: r.get(3)?,
                    harness: r.get(4)?,
                    native_session_id: r.get(5)?,
                    root_pid: u32::try_from(r.get::<_, i64>(6)?).unwrap_or(0),
                    root_pid_start_time: r.get(7)?,
                    host_kind: r.get(8)?,
                    host_instance: r.get(9)?,
                    host_surface: r.get(10)?,
                    endpoint_meta: serde_json::from_str(&em_str).unwrap_or_default(),
                    os_window_meta: serde_json::from_str(&ow_str).unwrap_or_default(),
                    cwd: r.get(13)?,
                    resume_cmd: r.get(14)?,
                })
            },
        )
        .optional()
        .map_err(StoreError::from)
    }

    /// Lists recent alerts (newest first) for `WatchSnapshot`.
    pub fn list_recent_alerts(&self, limit: usize) -> Result<Vec<AlertRecordView>, StoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Deferred)?;
        Self::list_recent_alerts_tx(&tx, limit)
    }

    pub(crate) fn list_recent_alerts_tx(
        tx: &Transaction<'_>,
        limit: usize,
    ) -> Result<Vec<AlertRecordView>, StoreError> {
        let cap = i64::try_from(limit.clamp(1, 100)).unwrap_or(20);
        let mut stmt = tx.prepare(
            "SELECT alert_id, sender_name, urgency, message, route_taken,
                    suppressed_reason, coalesced_count, target_host_kind,
                    target_resume_cmd, dismissed_at, created_at
             FROM alerts
             ORDER BY (CASE WHEN dismissed_at IS NULL
                             AND suppressed_reason IS NULL
                             AND route_taken NOT LIKE 'suppressed%' THEN 0 ELSE 1 END) ASC,
                      created_at DESC
             LIMIT ?1",
        )?;
        let rows = stmt
            .query_map([cap], |r| {
                Ok(AlertRecordView {
                    alert_id: r.get(0)?,
                    sender_name: r.get(1)?,
                    urgency: r.get(2)?,
                    message: r.get(3)?,
                    route_taken: r.get(4)?,
                    suppressed_reason: r.get(5)?,
                    coalesced_count: r.get(6)?,
                    target_host_kind: r.get(7)?,
                    target_resume_cmd: r.get(8)?,
                    dismissed_at: r.get(9)?,
                    created_at: r.get(10)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Reads the entire `WatchSnapshot` state and its `latest_seq` event cursor inside ONE
    /// consistent SQLite `IMMEDIATE` transaction so intervening state changes can never skew the
    /// Reads all data needed to build a `WatchSnapshot` inside ONE pure read-only SQLite
    /// `Deferred` transaction (`M4`) so `members`, `open_owed`, `recent_alerts`, `active_brb`,
    /// `persisted_guardrails_mode`, `paused_reason` (`Add-L1`), and `latest_seq` represent a
    /// single consistent point-in-time snapshot bounded comfortably under the 1 MiB wire cap (`Add-M3`).
    #[allow(clippy::too_many_lines)]
    pub fn read_watch_snapshot_data(
        &self,
        event_limit: usize,
        alert_limit: usize,
        now: i64,
    ) -> Result<WatchSnapshotData, StoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Deferred)?;

        let machine_id: String = tx
            .query_row("SELECT value FROM meta WHERE key = 'machine_id'", [], |r| {
                r.get(0)
            })
            .optional()?
            .unwrap_or_default();
        let persisted_guardrails_mode = tx
            .query_row(
                "SELECT value FROM meta WHERE key = 'guardrails_mode'",
                [],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .and_then(|raw| raw.parse::<GuardrailMode>().ok())
            .unwrap_or(GuardrailMode::Standard);
        let paused: bool = tx
            .query_row("SELECT value FROM meta WHERE key = 'paused'", [], |r| {
                r.get::<_, String>(0)
            })
            .optional()?
            .is_some_and(|v| v == "1");
        let pause_reason = if paused {
            tx.query_row(
                "SELECT value FROM meta WHERE key = 'paused_reason'",
                [],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .filter(|s| !s.trim().is_empty())
        } else {
            None
        };

        let alert_config = Self::get_alert_config_tx(&tx, now)?;
        let all_members = Self::list_members_tx(&tx, true)?;
        let total_members = all_members.len();
        let waiting_approval_count = all_members
            .iter()
            .filter(|m| m.attachment_state == "waiting_approval")
            .count();
        let mut members = Vec::with_capacity(all_members.len().min(256));
        let mut m_bytes = 2usize;
        let mut members_truncated = false;
        for m in all_members {
            let b = serde_json::to_vec(&m).map_or(256, |v| v.len());
            if !members.is_empty() && m_bytes.saturating_add(b + 1) > MAX_WATCH_MEMBERS_BYTES {
                members_truncated = true;
                break;
            }
            m_bytes = m_bytes.saturating_add(b + 1);
            members.push(m);
        }

        let owed_page = Self::list_owed_obligations_readonly_tx(
            &tx,
            &OwedQueryScope::OperatorAll,
            false,
            now,
            MAX_WATCH_OWED_BYTES,
            true,
        )?;
        let alert_cap = alert_limit.clamp(1, 50);
        let mut recent_alerts = Self::list_recent_alerts_tx(&tx, alert_cap.saturating_add(1))?;
        let mut alerts_truncated = if recent_alerts.len() > alert_cap {
            recent_alerts.truncate(alert_cap);
            true
        } else {
            false
        };
        let active_brb = Self::get_active_brb_view_readonly_tx(&tx)?;

        // V5 Companion fields (`ADR-0012` §7, `I8`, `I9`): groups, pending confirmations,
        // durable operator mailbox, authoritative `attention_total_count`, and Companion trust.
        let all_groups = Self::list_groups_readonly_tx(&tx)?;
        let total_groups = all_groups.len();
        let mut groups = Vec::with_capacity(all_groups.len());
        let mut g_bytes = 2usize;
        let mut groups_truncated = false;
        for g in all_groups {
            let b = serde_json::to_vec(&g).map_or(128, |v| v.len());
            if !groups.is_empty()
                && g_bytes.saturating_add(b + 1) > crate::m45a_store::MAX_WATCH_GROUPS_BYTES
            {
                groups_truncated = true;
                break;
            }
            g_bytes = g_bytes.saturating_add(b + 1);
            groups.push(g);
        }

        let (
            mut pending_confirmations,
            total_pending_confirmations,
            mut pending_confirmations_truncated,
        ) = Self::list_pending_confirmations_readonly_tx(
            &tx,
            now,
            crate::m45a_store::MAX_WATCH_CONFIRMATIONS_BYTES,
        )?;
        let (mut operator_mailbox, unread_operator_replies, mut operator_mailbox_truncated) =
            Self::list_operator_mailbox_readonly_tx(
                &tx,
                crate::m45a_store::MAX_WATCH_MAILBOX_BYTES,
            )?;
        let (trust_raw, _) = Self::get_companion_trust_raw_tx(&tx)?;
        let companion_trusted = trust_raw.is_some();

        let active_undismissed_alerts = usize::try_from(tx.query_row(
            "SELECT COUNT(*) FROM alerts
             WHERE dismissed_at IS NULL
               AND suppressed_reason IS NULL
               AND route_taken NOT LIKE 'suppressed%'",
            [],
            |r| r.get::<_, i64>(0),
        )?)
        .unwrap_or(0);
        let brb_needs_operator = usize::from(active_brb.as_ref().is_some_and(|b| {
            matches!(
                b.status,
                callyard_protocol::BrbRunStatus::AwaitingOperator
                    | callyard_protocol::BrbRunStatus::Active
            ) && b.members.iter().any(|m| {
                matches!(
                    m.decision,
                    callyard_protocol::BrbDecision::WaitPls
                        | callyard_protocol::BrbDecision::DepartedMidRun
                )
            })
        }));

        // Authoritative total across all actionable `Attention` buckets (`I8`/`I9`).
        let attention_total_count = total_pending_confirmations
            .saturating_add(active_undismissed_alerts)
            .saturating_add(waiting_approval_count)
            .saturating_add(unread_operator_replies)
            .saturating_add(owed_page.total_count)
            .saturating_add(brb_needs_operator);

        let cap = event_limit.clamp(1, 200);
        let (_, max_seq, _) = Self::poll_event_log_tx(&tx, i64::MAX, 1)?;
        let after_seq = max_seq.saturating_sub(i64::try_from(cap).unwrap_or(50));
        let (mut recent_events, latest_seq, _) = Self::poll_event_log_tx(&tx, after_seq, cap)?;

        let mut open_owed = owed_page.items;
        let total_open_owed = owed_page.total_count;
        let mut open_owed_truncated = owed_page.truncated;
        let mut pause_reason = pause_reason;
        let mut active_brb = active_brb;

        // Bound `active_brb` member text previews and `pause_reason` up front so giant resume
        // notes/wait reasons can never blow past the 768 KiB serialized frame ceiling (`M2`),
        // while keeping full verbatim notes retrievable via `BrbStatus`.
        if let Some(ref mut brb) = active_brb {
            if brb.reason.len() > 512 {
                brb.reason = format!("{}...", brb.reason.chars().take(509).collect::<String>());
            }
            for bm in &mut brb.members {
                if let Some(ref mut rn) = bm.resume_note
                    && rn.len() > 256
                {
                    *rn = format!("{}...", rn.chars().take(253).collect::<String>());
                }
                if let Some(ref mut wr) = bm.wait_reason
                    && wr.len() > 256
                {
                    *wr = format!("{}...", wr.chars().take(253).collect::<String>());
                }
            }
        }
        if let Some(ref mut pr) = pause_reason
            && pr.len() > 512
        {
            *pr = format!("{}...", pr.chars().take(509).collect::<String>());
        }

        // Enforce strict FINAL serialized-frame budget (`<= 768 KiB` including `active_brb`,
        // config fields, `pause_reason`, and a 4 KiB `RpcResponse` envelope margin, `M2`) while
        // keeping every authoritative `total_*` and `attention_total_count` counter intact!
        let envelope_margin_bytes: usize = 4096;
        let measure_total_bytes = |members: &[MemberSummary],
                                   open_owed: &[OwedObligationView],
                                   active_brb: &Option<BrbRunView>,
                                   recent_alerts: &[AlertRecordView],
                                   recent_events: &[EventLogEntry],
                                   groups: &[GroupSummary],
                                   pending_confirmations: &[ConfirmationSummaryView],
                                   operator_mailbox: &[OperatorMailboxEntryView],
                                   pause_reason: &Option<String>,
                                   alert_config: &AlertConfig|
         -> usize {
            envelope_margin_bytes
                .saturating_add(serde_json::to_vec(members).map_or(0, |v| v.len()))
                .saturating_add(serde_json::to_vec(open_owed).map_or(0, |v| v.len()))
                .saturating_add(serde_json::to_vec(active_brb).map_or(0, |v| v.len()))
                .saturating_add(serde_json::to_vec(recent_alerts).map_or(0, |v| v.len()))
                .saturating_add(serde_json::to_vec(recent_events).map_or(0, |v| v.len()))
                .saturating_add(serde_json::to_vec(groups).map_or(0, |v| v.len()))
                .saturating_add(serde_json::to_vec(pending_confirmations).map_or(0, |v| v.len()))
                .saturating_add(serde_json::to_vec(operator_mailbox).map_or(0, |v| v.len()))
                .saturating_add(pause_reason.as_ref().map_or(0, String::len))
                .saturating_add(
                    alert_config
                        .quiet_hours_spec
                        .as_ref()
                        .map_or(0, String::len),
                )
                .saturating_add(alert_config.urgent_sound.len())
        };

        let budget = crate::m45a_store::MAX_WATCH_SNAPSHOT_TOTAL_BYTES;
        loop {
            let cur_bytes = measure_total_bytes(
                &members,
                &open_owed,
                &active_brb,
                &recent_alerts,
                &recent_events,
                &groups,
                &pending_confirmations,
                &operator_mailbox,
                &pause_reason,
                &alert_config,
            );
            if cur_bytes <= budget {
                break;
            }
            let aggressive = cur_bytes.saturating_sub(budget) > 16 * 1024;
            if !recent_events.is_empty() {
                let drop_n = if aggressive {
                    (recent_events.len() / 2).max(1)
                } else {
                    1
                };
                recent_events.drain(0..drop_n);
            } else if !recent_alerts.is_empty() {
                let drop_n = if aggressive {
                    (recent_alerts.len() / 2).max(1)
                } else {
                    1
                };
                recent_alerts.truncate(recent_alerts.len().saturating_sub(drop_n));
                alerts_truncated = true;
            } else if !operator_mailbox.is_empty() {
                let drop_n = if aggressive {
                    (operator_mailbox.len() / 2).max(1)
                } else {
                    1
                };
                operator_mailbox.truncate(operator_mailbox.len().saturating_sub(drop_n));
                operator_mailbox_truncated = true;
            } else if !open_owed.is_empty() {
                let drop_n = if aggressive {
                    (open_owed.len() / 2).max(1)
                } else {
                    1
                };
                open_owed.truncate(open_owed.len().saturating_sub(drop_n));
                open_owed_truncated = true;
            } else if let Some(ref mut brb) = active_brb
                && !brb.members.is_empty()
            {
                let drop_n = if aggressive {
                    (brb.members.len() / 2).max(1)
                } else {
                    1
                };
                brb.members
                    .truncate(brb.members.len().saturating_sub(drop_n));
            } else if !pending_confirmations.is_empty() {
                let drop_n = if aggressive {
                    (pending_confirmations.len() / 2).max(1)
                } else {
                    1
                };
                pending_confirmations.truncate(pending_confirmations.len().saturating_sub(drop_n));
                pending_confirmations_truncated = true;
            } else if !groups.is_empty() {
                let drop_n = if aggressive {
                    (groups.len() / 2).max(1)
                } else {
                    1
                };
                groups.truncate(groups.len().saturating_sub(drop_n));
                groups_truncated = true;
            } else if !members.is_empty() {
                let drop_n = if aggressive {
                    (members.len() / 2).max(1)
                } else {
                    1
                };
                members.truncate(members.len().saturating_sub(drop_n));
                members_truncated = true;
            } else {
                break;
            }
        }

        tx.commit()?;
        Ok(WatchSnapshotData {
            machine_id,
            persisted_guardrails_mode,
            paused,
            pause_reason,
            alert_config,
            members,
            total_members,
            members_truncated,
            open_owed,
            total_open_owed,
            open_owed_truncated,
            active_brb,
            recent_alerts,
            alerts_truncated,
            recent_events,
            latest_seq,
            groups,
            total_groups,
            groups_truncated,
            pending_confirmations,
            total_pending_confirmations,
            pending_confirmations_truncated,
            operator_mailbox,
            operator_mailbox_truncated,
            unread_operator_replies,
            attention_total_count,
            companion_trusted,
        })
    }
}
