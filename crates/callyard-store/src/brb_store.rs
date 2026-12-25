//! Transactional SQLite persistence for Milestone M3:
//! - Planned restarts (`brb_runs` & `brb_responses`, atomic `--then` grants, mid-countdown joins,
//!   `departed_mid_run`, post-boot 10-minute monitoring & welcome-back delivery)
//! - Boot-ID / host-instance / PID restart cause classification & sleep-aware clock offsets
//! - Recorded host surface & OS window metadata lookup

use std::collections::HashSet;

use callyard_protocol::{
    BrbDecision, BrbInitiatorKind, BrbMemberView, BrbRunStatus, BrbRunView, RestartCause,
    build_brb_cancel_body, build_brb_countdown_body, build_brb_welcome_back_body,
    build_unplanned_restart_body, format_safe_resume_cmd, sanitize_inline_text, sha256_hex,
};
use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};
use uuid::Uuid;

use crate::error::StoreError;
use crate::store::{Store, allocate_short_id_tx};

/// Default `brb` wait countdown in seconds (`SPEC.md` L89: 2-minute default).
pub const DEFAULT_BRB_WAIT_SECS: u64 = 120;

/// Default post-boot missing-member monitor window in awake seconds (`SPEC.md` L91: 10 minutes).
pub const DEFAULT_POST_BOOT_MONITOR_SECS: i64 = 10 * 60;

/// Maximum age (in seconds) of a `brb` run eligible to transition into `post_boot_monitoring`
/// on a subsequent reboot or host quit (`H5`). Older runs are marked `finished` (superseded).
pub const MAX_POST_BOOT_BRB_AGE_SECS: i64 = 24 * 60 * 60;

/// Maximum time (in seconds) an untouched `awaiting_operator` `brb` run stays open past its
/// deadline/last-update before ageing out to `finished` so abandoned runs never reopen days later (`R2-M4`).
pub const MAX_AWAITING_OPERATOR_AGE_SECS: i64 = 60 * 60;

type ExistingRunRow = (
    String,
    String,
    String,
    String,
    String,
    Option<String>,
    Option<String>,
);
type GrantDiagRow = (String, Option<String>, Option<String>, i64, Option<i64>);
type ProceedRunRow = (
    String,
    String,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    i64,
    Option<i64>,
);
type CancelRunRow = (String, String, String, Option<i64>, Option<String>);

/// Parameters for starting or refreshing a `brb` run inside a SQLite transaction.
#[derive(Debug, Clone)]
pub struct BrbStartParams {
    pub reason: String,
    pub wait_secs: u64,
    pub initiator_kind: BrbInitiatorKind,
    pub initiator_name: String,
    pub initiator_conv_id: Option<String>,
    pub then_cmd: Option<String>,
    pub then_cmd_hash: Option<String>,
    pub grant_client_id: Option<String>,
    pub current_boot_id: String,
    pub now: i64,
}

/// Parameters for recording a member's readiness reply to a `brb` run.
#[derive(Debug, Clone)]
pub struct BrbReplyParams {
    pub target_short_id: String,
    pub sender_conv_id: String,
    pub sender_epoch: i64,
    pub sender_name: String,
    pub raw_body: String,
    pub explicit_note: Option<String>,
    pub now: i64,
}

/// Result of recording a member's `brb` reply.
#[derive(Debug, Clone)]
pub struct BrbReplyOutcome {
    pub run_id: String,
    pub run_short_id: String,
    pub reply_msg_id: String,
    pub reply_short_id: String,
    pub decision: BrbDecision,
    pub all_clear: bool,
    pub run_status: BrbRunStatus,
}

/// Claimed at-most-once `--then` execution grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrbThenGrant {
    pub run_id: String,
    pub short_id: String,
    pub then_cmd: String,
    pub then_cmd_hash: String,
    pub roster_revision: i64,
}

/// Recorded active attachment + host metadata used by `FocusMember` and `probe_lifecycle`.
#[derive(Debug, Clone)]
pub struct HostAttachmentRecord {
    pub attachment_id: String,
    pub conversation_id: String,
    pub membership_epoch: Option<i64>,
    pub member_name: Option<String>,
    pub harness: String,
    pub native_session_id: String,
    pub root_pid: u32,
    pub root_pid_start_time: Option<i64>,
    pub host_kind: String,
    pub host_instance: Option<String>,
    pub host_surface: Option<String>,
    pub endpoint_meta: serde_json::Value,
    pub os_window_meta: serde_json::Value,
    pub cwd: String,
    pub resume_cmd: Option<String>,
}

/// Summary produced at-most-once when a post-boot 10-minute monitor completes (all returned or timed out).
#[derive(Debug, Clone)]
pub struct PostBootOperatorSummary {
    pub run_id: String,
    pub short_id: String,
    pub all_returned: bool,
    pub restored_members: Vec<String>,
    pub missing_members: Vec<(String, String)>,
}

/// Outcome of delivering welcome-back / unplanned restart notices on session reconnect.
#[derive(Debug, Clone, Default)]
pub struct ReconnectNoticeOutcome {
    pub welcome_back_sent: usize,
    pub unplanned_notice_sent: usize,
    pub cause: Option<RestartCause>,
}

/// Parses a `brb` reply (`ready`, `whatever`, `wait pls [reason]`) into `(decision, resume_note, wait_reason)`.
pub fn parse_brb_reply_decision(
    raw_body: &str,
    explicit_note: Option<&str>,
) -> Result<(BrbDecision, Option<String>, Option<String>), StoreError> {
    let trimmed = raw_body.trim();
    let lower = trimmed.to_ascii_lowercase();

    if lower == "ready" || lower.starts_with("ready ") || lower.starts_with("ready:") {
        let trailing = trimmed[5..]
            .trim_start_matches([':', ' ', '\t', '-'])
            .trim();
        let note = match (
            explicit_note.map(str::trim).filter(|s| !s.is_empty()),
            (!trailing.is_empty()).then_some(trailing),
        ) {
            (Some(a), Some(b)) => Some(format!("{a}\n{b}")),
            (Some(a), None) => Some(a.to_string()),
            (None, Some(b)) => Some(b.to_string()),
            (None, None) => None,
        };
        return Ok((BrbDecision::Ready, note, None));
    }

    if lower == "whatever" || lower.starts_with("whatever ") || lower.starts_with("whatever:") {
        return Ok((BrbDecision::Whatever, None, None));
    }

    if let Some(rest) = lower
        .strip_prefix("wait pls")
        .or_else(|| lower.strip_prefix("wait_pls"))
        .or_else(|| lower.strip_prefix("wait please"))
    {
        if rest.is_empty() || rest.starts_with([' ', ':', '\t', '-']) {
            let prefix_len = trimmed.len().saturating_sub(rest.len());
            let reason_raw = trimmed[prefix_len..]
                .trim_start_matches([':', ' ', '\t', '-'])
                .trim();
            let reason = if reason_raw.is_empty() {
                explicit_note
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
            } else {
                Some(reason_raw.to_string())
            };
            return Ok((BrbDecision::WaitPls, None, reason));
        }
    }

    Err(StoreError::InvalidState(format!(
        "invalid brb reply `{trimmed}`: expected `ready [--note \"...\"]`, `whatever`, or `wait pls [reason]`"
    )))
}

/// Inserts a Type-5 operator-priority delivery for `(conv_id, epoch)` inside an open transaction.
/// Type-5 notices bypass `pause` and `dnd` (`ADR-0004`, `SPEC.md` L65).
fn enqueue_priority_delivery_tx(
    tx: &Transaction<'_>,
    msg_id: &str,
    recipient_conv_id: &str,
    recipient_epoch: i64,
    now: i64,
) -> Result<String, StoreError> {
    let next_seq: i64 = tx.query_row(
        "SELECT COALESCE(MAX(recipient_seq), 0) + 1
         FROM deliveries
         WHERE recipient_conv_id = ?1 AND recipient_epoch = ?2 AND lane = 'operator_priority'",
        params![recipient_conv_id, recipient_epoch],
        |r| r.get(0),
    )?;
    let dlv_id = format!("dlv-{}", Uuid::now_v7().simple());
    tx.execute(
        "INSERT INTO deliveries
            (delivery_id, msg_id, recipient_conv_id, recipient_epoch, recipient_seq,
             lane, status, held_paused, held_dnd, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, 'operator_priority', 'stored', 0, 0, ?6, ?6)",
        params![
            dlv_id,
            msg_id,
            recipient_conv_id,
            recipient_epoch,
            next_seq,
            now
        ],
    )?;
    Ok(dlv_id)
}

/// Atomically notifies a newly joined member if a `brb` countdown is currently open (`active` or
/// `awaiting_operator`, `M3-03`, `M3`), bumping `roster_revision` so any concurrent `--then` grant
/// claim or `--proceed` cannot race ahead of the join!
/// Inserts a fresh Type-5 countdown reminder for an open `brb` run, preserving the run's
/// original `initiator_kind`/`initiator_name` so bounded `yolo` attribution is never lost.
#[allow(clippy::too_many_arguments)]
fn insert_and_enqueue_brb_countdown_reminder_tx(
    tx: &Transaction<'_>,
    run_id: &str,
    run_short_id: &str,
    run_reason: &str,
    conversation_id: &str,
    epoch: i64,
    member_name: &str,
    now: i64,
) -> Result<(), StoreError> {
    let (init_kind, init_conv_id, init_name): (String, Option<String>, String) = tx.query_row(
        "SELECT initiator_kind, initiator_conv_id, initiator_name
         FROM brb_runs WHERE run_id = ?1",
        [run_id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    let (sender_conv_id, sender_name): (Option<&str>, &str) = if init_kind == "agent_yolo" {
        (init_conv_id.as_deref(), init_name.as_str())
    } else {
        (None, "operator")
    };
    let machine_id: String =
        tx.query_row("SELECT value FROM meta WHERE key = 'machine_id'", [], |r| {
            r.get(0)
        })?;
    let re_msg_id = Uuid::now_v7().to_string();
    let re_short_id = allocate_short_id_tx(tx, "message", &re_msg_id, now)?;
    let re_body = build_brb_countdown_body(run_reason, run_short_id);
    let re_sha = sha256_hex(re_body.as_bytes());
    let re_recip_json = serde_json::to_string(&[member_name])?;
    tx.execute(
        "INSERT INTO messages
            (msg_id, short_id, origin_machine_id, sender_conv_id, sender_epoch, sender_name,
             msg_type, reply_to_msg_id, causal_depth, body, body_sha256, created_at, expires_at,
             brb_run_id, recipient_names_json)
         VALUES (?1, ?2, ?3, ?4, NULL, ?5, 5, NULL, 0, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![
            re_msg_id,
            re_short_id,
            machine_id,
            sender_conv_id,
            sender_name,
            re_body,
            re_sha,
            now,
            now.saturating_add(24 * 60 * 60),
            run_id,
            re_recip_json
        ],
    )?;
    let _ = enqueue_priority_delivery_tx(tx, &re_msg_id, conversation_id, epoch, now)?;
    Ok(())
}

/// Immediately enrolls a session joining (or resuming from `offline`, `R6-#2`) mid-countdown into
/// the active `brb` run (`M3-03`, `ADR-0004`), bumps `roster_revision`, and enqueues a Type-5
/// notice without colliding with any historical delivery row.
pub(crate) fn notify_active_brb_on_join_tx(
    tx: &Transaction<'_>,
    conversation_id: &str,
    epoch: i64,
    member_name: &str,
    now: i64,
) -> Result<bool, StoreError> {
    let active: Option<(String, String, String, String)> = tx
        .query_row(
            "SELECT run_id, short_id, reason, notice_msg_id
             FROM brb_runs
             WHERE status IN ('active', 'awaiting_operator')
             ORDER BY created_at DESC, run_id DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    let Some((run_id, run_short_id, run_reason, notice_msg_id)) = active else {
        return Ok(false);
    };

    let inserted = tx.execute(
        "INSERT OR IGNORE INTO brb_responses
            (run_id, conversation_id, membership_epoch, member_name, decision, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, 'pending', ?5, ?5)",
        params![run_id, conversation_id, epoch, member_name, now],
    )?;
    if inserted == 0 {
        return Ok(false);
    }

    tx.execute(
        "UPDATE brb_runs
         SET roster_revision = roster_revision + 1, updated_at = ?1
         WHERE run_id = ?2",
        params![now, run_id],
    )?;
    let already_delivered: bool = tx.query_row(
        "SELECT EXISTS(
             SELECT 1 FROM deliveries
             WHERE msg_id = ?1 AND recipient_conv_id = ?2 AND recipient_epoch = ?3
         )",
        params![notice_msg_id, conversation_id, epoch],
        |r| r.get(0),
    )?;
    if already_delivered {
        insert_and_enqueue_brb_countdown_reminder_tx(
            tx,
            &run_id,
            &run_short_id,
            &run_reason,
            conversation_id,
            epoch,
            member_name,
            now,
        )?;
    } else {
        let _ = enqueue_priority_delivery_tx(tx, &notice_msg_id, conversation_id, epoch, now)?;
    }
    Ok(true)
}

/// Resets stale `ready` (or `departed_mid_run`) state when a member resumes from `offline` or
/// replaces its PID on an open `brb` run WITHOUT a `pending_restart_cause` (e.g. graceful
/// `SessionEnd` exit + resume, or pre-tick PID takeover — `R6-#5`). When `pending_restart_cause`
/// IS set, leaves the row intact so `deliver_reconnect_notices` delivers the saved resume note
/// and performs the reset immediately afterward.
pub(crate) fn reset_stale_ready_on_resume_without_restart_tx(
    tx: &Transaction<'_>,
    conversation_id: &str,
    epoch: i64,
    member_name: &str,
    now: i64,
) -> Result<bool, StoreError> {
    let pending_cause: Option<String> = tx
        .query_row(
            "SELECT pending_restart_cause FROM conversations WHERE conversation_id = ?1",
            [conversation_id],
            |r| r.get(0),
        )
        .optional()?
        .flatten();
    if pending_cause.is_some() {
        return Ok(false);
    }
    let stale: Option<(String, String, String)> = tx
        .query_row(
            "SELECT r.run_id, r.short_id, r.reason
             FROM brb_responses br
             JOIN brb_runs r ON r.run_id = br.run_id
             WHERE br.conversation_id = ?1
               AND br.membership_epoch = ?2
               AND br.decision IN ('ready', 'departed_mid_run')
               AND r.status IN ('active', 'awaiting_operator')
             ORDER BY r.created_at DESC, r.run_id DESC LIMIT 1",
            params![conversation_id, epoch],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let Some((run_id, run_short_id, run_reason)) = stale else {
        return Ok(false);
    };

    tx.execute(
        "UPDATE brb_responses
         SET decision = 'pending',
             resume_note = NULL,
             wait_reason = NULL,
             reply_msg_id = NULL,
             welcome_back_sent_at = NULL,
             welcome_back_msg_id = NULL,
             host_quit_during_run_at = NULL,
             updated_at = ?1
         WHERE run_id = ?2 AND conversation_id = ?3 AND membership_epoch = ?4",
        params![now, run_id, conversation_id, epoch],
    )?;
    tx.execute(
        "UPDATE brb_runs
         SET roster_revision = roster_revision + 1, updated_at = ?1
         WHERE run_id = ?2",
        params![now, run_id],
    )?;
    insert_and_enqueue_brb_countdown_reminder_tx(
        tx,
        &run_id,
        &run_short_id,
        &run_reason,
        conversation_id,
        epoch,
        member_name,
        now,
    )?;
    Ok(true)
}

/// Monotonically advances `meta['last_daemon_alive_at']` inside an active SQLite transaction so
/// post-reboot shutdown-window classification stays anchored to when the daemon was last alive
/// rather than the next boot time (handling overnight power-offs and long OS updates, `R8-#4`).
pub(crate) fn bump_daemon_alive_tx(tx: &Transaction<'_>, now: i64) -> Result<(), StoreError> {
    let prev: i64 = tx
        .query_row(
            "SELECT value FROM meta WHERE key = 'last_daemon_alive_at'",
            [],
            |r| r.get::<_, String>(0),
        )
        .optional()?
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(0);
    if now > prev {
        tx.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES ('last_daemon_alive_at', ?1)",
            [now.to_string()],
        )?;
    }
    Ok(())
}

/// Clears leftover per-run restart stamps (`host_quit_during_run_at`) and marks already-finished
/// `whatever` responses consumed whenever a joined member reconnects live (`R8-#1`, `R8-#2`).
pub(crate) fn clear_stale_brb_reconnect_markers_tx(
    tx: &Transaction<'_>,
    conversation_id: &str,
    epoch: i64,
    now: i64,
) -> Result<(), StoreError> {
    tx.execute(
        "UPDATE brb_responses
         SET host_quit_during_run_at = NULL, updated_at = ?1
         WHERE conversation_id = ?2 AND membership_epoch = ?3
           AND host_quit_during_run_at IS NOT NULL",
        params![now, conversation_id, epoch],
    )?;
    tx.execute(
        "UPDATE brb_responses
         SET welcome_back_sent_at = ?1, updated_at = ?1
         WHERE conversation_id = ?2 AND membership_epoch = ?3
           AND decision = 'whatever'
           AND welcome_back_sent_at IS NULL
           AND run_id IN (SELECT run_id FROM brb_runs WHERE status = 'finished')",
        params![now, conversation_id, epoch],
    )?;
    Ok(())
}

/// Resets a `departed_mid_run` member back to `pending`, bumps `roster_revision`, and sends a
/// fresh Type-5 countdown reminder when the member reconnects after a crash/host-quit while the
/// `brb` run is still open (`active`/`awaiting_operator`, `R7-#3`).
fn reask_departed_member_on_open_brb_tx(
    tx: &Transaction<'_>,
    conversation_id: &str,
    epoch: i64,
    member_name: &str,
    now: i64,
) -> Result<bool, StoreError> {
    let departed: Option<(String, String, String)> = tx
        .query_row(
            "SELECT r.run_id, r.short_id, r.reason
             FROM brb_responses br
             JOIN brb_runs r ON r.run_id = br.run_id
             WHERE br.conversation_id = ?1
               AND br.membership_epoch = ?2
               AND br.decision = 'departed_mid_run'
               AND r.status IN ('active', 'awaiting_operator')
             ORDER BY r.created_at DESC, r.run_id DESC LIMIT 1",
            params![conversation_id, epoch],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let Some((run_id, run_short_id, run_reason)) = departed else {
        return Ok(false);
    };
    tx.execute(
        "UPDATE brb_responses
         SET decision = 'pending',
             resume_note = NULL,
             wait_reason = NULL,
             reply_msg_id = NULL,
             welcome_back_sent_at = NULL,
             welcome_back_msg_id = NULL,
             host_quit_during_run_at = NULL,
             updated_at = ?1
         WHERE run_id = ?2 AND conversation_id = ?3 AND membership_epoch = ?4",
        params![now, run_id, conversation_id, epoch],
    )?;
    tx.execute(
        "UPDATE brb_runs
         SET roster_revision = roster_revision + 1, updated_at = ?1
         WHERE run_id = ?2",
        params![now, run_id],
    )?;
    insert_and_enqueue_brb_countdown_reminder_tx(
        tx,
        &run_id,
        &run_short_id,
        &run_reason,
        conversation_id,
        epoch,
        member_name,
        now,
    )?;
    Ok(true)
}

/// Transitions any `pending`/`wait_pls` member who leaves mid-countdown to `departed_mid_run` and
/// moves the active `brb` run to `awaiting_operator` (`ADR-0004`, `M3-03`).
pub(crate) fn mark_brb_departed_on_leave_tx(
    tx: &Transaction<'_>,
    conversation_id: &str,
    epoch: i64,
    now: i64,
) -> Result<usize, StoreError> {
    let mut stmt = tx.prepare(
        "SELECT r.run_id
         FROM brb_responses resp
         JOIN brb_runs r ON r.run_id = resp.run_id
         WHERE resp.conversation_id = ?1
           AND resp.membership_epoch = ?2
           AND resp.decision IN ('pending', 'wait_pls')
           AND r.status IN ('active', 'awaiting_operator')",
    )?;
    let run_ids: Vec<String> = stmt
        .query_map(params![conversation_id, epoch], |r| r.get(0))?
        .collect::<Result<Vec<_>, _>>()?;
    drop(stmt);

    let mut count = 0usize;
    for rid in run_ids {
        let updated = tx.execute(
            "UPDATE brb_responses
             SET decision = 'departed_mid_run', updated_at = ?1
             WHERE run_id = ?2 AND conversation_id = ?3 AND membership_epoch = ?4
               AND decision IN ('pending', 'wait_pls')",
            params![now, rid, conversation_id, epoch],
        )?;
        if updated > 0 {
            tx.execute(
                "UPDATE brb_runs
                 SET status = CASE WHEN status = 'active' THEN 'awaiting_operator' ELSE status END,
                     roster_revision = roster_revision + 1,
                     updated_at = ?1
                 WHERE run_id = ?2",
                params![now, rid],
            )?;
            count += 1;
        }
    }
    Ok(count)
}

#[allow(clippy::too_many_lines)]
fn load_brb_view_tx(
    tx: &Transaction<'_>,
    run_id: &str,
    caller_member: Option<(&str, i64)>,
    refreshed: bool,
) -> Result<BrbRunView, StoreError> {
    type RunRow = (
        String,
        String,
        String,
        String,
        String,
        String,
        i64,
        i64,
        i64,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<i64>,
        Option<i64>,
    );
    let row: RunRow = tx
        .query_row(
            "SELECT run_id, short_id, reason, status, initiator_kind, initiator_name,
                    roster_revision, wait_timeout_secs, deadline_at, then_cmd, then_cmd_hash,
                    grant_client_id, post_boot_started_at, operator_summary_sent_at
             FROM brb_runs
             WHERE run_id = ?1 OR short_id = ?1
                OR run_id = (
                    SELECT brb_run_id FROM messages
                    WHERE short_id = ?1 AND brb_run_id IS NOT NULL AND msg_type = 5
                    LIMIT 1
                )
             LIMIT 1",
            [run_id],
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
                    r.get(8)?,
                    r.get(9)?,
                    r.get(10)?,
                    r.get(11)?,
                    r.get(12)?,
                    r.get(13)?,
                ))
            },
        )
        .optional()?
        .ok_or_else(|| StoreError::NotFound(format!("brb run `{run_id}` not found")))?;

    let (
        real_run_id,
        short_id,
        reason,
        status_str,
        init_kind_str,
        initiator_name,
        roster_revision,
        wait_timeout_i64,
        deadline_at,
        _then_cmd,
        then_cmd_hash,
        grant_client_id,
        post_boot_started_at,
        operator_summary_sent_at,
    ) = row;

    let status: BrbRunStatus = status_str
        .parse()
        .map_err(|e: String| StoreError::InvalidState(e))?;
    let initiator_kind = if init_kind_str == "agent_yolo" {
        BrbInitiatorKind::AgentYolo
    } else {
        BrbInitiatorKind::Operator
    };

    let mut stmt = tx.prepare(
        "SELECT conversation_id, membership_epoch, member_name, decision,
                resume_note, wait_reason, welcome_back_sent_at
         FROM brb_responses
         WHERE run_id = ?1
         ORDER BY member_name ASC",
    )?;
    let members: Vec<BrbMemberView> = stmt
        .query_map([&real_run_id], |r| {
            let dec_str: String = r.get(3)?;
            let decision = dec_str.parse().unwrap_or(BrbDecision::Pending);
            Ok(BrbMemberView {
                conversation_id: r.get(0)?,
                membership_epoch: r.get(1)?,
                member_name: r.get(2)?,
                decision,
                resume_note: r.get(4)?,
                wait_reason: r.get(5)?,
                welcome_back_sent_at: r.get(6)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    drop(stmt);

    let all_clear = members.iter().all(|m| m.decision.is_ready_or_whatever());
    let caller_entry = caller_member.and_then(|(cid, ep)| {
        members
            .iter()
            .find(|m| m.conversation_id == cid && m.membership_epoch == ep)
    });
    let active_for_caller = status.is_open_for_replies() && caller_entry.is_some();

    Ok(BrbRunView {
        run_id: real_run_id,
        short_id,
        reason,
        status,
        initiator_kind,
        initiator_name,
        roster_revision,
        wait_timeout_secs: u64::try_from(wait_timeout_i64.max(1)).unwrap_or(DEFAULT_BRB_WAIT_SECS),
        deadline_at,
        then_cmd_hash,
        grant_client_id,
        all_clear,
        active_for_caller,
        caller_decision: caller_entry.map(|m| m.decision),
        refreshed,
        members,
        post_boot_started_at,
        operator_summary_sent_at,
    })
}

fn expire_timed_out_brb_runs_tx(tx: &Transaction<'_>, now: i64) -> Result<usize, StoreError> {
    let expired_active = tx.execute(
        "UPDATE brb_runs
         SET status = 'awaiting_operator', updated_at = ?1
         WHERE status = 'active'
           AND deadline_at <= ?1",
        [now],
    )?;
    // Age out abandoned `awaiting_operator` runs so stale runs cannot silently reopen hours/days
    // later (`R2-M4`).
    let stale_cutoff = now.saturating_sub(MAX_AWAITING_OPERATOR_AGE_SECS);
    let aged_out = tx.execute(
        "UPDATE brb_runs
         SET status = 'finished', updated_at = ?1
         WHERE status = 'awaiting_operator'
           AND deadline_at <= ?2
           AND updated_at <= ?2",
        params![now, stale_cutoff],
    )?;
    Ok(expired_active + aged_out)
}

impl Store {
    /// Transitions any `active` `brb` runs whose countdown deadline has passed into
    /// `awaiting_operator` (`M4`). Called periodically from `RestartEngine::tick()`.
    pub fn expire_timed_out_brb_runs(&self, now: i64) -> Result<usize, StoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let count = expire_timed_out_brb_runs_tx(&tx, now)?;
        tx.commit()?;
        Ok(count)
    }

    /// Initiates a new `brb` run or refreshes the active `brb` run inside `tx` (`M3-03`, `ADR-0004`).
    #[allow(clippy::too_many_lines)]
    pub fn start_or_refresh_brb_tx(
        tx: &Transaction<'_>,
        p: &BrbStartParams,
        caller_member: Option<(&str, i64)>,
    ) -> Result<BrbRunView, StoreError> {
        let wait_secs = p.wait_secs.clamp(5, 3600);
        let wait_i64 = i64::try_from(wait_secs).unwrap_or(120);
        let new_deadline = p.now.saturating_add(wait_i64);

        let _ = expire_timed_out_brb_runs_tx(tx, p.now)?;

        // Check if an open `brb` run already exists.
        let existing: Option<ExistingRunRow> = tx
            .query_row(
                "SELECT run_id, short_id, notice_msg_id, initiator_kind, reason, then_cmd_hash, grant_client_id
                 FROM brb_runs
                 WHERE status IN ('active', 'awaiting_operator')
                 ORDER BY created_at DESC, run_id DESC LIMIT 1",
                [],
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

        if let Some((
            run_id,
            existing_short_id,
            notice_msg_id,
            existing_init_kind,
            existing_reason,
            existing_hash,
            existing_client,
        )) = existing
        {
            // Block agent refreshes/edits to an operator-initiated OR `--then`-bearing run (`M4`, `R2-M2`).
            if (existing_init_kind == "operator" || existing_hash.is_some())
                && p.initiator_kind != BrbInitiatorKind::Operator
            {
                return Err(StoreError::Forbidden(
                    "agent session cannot refresh or modify an operator-initiated or `--then` brb run"
                        .to_string(),
                ));
            }

            // Refreshing an active run MUST NOT silently alter `--then` or transfer another
            // terminal's grant (`M3-hosts-and-restarts.md`, `ADR-0004`)!
            let attaching_then = existing_hash.is_none() && p.then_cmd_hash.is_some();
            if let Some(ref req_hash) = p.then_cmd_hash {
                if let Some(ref cur_hash) = existing_hash {
                    if cur_hash != req_hash {
                        return Err(StoreError::Forbidden(
                            "cannot alter `--then` command on an already-active brb run; cancel first"
                                .to_string(),
                        ));
                    }
                    if let (Some(cur_cid), Some(req_cid)) =
                        (existing_client.as_deref(), p.grant_client_id.as_deref())
                        && cur_cid != req_cid
                    {
                        return Err(StoreError::Forbidden(
                            "cannot transfer `--then` execution grant from another terminal on an active brb run"
                                .to_string(),
                        ));
                    }
                } else {
                    if p.initiator_kind != BrbInitiatorKind::Operator {
                        return Err(StoreError::Forbidden(
                            "`--then` requires a verified outside operator terminal".to_string(),
                        ));
                    }
                    // Promote run ownership to `operator` when operator attaches `--then` (`R2-M2`).
                    tx.execute(
                        "UPDATE brb_runs
                         SET initiator_kind = 'operator',
                             initiator_name = 'operator',
                             initiator_conv_id = NULL,
                             then_cmd = ?1,
                             then_cmd_hash = ?2,
                             grant_client_id = ?3,
                             updated_at = ?4
                         WHERE run_id = ?5",
                        params![
                            p.then_cmd,
                            p.then_cmd_hash,
                            p.grant_client_id,
                            p.now,
                            run_id
                        ],
                    )?;
                }
            }

            let trimmed_reason = p.reason.trim();
            let reason_changed =
                !trimmed_reason.is_empty() && trimmed_reason != existing_reason.trim();

            if attaching_then || reason_changed {
                // Reset prior readiness replies for currently live (`active`) members, prune
                // departed/non-active rows so departed members cannot permanently wedge `--then`
                // (`R2-M1`, `R2-M3`), bump `roster_revision`, re-activate countdown, and re-notify
                // ALL currently active members (`M4`)!
                let effective_reason = if trimmed_reason.is_empty() {
                    existing_reason.as_str()
                } else {
                    trimmed_reason
                };
                let mut mem_stmt = tx.prepare(
                    "SELECT conversation_id, epoch, name
                     FROM memberships
                     WHERE status = 'active'
                     ORDER BY name ASC",
                )?;
                let live_members: Vec<(String, i64, String)> = mem_stmt
                    .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                    .collect::<Result<Vec<_>, _>>()?;
                drop(mem_stmt);

                let machine_id: String =
                    tx.query_row("SELECT value FROM meta WHERE key = 'machine_id'", [], |r| {
                        r.get(0)
                    })?;
                let fresh_msg_id = Uuid::now_v7().to_string();
                let fresh_msg_short = allocate_short_id_tx(tx, "message", &fresh_msg_id, p.now)?;
                let body = build_brb_countdown_body(effective_reason, &existing_short_id);
                let body_sha256 = sha256_hex(body.as_bytes());
                let recip_names: Vec<&str> =
                    live_members.iter().map(|(_, _, n)| n.as_str()).collect();
                let recip_json = serde_json::to_string(&recip_names)?;
                let expires_at = p.now.saturating_add(24 * 60 * 60);
                let (sender_conv_id, sender_name): (Option<&str>, &str) = match p.initiator_kind {
                    BrbInitiatorKind::Operator => (None, "operator"),
                    BrbInitiatorKind::AgentYolo => {
                        (p.initiator_conv_id.as_deref(), p.initiator_name.as_str())
                    }
                };
                tx.execute(
                    "INSERT INTO messages
                        (msg_id, short_id, origin_machine_id, sender_conv_id, sender_epoch, sender_name,
                         msg_type, reply_to_msg_id, causal_depth, body, body_sha256, created_at, expires_at,
                         brb_run_id, recipient_names_json)
                     VALUES (?1, ?2, ?3, ?4, NULL, ?5, 5, NULL, 0, ?6, ?7, ?8, ?9, ?10, ?11)",
                    params![
                        fresh_msg_id,
                        fresh_msg_short,
                        machine_id,
                        sender_conv_id,
                        sender_name,
                        body,
                        body_sha256,
                        p.now,
                        expires_at,
                        run_id,
                        recip_json
                    ],
                )?;

                tx.execute(
                    "UPDATE brb_runs
                     SET status = 'active',
                         notice_msg_id = ?1,
                         deadline_at = MAX(deadline_at, ?2),
                         reason = ?3,
                         roster_revision = roster_revision + 1,
                         updated_at = ?4
                     WHERE run_id = ?5",
                    params![fresh_msg_id, new_deadline, effective_reason, p.now, run_id],
                )?;

                // Remove departed or no-longer-active rows so refresh NEVER revives `departed_mid_run`
                // members into permanently unanswerable `pending` blockers (`R2-M3`).
                tx.execute(
                    "DELETE FROM brb_responses
                     WHERE run_id = ?1
                       AND (
                           decision = 'departed_mid_run'
                           OR NOT EXISTS (
                               SELECT 1 FROM memberships m
                               WHERE m.conversation_id = brb_responses.conversation_id
                                 AND m.epoch = brb_responses.membership_epoch
                                 AND m.status = 'active'
                           )
                       )",
                    [&run_id],
                )?;

                tx.execute(
                    "UPDATE brb_responses
                     SET decision = 'pending',
                         resume_note = NULL,
                         wait_reason = NULL,
                         reply_msg_id = NULL,
                         welcome_back_sent_at = NULL,
                         welcome_back_msg_id = NULL,
                         host_quit_during_run_at = NULL,
                         updated_at = ?1
                     WHERE run_id = ?2",
                    params![p.now, run_id],
                )?;

                for (cid, ep, name) in &live_members {
                    tx.execute(
                        "INSERT OR IGNORE INTO brb_responses
                            (run_id, conversation_id, membership_epoch, member_name, decision, created_at, updated_at)
                         VALUES (?1, ?2, ?3, ?4, 'pending', ?5, ?5)",
                        params![run_id, cid, ep, name, p.now],
                    )?;
                    let _ = enqueue_priority_delivery_tx(tx, &fresh_msg_id, cid, *ep, p.now)?;
                }

                return load_brb_view_tx(tx, &run_id, caller_member, true);
            }

            tx.execute(
                "UPDATE brb_runs
                 SET deadline_at = MAX(deadline_at, ?1),
                     updated_at = ?2
                 WHERE run_id = ?3",
                params![new_deadline, p.now, run_id],
            )?;

            // Notify any currently live (`active`) members not yet tracked in this run (`R2-M1`).
            let mut stmt = tx.prepare(
                "SELECT conversation_id, epoch, name
                 FROM memberships
                 WHERE status = 'active'
                   AND NOT EXISTS (
                       SELECT 1 FROM brb_responses br
                       WHERE br.run_id = ?1
                         AND br.conversation_id = memberships.conversation_id
                         AND br.membership_epoch = memberships.epoch
                   )
                 ORDER BY name ASC",
            )?;
            let missing_live: Vec<(String, i64, String)> = stmt
                .query_map([&run_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .collect::<Result<Vec<_>, _>>()?;
            drop(stmt);

            if !missing_live.is_empty() {
                tx.execute(
                    "UPDATE brb_runs
                     SET roster_revision = roster_revision + 1, updated_at = ?1
                     WHERE run_id = ?2",
                    params![p.now, run_id],
                )?;
                for (cid, ep, name) in &missing_live {
                    tx.execute(
                        "INSERT INTO brb_responses
                            (run_id, conversation_id, membership_epoch, member_name, decision, created_at, updated_at)
                         VALUES (?1, ?2, ?3, ?4, 'pending', ?5, ?5)",
                        params![run_id, cid, ep, name, p.now],
                    )?;
                    let _ = enqueue_priority_delivery_tx(tx, &notice_msg_id, cid, *ep, p.now)?;
                }
            }

            return load_brb_view_tx(tx, &run_id, caller_member, true);
        }

        // Supersede any older completed/launched/monitoring runs so a subsequent reboot or host
        // quit never revives stale historical runs alongside this new run (`H5`).
        tx.execute(
            "UPDATE brb_runs
             SET status = 'finished', updated_at = ?1
             WHERE status IN ('completed', 'then_launched', 'then_uncertain', 'post_boot_monitoring')",
            [p.now],
        )?;

        // Fresh `brb` run: allocate unified `short_id` (`kind = 'brb_run'`), create Type-5 message,
        // persist `brb_runs` + `brb_responses`, and enqueue priority deliveries atomically!
        let run_id = format!("brb-{}", Uuid::now_v7().simple());
        let short_id = allocate_short_id_tx(tx, "brb_run", &run_id, p.now)?;
        let notice_msg_id = Uuid::now_v7().to_string();
        let machine_id: String =
            tx.query_row("SELECT value FROM meta WHERE key = 'machine_id'", [], |r| {
                r.get(0)
            })?;

        // Enroll only currently live (`active`) members so previously offline tabs never block
        // `--then` (`SPEC.md` L92, `R2-M1`).
        let mut mem_stmt = tx.prepare(
            "SELECT conversation_id, epoch, name
             FROM memberships
             WHERE status = 'active'
             ORDER BY name ASC",
        )?;
        let live_members: Vec<(String, i64, String)> = mem_stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<Result<Vec<_>, _>>()?;
        drop(mem_stmt);

        let body = build_brb_countdown_body(&p.reason, &short_id);
        let body_sha256 = sha256_hex(body.as_bytes());
        let recip_names: Vec<&str> = live_members.iter().map(|(_, _, n)| n.as_str()).collect();
        let recip_json = serde_json::to_string(&recip_names)?;
        let expires_at = p.now.saturating_add(24 * 60 * 60);

        let (sender_conv_id, sender_name): (Option<&str>, &str) = match p.initiator_kind {
            BrbInitiatorKind::Operator => (None, "operator"),
            BrbInitiatorKind::AgentYolo => {
                (p.initiator_conv_id.as_deref(), p.initiator_name.as_str())
            }
        };

        tx.execute(
            "INSERT INTO messages
                (msg_id, short_id, origin_machine_id, sender_conv_id, sender_epoch, sender_name,
                 msg_type, reply_to_msg_id, causal_depth, body, body_sha256, created_at, expires_at,
                 brb_run_id, recipient_names_json)
             VALUES (?1, ?2, ?3, ?4, NULL, ?5, 5, NULL, 0, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                notice_msg_id,
                short_id,
                machine_id,
                sender_conv_id,
                sender_name,
                body,
                body_sha256,
                p.now,
                expires_at,
                run_id,
                recip_json
            ],
        )?;

        tx.execute(
            "INSERT INTO brb_runs
                (run_id, short_id, notice_msg_id, reason, status, initiator_kind, initiator_name,
                 initiator_conv_id, roster_revision, wait_timeout_secs, deadline_at, then_cmd,
                 then_cmd_hash, grant_client_id, created_boot_id, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, 'active', ?5, ?6, ?7, 1, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?14)",
            params![
                run_id,
                short_id,
                notice_msg_id,
                p.reason.trim(),
                p.initiator_kind.as_str(),
                p.initiator_name,
                p.initiator_conv_id,
                wait_i64,
                new_deadline,
                p.then_cmd,
                p.then_cmd_hash,
                p.grant_client_id,
                p.current_boot_id,
                p.now
            ],
        )?;

        for (cid, ep, name) in &live_members {
            tx.execute(
                "INSERT INTO brb_responses
                    (run_id, conversation_id, membership_epoch, member_name, decision, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, 'pending', ?5, ?5)",
                params![run_id, cid, ep, name, p.now],
            )?;
            let _ = enqueue_priority_delivery_tx(tx, &notice_msg_id, cid, *ep, p.now)?;
        }

        load_brb_view_tx(tx, &run_id, caller_member, false)
    }

    /// Reads the status of a specific `run_id` / `short_id` or the latest active/recent `brb` run.
    pub fn get_brb_status(
        &self,
        run_id_or_short: Option<&str>,
        caller_member: Option<(&str, i64)>,
        now: i64,
    ) -> Result<BrbRunView, StoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        // Auto-transition expired active countdowns to `awaiting_operator` so timeout asks operator!
        let _ = expire_timed_out_brb_runs_tx(&tx, now)?;

        let target_id = if let Some(raw) = run_id_or_short.map(str::trim).filter(|s| !s.is_empty())
        {
            raw.trim_start_matches('#').to_string()
        } else {
            tx.query_row(
                "SELECT run_id FROM brb_runs
                 ORDER BY CASE WHEN status IN ('active', 'awaiting_operator', 'launching_then', 'post_boot_monitoring') THEN 0 ELSE 1 END ASC,
                          created_at DESC,
                          run_id DESC
                 LIMIT 1",
                [],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .ok_or_else(|| StoreError::NotFound("no active or recent brb run found".to_string()))?
        };

        let view = load_brb_view_tx(&tx, &target_id, caller_member, false)?;
        tx.commit()?;
        Ok(view)
    }

    /// Reads the active `brb` run (if any) inside an existing transaction (`M4` atomic watch snapshot).
    /// Pure read-only lookup of the active `brb` run (zero SQLite `UPDATE` statements — safe
    /// inside `TransactionBehavior::Deferred` / `PRAGMA query_only=ON` read snapshots like
    /// `read_watch_snapshot_data`, `M4`).
    pub(crate) fn get_active_brb_view_readonly_tx(
        tx: &Transaction<'_>,
    ) -> Result<Option<BrbRunView>, StoreError> {
        let active_id: Option<String> = tx
            .query_row(
                "SELECT run_id FROM brb_runs
                 WHERE status IN ('active', 'awaiting_operator', 'launching_then', 'post_boot_monitoring')
                 ORDER BY created_at DESC, run_id DESC
                 LIMIT 1",
                [],
                |r| r.get::<_, String>(0),
            )
            .optional()?;
        let Some(run_id) = active_id else {
            return Ok(None);
        };
        let view = load_brb_view_tx(tx, &run_id, None, false)?;
        Ok(Some(view))
    }

    /// Checks whether `short_id` refers to a `brb` run (or a `brb` countdown notice message).
    pub fn resolve_brb_run_for_short_id(
        &self,
        short_id: &str,
    ) -> Result<Option<String>, StoreError> {
        let conn = self.lock_conn()?;
        let clean = short_id.trim().trim_start_matches('#');
        let direct: Option<String> = conn
            .query_row(
                "SELECT run_id FROM brb_runs WHERE short_id = ?1 OR run_id = ?1 LIMIT 1",
                [clean],
                |r| r.get(0),
            )
            .optional()?;
        if direct.is_some() {
            return Ok(direct);
        }
        let via_msg: Option<String> = conn
            .query_row(
                "SELECT brb_run_id FROM messages
                 WHERE short_id = ?1 AND brb_run_id IS NOT NULL AND msg_type = 5
                 LIMIT 1",
                [clean],
                |r| r.get(0),
            )
            .optional()?;
        Ok(via_msg)
    }

    /// Records a joined member's own readiness reply (`ready`, `whatever`, `wait pls`) inside `tx`.
    /// Enforces strict self-reply ACL (denying cross-member forged readiness) and active-run status!
    #[allow(clippy::too_many_lines)]
    pub fn record_brb_reply_tx(
        tx: &Transaction<'_>,
        p: &BrbReplyParams,
    ) -> Result<BrbReplyOutcome, StoreError> {
        let clean_target = p.target_short_id.trim().trim_start_matches('#');
        let run_row: Option<(String, String, String, String, Option<String>)> = tx
            .query_row(
                "SELECT run_id, short_id, notice_msg_id, status, then_cmd
                 FROM brb_runs
                 WHERE short_id = ?1 OR run_id = ?1
                    OR run_id = (
                        SELECT brb_run_id FROM messages
                        WHERE short_id = ?1 AND brb_run_id IS NOT NULL AND msg_type = 5
                        LIMIT 1
                    )
                 LIMIT 1",
                [clean_target],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()?;

        let Some((run_id, run_short_id, notice_msg_id, status_str, then_cmd)) = run_row else {
            return Err(StoreError::NotFound(format!(
                "brb run `{clean_target}` not found"
            )));
        };

        let mut run_status: BrbRunStatus = status_str
            .parse()
            .map_err(|e: String| StoreError::InvalidState(e))?;
        if !run_status.is_open_for_replies() {
            return Err(StoreError::BrbInactive(format!(
                "brb run `#{run_short_id}` is `{status_str}` and no longer accepting replies"
            )));
        }

        // Strict participant ACL: ONLY a member tracked in `brb_responses` for THIS exact
        // `(run_id, conversation_id, membership_epoch)` may reply for themselves!
        let participant_exists: bool = tx.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM brb_responses
                WHERE run_id = ?1 AND conversation_id = ?2 AND membership_epoch = ?3
            )",
            params![run_id, p.sender_conv_id, p.sender_epoch],
            |r| r.get(0),
        )?;
        if !participant_exists {
            return Err(StoreError::Forbidden(format!(
                "member `@{}` is not a tracked participant in brb run `#{run_short_id}` (cross-member readiness replies are forbidden)",
                p.sender_name
            )));
        }

        let (decision, resume_note, wait_reason) =
            parse_brb_reply_decision(&p.raw_body, p.explicit_note.as_deref())?;
        let sanitized_note = resume_note.map(|n| sanitize_inline_text(&n));
        let sanitized_wait = wait_reason.map(|w| sanitize_inline_text(&w));

        let machine_id: String =
            tx.query_row("SELECT value FROM meta WHERE key = 'machine_id'", [], |r| {
                r.get(0)
            })?;
        let reply_msg_id = Uuid::now_v7().to_string();
        let reply_short_id = allocate_short_id_tx(tx, "message", &reply_msg_id, p.now)?;
        let stored_body = match (&sanitized_note, &sanitized_wait) {
            (Some(note), _) => format!("{} --note {note}", decision.as_str()),
            (_, Some(reason)) => format!("wait pls: {reason}"),
            (None, None) => decision.as_str().to_string(),
        };
        let body_sha = sha256_hex(stored_body.as_bytes());
        let expires_at = p.now.saturating_add(30 * 86_400);

        tx.execute(
            "INSERT INTO messages
                (msg_id, short_id, origin_machine_id, sender_conv_id, sender_epoch, sender_name,
                 msg_type, reply_to_msg_id, causal_depth, body, body_sha256, created_at, expires_at,
                 brb_run_id, recipient_names_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 3, ?7, 1, ?8, ?9, ?10, ?11, ?12, '[\"operator\"]')",
            params![
                reply_msg_id,
                reply_short_id,
                machine_id,
                p.sender_conv_id,
                p.sender_epoch,
                p.sender_name,
                notice_msg_id,
                stored_body,
                body_sha,
                p.now,
                expires_at,
                run_id
            ],
        )?;

        // Mark ALL open Type-5 countdown deliveries for this run (original, refreshed, or re-sent
        // after partial reconnect, `R5-#3`) on this caller as `replied`.
        tx.execute(
            "UPDATE deliveries
             SET status = 'replied', replied_at = ?1, reply_msg_id = ?2, claim_owner = NULL, updated_at = ?1
             WHERE msg_id IN (
                 SELECT msg_id FROM messages
                 WHERE brb_run_id = ?3 AND msg_type = 5 AND body NOT LIKE 'Back online%'
             )
               AND recipient_conv_id = ?4 AND recipient_epoch = ?5
               AND status NOT IN ('replied', 'expired', 'dropped')",
            params![
                p.now,
                reply_msg_id,
                run_id,
                p.sender_conv_id,
                p.sender_epoch
            ],
        )?;

        tx.execute(
            "UPDATE brb_responses
             SET decision = ?1, resume_note = ?2, wait_reason = ?3, reply_msg_id = ?4,
                 welcome_back_sent_at = NULL, welcome_back_msg_id = NULL,
                 host_quit_during_run_at = NULL, updated_at = ?5
             WHERE run_id = ?6 AND conversation_id = ?7 AND membership_epoch = ?8",
            params![
                decision.as_str(),
                sanitized_note,
                sanitized_wait,
                reply_msg_id,
                p.now,
                run_id,
                p.sender_conv_id,
                p.sender_epoch
            ],
        )?;

        if decision == BrbDecision::WaitPls && run_status == BrbRunStatus::Active {
            tx.execute(
                "UPDATE brb_runs SET status = 'awaiting_operator', updated_at = ?1 WHERE run_id = ?2",
                params![p.now, run_id],
            )?;
            run_status = BrbRunStatus::AwaitingOperator;
        }

        let blockers: i64 = tx.query_row(
            "SELECT COUNT(*) FROM brb_responses
             WHERE run_id = ?1 AND decision NOT IN ('ready', 'whatever')",
            [&run_id],
            |r| r.get(0),
        )?;
        let all_clear = blockers == 0;
        if all_clear && then_cmd.is_none() && run_status == BrbRunStatus::Active {
            tx.execute(
                "UPDATE brb_runs SET status = 'completed', updated_at = ?1 WHERE run_id = ?2",
                params![p.now, run_id],
            )?;
            run_status = BrbRunStatus::Completed;
        }

        Ok(BrbReplyOutcome {
            run_id,
            run_short_id,
            reply_msg_id,
            reply_short_id,
            decision,
            all_clear,
            run_status,
        })
    }

    /// Atomically claims the at-most-once `--then` grant via ONE conditional SQLite `UPDATE`
    /// mutually exclusive with `brb --cancel` (`ADR-0004`, `M3-03`, `M6`).
    pub fn claim_brb_then_grant_tx(
        tx: &Transaction<'_>,
        run_id_or_short: &str,
        client_id: &str,
        caller_pid: u32,
        expected_cmd_hash: &str,
        expected_roster_revision: i64,
        now: i64,
    ) -> Result<BrbThenGrant, StoreError> {
        let clean = run_id_or_short.trim().trim_start_matches('#');
        let pid_i64 = i64::from(caller_pid);
        let updated = tx.execute(
            "UPDATE brb_runs
             SET status = 'launching_then',
                 grant_client_pid = ?1,
                 grant_claimed_at = ?2,
                 updated_at = ?2
             WHERE (run_id = ?3 OR short_id = ?3)
               AND status = 'active'
               AND grant_client_id = ?4
               AND then_cmd_hash = ?5
               AND roster_revision = ?6
               AND grant_claimed_at IS NULL
               AND then_cmd IS NOT NULL
               AND NOT EXISTS (
                   SELECT 1 FROM brb_responses
                   WHERE brb_responses.run_id = brb_runs.run_id
                     AND decision NOT IN ('ready', 'whatever')
               )",
            params![
                pid_i64,
                now,
                clean,
                client_id,
                expected_cmd_hash,
                expected_roster_revision
            ],
        )?;

        if updated == 1 {
            let (run_id, short_id, then_cmd, then_cmd_hash, roster_revision): (
                String,
                String,
                String,
                String,
                i64,
            ) = tx.query_row(
                "SELECT run_id, short_id, then_cmd, then_cmd_hash, roster_revision
                 FROM brb_runs WHERE run_id = ?1 OR short_id = ?1 LIMIT 1",
                [clean],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )?;
            return Ok(BrbThenGrant {
                run_id,
                short_id,
                then_cmd,
                then_cmd_hash,
                roster_revision,
            });
        }

        // Diagnose why the atomic conditional UPDATE did not fire.
        let diag: Option<GrantDiagRow> = tx
            .query_row(
                "SELECT status, grant_client_id, then_cmd_hash, roster_revision, grant_claimed_at
                 FROM brb_runs WHERE run_id = ?1 OR short_id = ?1 LIMIT 1",
                [clean],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()?;
        let Some((status, gcid, hash, rev, claimed_at)) = diag else {
            return Err(StoreError::NotFound(format!("brb run `{clean}` not found")));
        };
        if claimed_at.is_some() {
            return Err(StoreError::TooLate(
                "`--then` grant was already claimed (at-most-once invariant)".to_string(),
            ));
        }
        if status == "cancelled" {
            return Err(StoreError::BrbInactive(
                "brb run was cancelled before `--then` grant could be claimed".to_string(),
            ));
        }
        if gcid.as_deref() != Some(client_id) {
            return Err(StoreError::Forbidden(
                "`--then` grant belongs to a different invoking operator terminal".to_string(),
            ));
        }
        if hash.as_deref() != Some(expected_cmd_hash) {
            return Err(StoreError::Forbidden(
                "`--then` command hash mismatch".to_string(),
            ));
        }
        if rev != expected_roster_revision {
            return Err(StoreError::InvalidState(format!(
                "brb roster changed mid-countdown (expected revision {expected_roster_revision}, current {rev}); refresh status before launching `--then`"
            )));
        }
        Err(StoreError::InvalidState(format!(
            "cannot claim `--then` grant while run status is `{status}` or members remain pending/waiting"
        )))
    }

    /// Explicitly proceeds with an `awaiting_operator` run (`brb --proceed`), atomically rebinding
    /// and claiming `--then` for the verified operator terminal after re-checking `expected_cmd_hash`
    /// and `expected_roster_revision` (`H6`, `M2`), or marking a non-`--then` run `completed`.
    #[allow(clippy::too_many_lines)]
    pub fn proceed_brb_tx(
        tx: &Transaction<'_>,
        run_id_or_short: Option<&str>,
        client_id: Option<&str>,
        caller_pid: u32,
        expected_cmd_hash: Option<&str>,
        expected_roster_revision: Option<i64>,
        now: i64,
    ) -> Result<(BrbRunView, Option<BrbThenGrant>), StoreError> {
        let target = if let Some(raw) = run_id_or_short.map(str::trim).filter(|s| !s.is_empty()) {
            raw.trim_start_matches('#').to_string()
        } else {
            tx.query_row(
                "SELECT run_id FROM brb_runs
                 WHERE status IN ('active', 'awaiting_operator')
                 ORDER BY created_at DESC, run_id DESC LIMIT 1",
                [],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .ok_or_else(|| StoreError::NotFound("no open brb run to proceed".to_string()))?
        };

        let row: Option<ProceedRunRow> = tx
            .query_row(
                "SELECT run_id, short_id, status, then_cmd, then_cmd_hash, grant_client_id, roster_revision, grant_claimed_at
                 FROM brb_runs WHERE run_id = ?1 OR short_id = ?1 LIMIT 1",
                [&target],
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
            .optional()?;
        let Some((run_id, short_id, status, then_cmd, then_hash, _gcid, rev, claimed_at)) = row
        else {
            return Err(StoreError::NotFound(format!(
                "brb run `{target}` not found"
            )));
        };
        if !matches!(status.as_str(), "active" | "awaiting_operator") {
            return Err(StoreError::BrbInactive(format!(
                "brb run `#{short_id}` is `{status}` and cannot be proceeded"
            )));
        }

        if let (Some(cmd), Some(hash)) = (then_cmd, then_hash) {
            if claimed_at.is_some() {
                return Err(StoreError::TooLate(
                    "`--then` grant was already claimed".to_string(),
                ));
            }
            let new_cid = client_id
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    StoreError::InvalidState(
                        "`brb --proceed` on a `--then` run requires a non-empty `client_id`"
                            .to_string(),
                    )
                })?;
            if expected_cmd_hash != Some(hash.as_str()) {
                return Err(StoreError::Forbidden(
                    "`brb --proceed` requires matching `expected_cmd_hash` (refresh status first)"
                        .to_string(),
                ));
            }
            if expected_roster_revision != Some(rev) {
                return Err(StoreError::InvalidState(format!(
                    "brb roster changed (expected revision {expected_roster_revision:?}, current {rev}); inspect status again before proceeding"
                )));
            }
            let pid_i64 = i64::from(caller_pid);
            let updated = tx.execute(
                "UPDATE brb_runs
                 SET status = 'launching_then',
                     grant_client_id = ?1,
                     grant_client_pid = ?2,
                     grant_claimed_at = ?3,
                     updated_at = ?3
                 WHERE run_id = ?4
                   AND status IN ('active', 'awaiting_operator')
                   AND grant_claimed_at IS NULL
                   AND then_cmd_hash = ?5
                   AND roster_revision = ?6",
                params![new_cid, pid_i64, now, run_id, hash, rev],
            )?;
            if updated != 1 {
                return Err(StoreError::TooLate(
                    "`--then` grant was already claimed, cancelled, or roster changed concurrently"
                        .to_string(),
                ));
            }
            let view = load_brb_view_tx(tx, &run_id, None, false)?;
            return Ok((
                view,
                Some(BrbThenGrant {
                    run_id,
                    short_id,
                    then_cmd: cmd,
                    then_cmd_hash: hash,
                    roster_revision: rev,
                }),
            ));
        }

        if let Some(exp_rev) = expected_roster_revision
            && exp_rev != rev
        {
            return Err(StoreError::InvalidState(format!(
                "brb roster changed (expected revision {exp_rev}, current {rev}); inspect status again before proceeding"
            )));
        }

        tx.execute(
            "UPDATE brb_runs SET status = 'completed', updated_at = ?1 WHERE run_id = ?2",
            params![now, run_id],
        )?;
        let view = load_brb_view_tx(tx, &run_id, None, false)?;
        Ok((view, None))
    }

    /// Records the final (`then_launched`) or interrupted (`then_uncertain`) outcome of a claimed
    /// `--then` command. Never permits re-execution (`ADR-0004`).
    pub fn report_brb_then_outcome_tx(
        tx: &Transaction<'_>,
        run_id_or_short: &str,
        client_id: &str,
        exit_code: Option<i32>,
        uncertain: bool,
        note: &str,
        now: i64,
    ) -> Result<(String, String, BrbRunStatus), StoreError> {
        let clean = run_id_or_short.trim().trim_start_matches('#');
        let next_status = if uncertain {
            BrbRunStatus::ThenUncertain
        } else {
            BrbRunStatus::ThenLaunched
        };
        let updated = tx.execute(
            "UPDATE brb_runs
             SET status = ?1, then_exit_code = ?2, then_outcome_note = ?3, updated_at = ?4
             WHERE (run_id = ?5 OR short_id = ?5)
               AND status = 'launching_then'
               AND grant_client_id = ?6",
            params![next_status.as_str(), exit_code, note, now, clean, client_id],
        )?;
        if updated != 1 {
            return Err(StoreError::InvalidState(format!(
                "cannot report `--then` outcome for `{clean}` (must be in `launching_then` for matching client)"
            )));
        }
        let (run_id, short_id): (String, String) = tx.query_row(
            "SELECT run_id, short_id FROM brb_runs WHERE run_id = ?1 OR short_id = ?1 LIMIT 1",
            [clean],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        Ok((run_id, short_id, next_status))
    }

    /// Atomically cancels an open `brb` run mutually exclusive with `--then` grant claiming (`ADR-0004`).
    /// Enforces outside-operator authority for `--then` runs INSIDE the transaction (`M7`) and
    /// attributes agent-initiated `yolo` cancellations to `@<agent>` (NEVER `callyard operator`, `H2`)!
    /// Returns [`StoreError::TooLate`] if `--then` was already claimed!
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub fn cancel_brb_tx(
        tx: &Transaction<'_>,
        run_id_or_short: Option<&str>,
        is_outside_operator: bool,
        initiator_kind: BrbInitiatorKind,
        sender_conv_id: Option<&str>,
        sender_epoch: Option<i64>,
        sender_name: &str,
        now: i64,
    ) -> Result<(String, String, usize), StoreError> {
        let target = if let Some(raw) = run_id_or_short.map(str::trim).filter(|s| !s.is_empty()) {
            raw.trim_start_matches('#').to_string()
        } else {
            tx.query_row(
                "SELECT run_id FROM brb_runs
                 WHERE status IN ('active', 'awaiting_operator', 'launching_then')
                 ORDER BY created_at DESC, run_id DESC LIMIT 1",
                [],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .ok_or_else(|| StoreError::NotFound("no active brb run to cancel".to_string()))?
        };

        let row: Option<CancelRunRow> = tx
            .query_row(
                "SELECT run_id, short_id, status, grant_claimed_at, then_cmd
                 FROM brb_runs WHERE run_id = ?1 OR short_id = ?1 LIMIT 1",
                [&target],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()?;
        let Some((run_id, short_id, status, claimed_at, then_cmd)) = row else {
            return Err(StoreError::NotFound(format!(
                "brb run `{target}` not found"
            )));
        };

        // Transactional authority check (`M7`): prevent TOCTOU if operator attached `--then`
        // concurrently while a `yolo` agent attempted to cancel.
        if then_cmd.is_some() && !is_outside_operator {
            return Err(StoreError::NotOperatorTerminal(
                "cancelling a `brb --then` run requires a verified outside operator terminal"
                    .to_string(),
            ));
        }

        if claimed_at.is_some()
            || matches!(
                status.as_str(),
                "launching_then" | "then_launched" | "then_uncertain"
            )
        {
            return Err(StoreError::TooLate(format!(
                "too late to cancel brb #{short_id}: `--then` grant was already claimed"
            )));
        }

        let updated = tx.execute(
            "UPDATE brb_runs
             SET status = 'cancelled', cancelled_at = ?1, updated_at = ?1
             WHERE run_id = ?2 AND status IN ('active', 'awaiting_operator') AND grant_claimed_at IS NULL",
            params![now, run_id],
        )?;
        if updated != 1 {
            return Err(StoreError::BrbInactive(format!(
                "brb run #{short_id} is `{status}` and cannot be cancelled"
            )));
        }

        // Notify live participants to carry on (`SPEC.md` L92).
        let mut stmt = tx.prepare(
            "SELECT br.conversation_id, br.membership_epoch, br.member_name
             FROM brb_responses br
             JOIN memberships m
               ON m.conversation_id = br.conversation_id AND m.epoch = br.membership_epoch
             WHERE br.run_id = ?1 AND m.status IN ('active', 'offline')
             ORDER BY br.member_name ASC",
        )?;
        let members: Vec<(String, i64, String)> = stmt
            .query_map([&run_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<Result<Vec<_>, _>>()?;
        drop(stmt);

        if members.is_empty() {
            return Ok((run_id, short_id, 0));
        }

        let machine_id: String =
            tx.query_row("SELECT value FROM meta WHERE key = 'machine_id'", [], |r| {
                r.get(0)
            })?;
        let cancel_msg_id = Uuid::now_v7().to_string();
        let cancel_short_id = allocate_short_id_tx(tx, "message", &cancel_msg_id, now)?;
        let body = build_brb_cancel_body(&short_id);
        let body_sha = sha256_hex(body.as_bytes());
        let names: Vec<&str> = members.iter().map(|(_, _, n)| n.as_str()).collect();
        let names_json = serde_json::to_string(&names)?;
        let expires_at = now.saturating_add(6 * 60 * 60);

        // Preserve honest attribution (`H2`, `ADR-0004`): `yolo` agent cancellations MUST carry
        // their own `(sender_conv_id, sender_epoch, sender_name)` so `worker`/`inbox` render
        // `callyard @<agent> #<id> type 5 (yolo brb): ...` and NEVER spoof `callyard operator`!
        let (msg_sender_conv, msg_sender_epoch, msg_sender_name) = match initiator_kind {
            BrbInitiatorKind::Operator => (None, None, "operator"),
            BrbInitiatorKind::AgentYolo => (sender_conv_id, sender_epoch, sender_name),
        };

        tx.execute(
            "INSERT INTO messages
                (msg_id, short_id, origin_machine_id, sender_conv_id, sender_epoch, sender_name,
                 msg_type, reply_to_msg_id, causal_depth, body, body_sha256, created_at, expires_at,
                 brb_run_id, recipient_names_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 5, NULL, 0, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                cancel_msg_id,
                cancel_short_id,
                machine_id,
                msg_sender_conv,
                msg_sender_epoch,
                msg_sender_name,
                body,
                body_sha,
                now,
                expires_at,
                run_id,
                names_json
            ],
        )?;
        for (cid, ep, _) in &members {
            let _ = enqueue_priority_delivery_tx(tx, &cancel_msg_id, cid, *ep, now)?;
        }

        Ok((run_id, short_id, members.len()))
    }

    /// Lists in-flight `launching_then` runs with `(run_id, grant_client_pid, grant_claimed_at)`
    /// so `RestartEngine::tick` can transition vanished CLI terminals to `then_uncertain` (`M6`).
    pub fn list_launching_then_runs(&self) -> Result<Vec<(String, Option<u32>, i64)>, StoreError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT run_id, grant_client_pid, COALESCE(grant_claimed_at, updated_at)
             FROM brb_runs
             WHERE status = 'launching_then'",
        )?;
        let rows = stmt
            .query_map([], |r| {
                let pid_opt: Option<i64> = r.get(1)?;
                Ok((
                    r.get::<_, String>(0)?,
                    pid_opt.and_then(|p| u32::try_from(p).ok()),
                    r.get::<_, i64>(2)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Marks a specific `launching_then` run as `then_uncertain` when its claiming terminal PID
    /// exits without reporting outcome (`M6`).
    pub fn mark_launching_then_run_uncertain(
        &self,
        run_id: &str,
        note: &str,
        now: i64,
    ) -> Result<bool, StoreError> {
        let conn = self.lock_conn()?;
        let updated = conn.execute(
            "UPDATE brb_runs
             SET status = 'then_uncertain',
                 then_outcome_note = COALESCE(then_outcome_note, ?1),
                 updated_at = ?2
             WHERE run_id = ?3 AND status = 'launching_then'",
            params![note, now, run_id],
        )?;
        Ok(updated == 1)
    }

    /// Marks any stuck `launching_then` run whose invoking client disconnected mid-launch as
    /// `then_uncertain` (at-most-once: NEVER rerun!).
    pub fn mark_stale_launching_then_uncertain(&self, now: i64) -> Result<usize, StoreError> {
        let conn = self.lock_conn()?;
        let updated = conn.execute(
            "UPDATE brb_runs
             SET status = 'then_uncertain',
                 then_outcome_note = COALESCE(then_outcome_note, 'daemon restarted or invoking terminal vanished mid-launch; never rerun'),
                 updated_at = ?1
             WHERE status = 'launching_then'",
            [now],
        )?;
        Ok(updated)
    }

    /// Adjusts unexpired deadlines and message expirations forward by `sleep_gap_secs` when laptop
    /// sleep/wake is detected (ZERO restart notices emitted; `M3-02`).
    pub fn apply_sleep_offset(&self, sleep_gap_secs: i64, now: i64) -> Result<(), StoreError> {
        if sleep_gap_secs <= 0 {
            return Ok(());
        }
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let prev: i64 = tx
            .query_row(
                "SELECT value FROM meta WHERE key = 'total_sleep_offset_secs'",
                [],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        tx.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES ('total_sleep_offset_secs', ?1)",
            [(prev.saturating_add(sleep_gap_secs)).to_string()],
        )?;

        let pre_sleep_wall = now.saturating_sub(sleep_gap_secs);
        // Extend messages that had not yet expired when the machine went to sleep.
        tx.execute(
            "UPDATE messages
             SET expires_at = expires_at + ?1
             WHERE expires_at > ?2",
            params![sleep_gap_secs, pre_sleep_wall],
        )?;
        tx.execute(
            "UPDATE brb_runs
             SET deadline_at = deadline_at + ?1, updated_at = ?2
             WHERE status IN ('active', 'awaiting_operator') AND deadline_at > ?3",
            params![sleep_gap_secs, now, pre_sleep_wall],
        )?;
        tx.execute(
            "UPDATE pending_confirmations
             SET expires_at = expires_at + ?1
             WHERE status IN ('pending', 'confirmed') AND expires_at > ?2",
            params![sleep_gap_secs, pre_sleep_wall],
        )?;
        // Extend finite per-member DND timers across laptop sleep (`M4-03`).
        tx.execute(
            "UPDATE memberships
             SET dnd_until = dnd_until + ?1
             WHERE status IN ('active', 'offline')
               AND dnd_until IS NOT NULL
               AND dnd_until > ?2
               AND dnd_until < ?3",
            params![sleep_gap_secs, pre_sleep_wall, i64::MAX / 2],
        )?;
        // Extend sleep-aware Type-2 owed reminder deadlines across laptop sleep (`M4-04`).
        tx.execute(
            "UPDATE request_obligations
             SET reminder_due_at = reminder_due_at + ?1, updated_at = ?2
             WHERE state = 'open'
               AND reminder_sent_at IS NULL
               AND reminder_due_at IS NOT NULL
               AND reminder_due_at > ?3",
            params![sleep_gap_secs, now, pre_sleep_wall],
        )?;
        // Extend timed alert mute across laptop sleep (`M4-02`).
        if let Some(muted_until) = tx
            .query_row(
                "SELECT value FROM meta WHERE key = 'alerts_muted_until'",
                [],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .filter(|s| !s.trim().is_empty())
            .and_then(|s| s.parse::<i64>().ok())
            && muted_until > pre_sleep_wall
        {
            tx.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES ('alerts_muted_until', ?1)",
                [muted_until.saturating_add(sleep_gap_secs).to_string()],
            )?;
        }

        tx.commit()?;
        Ok(())
    }

    /// Persists the daemon's monotonic `last_daemon_alive_at` timestamp in SQLite `meta` (`R8-#4`).
    pub fn record_daemon_heartbeat(&self, now: i64) -> Result<(), StoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        bump_daemon_alive_tx(&tx, now)?;
        tx.commit()?;
        Ok(())
    }

    /// Processes an OS boot-ID check (`machine_reboot` vs same-boot restart) atomically (`M3-02`, `M3-03`):
    /// - Same boot (`prev_boot == current_boot_id`): emits ZERO restart notices; updates
    ///   `post_boot_elapsed_awake_secs` monotonically (`MAX(existing, awake_since_boot_secs)`) for
    ///   any `post_boot_monitoring` run anchored to this boot so a second daemon restart mid-10m
    ///   window never resets the window or double-notifies (`M3-04`).
    /// - New boot (`prev_boot != current_boot_id` and non-empty): detaches prior-boot attachments,
    ///   moves live memberships to `offline`, marks affected conversations with `machine_reboot`,
    ///   and transitions prior-boot non-cancelled/non-finished `brb` runs into
    ///   `post_boot_monitoring` anchored to `boot_epoch_secs` + `awake_since_boot_secs`
    ///   (distinguishing OS boot time from delayed login daemon startup per `Codex #8`!).
    #[allow(clippy::too_many_lines)]
    pub fn record_boot_transition(
        &self,
        current_boot_id: &str,
        boot_epoch_secs: i64,
        awake_since_boot_secs: i64,
        now: i64,
    ) -> Result<(bool, usize), StoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let prev_boot: String = tx
            .query_row(
                "SELECT value FROM meta WHERE key = 'last_boot_id'",
                [],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or_default();

        let wall_since_boot = now.saturating_sub(boot_epoch_secs).max(0);
        let initial_awake = if awake_since_boot_secs > 0 {
            awake_since_boot_secs.min(wall_since_boot.max(awake_since_boot_secs))
        } else {
            wall_since_boot
        };

        if prev_boot == current_boot_id {
            // Same boot (service restart): advance awake elapsed time monotonically for any
            // already-active post-boot monitor on this boot without emitting notices.
            tx.execute(
                "UPDATE brb_runs
                 SET post_boot_elapsed_awake_secs = MAX(post_boot_elapsed_awake_secs, ?1),
                     updated_at = ?2
                 WHERE status = 'post_boot_monitoring'
                   AND post_boot_boot_id = ?3",
                params![initial_awake, now, current_boot_id],
            )?;
            bump_daemon_alive_tx(&tx, now)?;
            tx.commit()?;
            return Ok((false, 0));
        }

        tx.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES ('last_boot_id', ?1)",
            [current_boot_id],
        )?;

        if prev_boot.is_empty() {
            bump_daemon_alive_tx(&tx, now)?;
            tx.commit()?;
            return Ok((false, 0));
        }

        // Capture when the daemon was last alive on the PREVIOUS boot (before overwriting
        // `last_daemon_alive_at` with `now`) so shutdown-sequence windows stay anchored to
        // shutdown time even across an 8-hour overnight power-off or long OS update (`R8-#4`).
        let prev_alive_meta: Option<i64> = tx
            .query_row(
                "SELECT value FROM meta WHERE key = 'last_daemon_alive_at'",
                [],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .and_then(|s| s.parse::<i64>().ok())
            .map(|ts| ts.min(boot_epoch_secs));
        let max_activity: Option<i64> = tx
            .query_row(
                "SELECT MAX(ts) FROM (
                     SELECT MAX(updated_at) AS ts FROM attachments WHERE updated_at <= ?1
                     UNION ALL
                     SELECT MAX(updated_at) AS ts FROM conversations WHERE updated_at <= ?1
                     UNION ALL
                     SELECT MAX(updated_at) AS ts FROM brb_runs WHERE updated_at <= ?1
                 )",
                [boot_epoch_secs],
                |r| r.get::<_, Option<i64>>(0),
            )
            .optional()?
            .flatten();
        let shutdown_anchor = match (prev_alive_meta, max_activity) {
            (Some(a), Some(b)) => a.max(b),
            (Some(a), None) | (None, Some(a)) => a,
            (None, None) => boot_epoch_secs,
        };
        bump_daemon_alive_tx(&tx, now)?;

        // Real OS reboot detected!
        // First identify AT MOST ONE latest recent pre-reboot `brb` run (including `'cancelled'`
        // so a run superseded by a later cancelled run is NEVER revived, `L1`!). Only re-anchor
        // a `'finished'` pre-reboot host-quit run (`post_boot_boot_id IS NULL`) when at least one
        // non-left, non-`whatever` participant still has an undelivered welcome-back (`L1`, `R2-M5`).
        let recency_cutoff = now.saturating_sub(MAX_POST_BOOT_BRB_AGE_SECS);
        let latest_candidate: Option<(String, String, Option<i64>, Option<String>)> = tx
            .query_row(
                "SELECT run_id, status, post_boot_started_at, post_boot_boot_id
                 FROM brb_runs
                 WHERE created_boot_id != ?1
                   AND created_at >= ?2
                 ORDER BY created_at DESC, run_id DESC
                 LIMIT 1",
                params![current_boot_id, recency_cutoff],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;

        let (latest_recent_run, reanchoring_monitored): (Option<String>, bool) =
            match latest_candidate {
                Some((run_id, status, post_boot_started_at, post_boot_boot_id)) => {
                    if matches!(
                        status.as_str(),
                        "active"
                            | "awaiting_operator"
                            | "launching_then"
                            | "then_launched"
                            | "then_uncertain"
                            | "completed"
                            | "post_boot_monitoring"
                    ) {
                        (Some(run_id), status == "post_boot_monitoring")
                    } else if status == "finished"
                        && post_boot_started_at.is_some()
                        && post_boot_boot_id.as_deref() != Some(current_boot_id)
                    {
                        let has_undelivered: bool = tx.query_row(
                            "SELECT EXISTS(
                                 SELECT 1 FROM brb_responses br
                                 JOIN memberships m
                                   ON m.conversation_id = br.conversation_id
                                  AND m.epoch = br.membership_epoch
                                 WHERE br.run_id = ?1
                                   AND m.status != 'left'
                                   AND br.decision != 'whatever'
                                   AND br.welcome_back_sent_at IS NULL
                             )",
                            [&run_id],
                            |r| r.get(0),
                        )?;
                        if has_undelivered {
                            (Some(run_id), true)
                        } else {
                            (None, false)
                        }
                    } else {
                        (None, false)
                    }
                }
                None => (None, false),
            };

        // Consume any offline `whatever` participant from a recent prior-boot finished `brb` run
        // that is NOT being re-anchored ONLY when:
        // - the `brb_responses` row belongs to the conversation's CURRENT offline membership epoch,
        // - the run is recent (`created_at >= recency_cutoff`), AND
        // - the conversation's pending restart cause actually came from THAT run's outage
        //   (`c.updated_at <= r.updated_at`), NEVER erasing a fresh unrelated pre-reboot cause or
        //   a post-leave/rejoin epoch (`R7-#2`, `R8-#2`).
        let mut swept_whatever_convs: HashSet<String> = HashSet::new();
        {
            let latest_id_opt = latest_recent_run.as_deref().unwrap_or("");
            let mut wstmt = tx.prepare(
                "SELECT br.run_id, br.conversation_id, br.membership_epoch
                 FROM brb_responses br
                 JOIN brb_runs r ON r.run_id = br.run_id
                 JOIN memberships m
                   ON m.conversation_id = br.conversation_id AND m.epoch = br.membership_epoch
                 JOIN conversations c ON c.conversation_id = br.conversation_id
                 WHERE r.run_id != ?1
                   AND r.status = 'finished'
                   AND r.created_at >= ?2
                   AND m.status = 'offline'
                   AND br.decision = 'whatever'
                   AND br.welcome_back_sent_at IS NULL
                   AND c.updated_at <= r.updated_at
                   AND (
                       (c.pending_restart_cause = 'machine_reboot' AND r.post_boot_boot_id IS NOT NULL)
                       OR (
                           c.pending_restart_cause IN ('host_quit', 'session_replaced', 'uncertain')
                           AND br.host_quit_during_run_at IS NOT NULL
                       )
                   )
                   AND NOT EXISTS (
                       SELECT 1 FROM attachments a
                       WHERE a.conversation_id = br.conversation_id AND a.active = 1
                   )",
            )?;
            let stale_whatever: Vec<(String, String, i64)> = wstmt
                .query_map(params![latest_id_opt, recency_cutoff], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            drop(wstmt);
            for (rid, cid, ep) in stale_whatever {
                tx.execute(
                    "UPDATE brb_responses
                     SET welcome_back_sent_at = ?1, host_quit_during_run_at = NULL, updated_at = ?1
                     WHERE run_id = ?2 AND conversation_id = ?3 AND membership_epoch = ?4",
                    params![now, rid, cid, ep],
                )?;
                tx.execute(
                    "UPDATE conversations
                     SET pending_restart_cause = NULL, pending_restart_detail = NULL,
                         last_session_end_at = NULL, last_session_end_reason = NULL, updated_at = ?1
                     WHERE conversation_id = ?2",
                    params![now, cid],
                )?;
                swept_whatever_convs.insert(cid);
            }
        }

        // Mark ONLY joined (`m.status IN ('active', 'offline')`, `R8-#3`) conversations affected
        // by this reboot:
        // 1. Conversations with active attachments at reboot time.
        // 2. Conversations carrying a pending same-boot restart cause (`host_quit`,
        //    `session_replaced`, `uncertain`) recorded within 5 minutes of `shutdown_anchor`
        //    (when the daemon was last alive before shutdown — handles 8h overnight power-offs
        //    and long OS updates, `R7-#2`, `R8-#4`, while long-offline sessions `L2` keep their
        //    original cause!).
        // 3. Conversations whose attachment detached via a non-deliberate `SessionEnd` (`other`
        //    or empty fallback — e.g. SIGHUP / terminal close at macOS shutdown, excluding
        //    deliberate `clear`/`exit`/`prompt_input_exit`/`logout`/`resume`/
        //    `bypass_permissions_disabled`, `R8-#4`, `R9-#3`) within 2 minutes of `shutdown_anchor`.
        let pre_shutdown_cause_cutoff = shutdown_anchor.saturating_sub(300);
        let pre_shutdown_end_cutoff = shutdown_anchor.saturating_sub(120);
        let mut affected_convs: Vec<String> = {
            let mut stmt = tx.prepare(
                "SELECT DISTINCT a.conversation_id
                 FROM attachments a
                 JOIN memberships m ON m.conversation_id = a.conversation_id
                 WHERE a.active = 1
                   AND m.status IN ('active', 'offline')
                 UNION
                 SELECT DISTINCT c.conversation_id
                 FROM conversations c
                 JOIN memberships m ON m.conversation_id = c.conversation_id
                 WHERE m.status IN ('active', 'offline')
                   AND c.pending_restart_cause IN ('host_quit', 'session_replaced', 'uncertain')
                   AND c.updated_at >= ?1
                 UNION
                 SELECT DISTINCT c.conversation_id
                 FROM conversations c
                 JOIN memberships m ON m.conversation_id = c.conversation_id
                 WHERE m.status = 'offline'
                   AND c.pending_restart_cause IS NULL
                   AND c.last_session_end_at IS NOT NULL
                   AND c.last_session_end_at >= ?2
                   AND LOWER(COALESCE(c.last_session_end_reason, '')) IN ('other', '')
                   AND NOT EXISTS (
                       SELECT 1 FROM attachments a
                       WHERE a.conversation_id = c.conversation_id AND a.active = 1
                   )
                   AND NOT EXISTS (
                       SELECT 1 FROM pending_clear_lineage pcl
                       WHERE pcl.old_conversation_id = c.conversation_id
                   )",
            )?;
            stmt.query_map(
                params![pre_shutdown_cause_cutoff, pre_shutdown_end_cutoff],
                |r| r.get(0),
            )?
            .collect::<Result<Vec<_>, _>>()?
        };
        if !swept_whatever_convs.is_empty() {
            affected_convs.retain(|cid| !swept_whatever_convs.contains(cid));
        }
        if let Some(ref rid) = latest_recent_run {
            let sql = if reanchoring_monitored {
                // Include non-left participants with undelivered welcome-backs PLUS any `whatever`
                // participant still carrying a pending same-boot restart cause from pre-reboot
                // host quit so their cause is upgraded to `machine_reboot` and silenced cleanly
                // ("Whatever means no notice", `R7-#2`), while excluding already-welcomed exited
                // members (`R5-#4`, `R6-#3`).
                "SELECT DISTINCT br.conversation_id
                 FROM brb_responses br
                 JOIN memberships m
                   ON m.conversation_id = br.conversation_id AND m.epoch = br.membership_epoch
                 JOIN conversations c ON c.conversation_id = br.conversation_id
                 WHERE br.run_id = ?1
                   AND m.status != 'left'
                   AND br.welcome_back_sent_at IS NULL
                   AND (
                       br.decision != 'whatever'
                       OR c.pending_restart_cause IN ('host_quit', 'session_replaced', 'uncertain')
                   )"
            } else {
                "SELECT DISTINCT br.conversation_id
                 FROM brb_responses br
                 JOIN memberships m
                   ON m.conversation_id = br.conversation_id AND m.epoch = br.membership_epoch
                 WHERE br.run_id = ?1
                   AND m.status != 'left'
                   AND br.welcome_back_sent_at IS NULL"
            };
            let mut stmt = tx.prepare(sql)?;
            for cid in stmt.query_map([rid], |r| r.get::<_, String>(0))? {
                let cid = cid?;
                if !affected_convs.contains(&cid) {
                    affected_convs.push(cid);
                }
            }
        }

        tx.execute(
            "UPDATE attachments SET active = 0, state = 'detached', updated_at = ?1 WHERE active = 1",
            [now],
        )?;
        tx.execute(
            "UPDATE memberships SET status = 'offline' WHERE status = 'active'",
            [],
        )?;

        for cid in &affected_convs {
            tx.execute(
                "UPDATE conversations
                 SET pending_restart_cause = 'machine_reboot',
                     pending_restart_detail = ?1,
                     updated_at = ?2
                 WHERE conversation_id = ?3
                   AND COALESCE(last_restart_notified_boot_id, '') != ?4",
                params![
                    format!("boot_id changed to {current_boot_id}"),
                    now,
                    cid,
                    current_boot_id
                ],
            )?;
        }

        // Re-anchor AT MOST ONE latest recent pre-reboot `brb` run into `post_boot_monitoring`,
        // anchored to `boot_epoch_secs` with `post_boot_elapsed_awake_secs = initial_awake` on
        // THIS boot (NEVER carrying over pre-reboot host-quit monitor minutes, `R2-M5`!).
        if let Some(ref latest_id) = latest_recent_run {
            tx.execute(
                "UPDATE brb_runs
                 SET status = 'post_boot_monitoring',
                     post_boot_started_at = ?1,
                     post_boot_boot_id = ?2,
                     post_boot_elapsed_awake_secs = ?3,
                     operator_summary_sent_at = NULL,
                     updated_at = ?4
                 WHERE run_id = ?5",
                params![
                    boot_epoch_secs,
                    current_boot_id,
                    initial_awake,
                    now,
                    latest_id
                ],
            )?;
            // Supersede all older runs so they can never emit duplicate summaries or welcome-backs!
            tx.execute(
                "UPDATE brb_runs
                 SET status = 'finished', updated_at = ?1
                 WHERE run_id != ?2
                   AND status IN (
                       'active', 'awaiting_operator', 'launching_then',
                       'then_launched', 'then_uncertain', 'completed',
                       'post_boot_monitoring'
                   )",
                params![now, latest_id],
            )?;
        } else {
            // No recent pre-reboot `brb` run: close any stale historical runs so unplanned reboot
            // notices are delivered cleanly without reviving old runs (`H5`).
            tx.execute(
                "UPDATE brb_runs
                 SET status = 'finished', updated_at = ?1
                 WHERE created_boot_id != ?2
                   AND status IN (
                       'active', 'awaiting_operator', 'launching_then',
                       'then_launched', 'then_uncertain', 'completed',
                       'post_boot_monitoring'
                   )",
                params![now, current_boot_id],
            )?;
        }

        tx.commit()?;
        Ok((true, affected_convs.len()))
    }

    /// Records a terminal host quit (`cmux2`/`rex`/`tmux`), detaching ONLY attachments bound to
    /// `(host_kind, host_instance)` and marking ONLY those conversations with `host_quit` (`M3-02`).
    #[allow(clippy::too_many_lines)]
    pub fn record_host_quit(
        &self,
        host_kind: &str,
        host_instance: &str,
        reason: &str,
        now: i64,
    ) -> Result<usize, StoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        // Collect BOTH still-active attachments AND recently-detached siblings on the same
        // `(host_kind, host_instance)` (within 10s, not `left`, not `/clear`) so staggered
        // `SessionEnd` hooks during a multi-session host quit are ALL marked `host_quit` (`R3-M2`).
        let recent_end_cutoff = now.saturating_sub(10);
        let mut stmt = tx.prepare(
            "SELECT DISTINCT conversation_id FROM attachments
             WHERE active = 1 AND host_kind = ?1 AND host_instance = ?2
             UNION
             SELECT DISTINCT a.conversation_id
             FROM attachments a
             JOIN conversations c ON c.conversation_id = a.conversation_id
             JOIN memberships m ON m.conversation_id = a.conversation_id
             WHERE a.active = 0
               AND a.host_kind = ?1
               AND a.host_instance = ?2
               AND a.updated_at >= ?3
               AND m.status = 'offline'
               AND (
                   c.pending_restart_cause IS NULL
                   OR (
                       c.pending_restart_cause = 'session_replaced'
                       AND COALESCE(c.pending_restart_detail, '') LIKE '%(detected by delivery worker)%'
                   )
               )
               AND NOT EXISTS (
                   SELECT 1 FROM attachments a2
                   WHERE a2.conversation_id = a.conversation_id AND a2.active = 1
               )
               AND NOT EXISTS (
                   SELECT 1 FROM pending_clear_lineage pcl
                   WHERE pcl.old_conversation_id = a.conversation_id
               )",
        )?;
        let affected: Vec<String> = stmt
            .query_map(params![host_kind, host_instance, recent_end_cutoff], |r| {
                r.get(0)
            })?
            .collect::<Result<Vec<_>, _>>()?;
        drop(stmt);

        if affected.is_empty() {
            return Ok(0);
        }

        tx.execute(
            "UPDATE attachments
             SET active = 0, state = 'detached', updated_at = ?1
             WHERE active = 1 AND host_kind = ?2 AND host_instance = ?3",
            params![now, host_kind, host_instance],
        )?;

        for cid in &affected {
            let remaining_active: i64 = tx.query_row(
                "SELECT COUNT(*) FROM attachments WHERE conversation_id = ?1 AND active = 1",
                [cid],
                |r| r.get(0),
            )?;
            if remaining_active == 0 {
                tx.execute(
                    "UPDATE memberships SET status = 'offline'
                     WHERE conversation_id = ?1 AND status = 'active'",
                    [cid],
                )?;
                tx.execute(
                    "UPDATE conversations
                     SET pending_restart_cause = 'host_quit',
                         pending_restart_detail = ?1,
                         updated_at = ?2
                     WHERE conversation_id = ?3
                       AND EXISTS (
                           SELECT 1 FROM memberships m
                           WHERE m.conversation_id = conversations.conversation_id
                             AND m.status IN ('active', 'offline')
                       )",
                    params![format!("{host_kind} ({host_instance}): {reason}"), now, cid],
                )?;
                if let Some(ep) = tx
                    .query_row(
                        "SELECT epoch FROM memberships
                         WHERE conversation_id = ?1 AND status = 'offline'
                         ORDER BY epoch DESC LIMIT 1",
                        [cid],
                        |r| r.get::<_, i64>(0),
                    )
                    .optional()?
                {
                    let _ = mark_brb_departed_on_leave_tx(&tx, cid, ep, now)?;
                    // Record that this member experienced a host quit WHILE the run was still non-finished
                    // so finished runs (whether aged-out or finished via host-quit monitor) ONLY deliver
                    // saved notes for members who actually quit during the run (`R5-#2`, `R6-#4`).
                    tx.execute(
                        "UPDATE brb_responses
                         SET host_quit_during_run_at = COALESCE(host_quit_during_run_at, ?1),
                             updated_at = ?1
                         WHERE conversation_id = ?2
                           AND membership_epoch = ?3
                           AND run_id IN (
                               SELECT run_id FROM brb_runs
                               WHERE status IN (
                                   'active', 'awaiting_operator', 'launching_then',
                                   'completed', 'then_launched', 'then_uncertain',
                                   'post_boot_monitoring'
                               )
                           )",
                        params![now, cid, ep],
                    )?;
                }
            }
        }

        // Transition a recent `brb` run into `post_boot_monitoring` on host quit ONLY if:
        // - it already left the interactive phase (`launching_then`/`completed`/`then_launched`/
        //   `then_uncertain`), OR
        // - it is `active`/`awaiting_operator` AND ZERO participants still have an `active`
        //   membership (`R3-M1` — never close an open `brb` run while live members remain on
        //   other hosts!). Per-member welcome-backs for already-`ready` members on the quitting
        //   host are handled independently in `deliver_reconnect_notices`.
        let recency_cutoff = now.saturating_sub(MAX_POST_BOOT_BRB_AGE_SECS);
        let latest_host_run: Option<String> = tx
            .query_row(
                "SELECT run_id FROM brb_runs
                 WHERE (
                     status IN ('launching_then', 'completed', 'then_launched', 'then_uncertain')
                     OR (
                         status IN ('awaiting_operator', 'active')
                         AND NOT EXISTS (
                             SELECT 1 FROM brb_responses br_live
                             JOIN memberships m_live
                               ON m_live.conversation_id = br_live.conversation_id
                              AND m_live.epoch = br_live.membership_epoch
                             WHERE br_live.run_id = brb_runs.run_id
                               AND m_live.status = 'active'
                         )
                         AND (
                             status = 'awaiting_operator'
                             OR EXISTS (
                                 SELECT 1 FROM brb_responses r2
                                 WHERE r2.run_id = brb_runs.run_id
                                   AND r2.decision = 'ready'
                                   AND r2.conversation_id IN (
                                       SELECT conversation_id FROM conversations
                                       WHERE pending_restart_cause = 'host_quit'
                                   )
                             )
                         )
                     )
                 )
                   AND created_at >= ?1
                   AND EXISTS (
                       SELECT 1 FROM brb_responses br
                       WHERE br.run_id = brb_runs.run_id
                         AND br.welcome_back_sent_at IS NULL
                         AND br.conversation_id IN (
                             SELECT conversation_id FROM conversations
                             WHERE pending_restart_cause = 'host_quit'
                         )
                   )
                 ORDER BY created_at DESC, run_id DESC
                 LIMIT 1",
                [recency_cutoff],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(ref latest_id) = latest_host_run {
            tx.execute(
                "UPDATE brb_runs
                 SET status = 'post_boot_monitoring',
                     post_boot_started_at = COALESCE(post_boot_started_at, ?1),
                     updated_at = ?1
                 WHERE run_id = ?2",
                params![now, latest_id],
            )?;
            tx.execute(
                "UPDATE brb_runs
                 SET status = 'finished', updated_at = ?1
                 WHERE run_id != ?2
                   AND status IN ('completed', 'then_launched', 'then_uncertain')",
                params![now, latest_id],
            )?;
        }

        bump_daemon_alive_tx(&tx, now)?;
        tx.commit()?;
        Ok(affected.len())
    }

    /// Marks a single conversation whose process disappeared on the same boot (`session_replaced`,
    /// `host_quit` after graceful `SIGHUP` `SessionEnd`, or `uncertain`) (`M3-02`).
    #[allow(clippy::too_many_lines)]
    pub fn mark_conversation_pending_restart(
        &self,
        conversation_id: &str,
        cause: RestartCause,
        detail: &str,
        now: i64,
    ) -> Result<(), StoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let updated = if cause == RestartCause::HostQuit {
            // Never mark a live reconnected or unjoined conversation as `host_quit` (`R4-L2`, `R8-#3`).
            tx.execute(
                "UPDATE conversations
                 SET pending_restart_cause = ?1, pending_restart_detail = ?2, updated_at = ?3
                 WHERE conversation_id = ?4
                   AND EXISTS (
                       SELECT 1 FROM memberships m
                       WHERE m.conversation_id = conversations.conversation_id
                         AND m.status IN ('active', 'offline')
                   )
                   AND NOT EXISTS (
                       SELECT 1 FROM attachments a
                       WHERE a.conversation_id = conversations.conversation_id AND a.active = 1
                   )",
                params![cause.as_str(), detail, now, conversation_id],
            )?
        } else {
            tx.execute(
                "UPDATE conversations
                 SET pending_restart_cause = ?1, pending_restart_detail = ?2, updated_at = ?3
                 WHERE conversation_id = ?4
                   AND EXISTS (
                       SELECT 1 FROM memberships m
                       WHERE m.conversation_id = conversations.conversation_id
                         AND m.status IN ('active', 'offline')
                   )",
                params![cause.as_str(), detail, now, conversation_id],
            )?
        };
        if cause == RestartCause::HostQuit && updated == 0 {
            tx.commit()?;
            return Ok(());
        }
        if matches!(
            cause,
            RestartCause::HostQuit | RestartCause::SessionReplaced | RestartCause::Uncertain
        ) {
            // Record that this member experienced a restart WHILE the run was non-finished so
            // finished runs ONLY match members who actually crashed/quit during the run (`R5-#2`,
            // `R6-#4`, `R7-#1`).
            tx.execute(
                "UPDATE brb_responses
                 SET host_quit_during_run_at = COALESCE(host_quit_during_run_at, ?1),
                     updated_at = ?1
                 WHERE conversation_id = ?2
                   AND run_id IN (
                       SELECT run_id FROM brb_runs
                       WHERE status IN (
                           'active', 'awaiting_operator', 'launching_then',
                           'completed', 'then_launched', 'then_uncertain',
                           'post_boot_monitoring'
                       )
                   )",
                params![now, conversation_id],
            )?;
        }
        if cause == RestartCause::HostQuit {
            let recency_cutoff = now.saturating_sub(MAX_POST_BOOT_BRB_AGE_SECS);
            let latest_run: Option<String> = tx
                .query_row(
                    "SELECT run_id FROM brb_runs
                     WHERE (
                         status IN ('launching_then', 'completed', 'then_launched', 'then_uncertain')
                         OR (
                             status IN ('awaiting_operator', 'active')
                             AND NOT EXISTS (
                                 SELECT 1 FROM brb_responses br_live
                                 JOIN memberships m_live
                                   ON m_live.conversation_id = br_live.conversation_id
                                  AND m_live.epoch = br_live.membership_epoch
                                 WHERE br_live.run_id = brb_runs.run_id
                                   AND m_live.status = 'active'
                             )
                             AND (
                                 status = 'awaiting_operator'
                                 OR EXISTS (
                                     SELECT 1 FROM brb_responses r2
                                     WHERE r2.run_id = brb_runs.run_id
                                       AND r2.conversation_id = ?2
                                       AND r2.decision = 'ready'
                                 )
                             )
                         )
                     )
                       AND created_at >= ?1
                       AND EXISTS (
                           SELECT 1 FROM brb_responses br
                           WHERE br.run_id = brb_runs.run_id
                             AND br.conversation_id = ?2
                             AND br.welcome_back_sent_at IS NULL
                       )
                     ORDER BY created_at DESC, run_id DESC
                     LIMIT 1",
                    params![recency_cutoff, conversation_id],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(ref latest_id) = latest_run {
                tx.execute(
                    "UPDATE brb_runs
                     SET status = 'post_boot_monitoring',
                         post_boot_started_at = COALESCE(post_boot_started_at, ?1),
                         updated_at = ?1
                     WHERE run_id = ?2",
                    params![now, latest_id],
                )?;
                tx.execute(
                    "UPDATE brb_runs
                     SET status = 'finished', updated_at = ?1
                     WHERE run_id != ?2
                       AND status IN ('completed', 'then_launched', 'then_uncertain')",
                    params![now, latest_id],
                )?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Returns the current `pending_restart_cause` recorded on `conversation_id`, if any.
    pub fn get_pending_restart_cause(
        &self,
        conversation_id: &str,
    ) -> Result<Option<String>, StoreError> {
        let conn = self.lock_conn()?;
        conn.query_row(
            "SELECT pending_restart_cause FROM conversations WHERE conversation_id = ?1",
            [conversation_id],
            |r| r.get(0),
        )
        .optional()
        .map(Option::flatten)
        .map_err(StoreError::from)
    }

    /// Delivers at-most-once welcome-back (for `brb` runs) OR unplanned restart notice when a
    /// joined conversation reconnects with a live attachment (`M3-02`, `M3-03`).
    #[allow(clippy::too_many_lines)]
    pub fn deliver_reconnect_notices(
        &self,
        conversation_id: &str,
        current_boot_id: &str,
        now: i64,
    ) -> Result<ReconnectNoticeOutcome, StoreError> {
        type BrbPending = (
            String,
            String,
            String,
            String,
            String,
            Option<String>,
            String,
        );
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let live_mem: Option<(i64, String)> = tx
            .query_row(
                "SELECT epoch, name FROM memberships
                 WHERE conversation_id = ?1 AND status = 'active'
                 ORDER BY epoch DESC LIMIT 1",
                [conversation_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((epoch, member_name)) = live_mem else {
            // Unjoined session reconnecting: clear any stale pre-join restart cause so joining
            // later and restarting the daemon never emits a false notice (`R8-#3`).
            tx.execute(
                "UPDATE conversations
                 SET pending_restart_cause = NULL, pending_restart_detail = NULL, updated_at = ?1
                 WHERE conversation_id = ?2 AND pending_restart_cause IS NOT NULL",
                params![now, conversation_id],
            )?;
            tx.commit()?;
            return Ok(ReconnectNoticeOutcome::default());
        };

        let mut outcome = ReconnectNoticeOutcome::default();

        // 1. Check any monitored `brb_runs` awaiting welcome-back ONLY for conversations that
        //    actually experienced a restart (`c.pending_restart_cause IS NOT NULL`, `H4`).
        //    - For `machine_reboot` and full `post_boot_monitoring`, requires `post_boot_started_at
        //      IS NOT NULL` (`H5`).
        //    - For open runs (`active`/`awaiting_operator`), applies to EVERY same-boot notice-emitting
        //      cause (`host_quit`, `session_replaced`, `uncertain` — `R4-M1`, `R5-#1`) so a resumed
        //      `ready` member on ANY host/harness resets to `pending` and `--then` can never fire on
        //      stale readiness!
        //    - For aged-out `finished` runs (`post_boot_started_at IS NULL`), requires BOTH
        //      `br.host_quit_during_run_at IS NOT NULL` AND latest-run equality so unrelated host
        //      quits AFTER age-out never revive stale notes or suppress unplanned notices (`R5-#2`).
        let recency_cutoff = now.saturating_sub(MAX_POST_BOOT_BRB_AGE_SECS);
        let brb_pending: Option<BrbPending> = tx
            .query_row(
                "SELECT r.run_id, r.short_id, r.status, r.reason, br.decision, br.resume_note, c.pending_restart_cause
                 FROM brb_responses br
                 JOIN brb_runs r ON r.run_id = br.run_id
                 JOIN conversations c ON c.conversation_id = br.conversation_id
                 WHERE br.conversation_id = ?1
                   AND br.membership_epoch = ?2
                   AND br.welcome_back_sent_at IS NULL
                   AND c.pending_restart_cause IS NOT NULL
                   AND (
                       (
                           c.pending_restart_cause = 'machine_reboot'
                           AND r.post_boot_started_at IS NOT NULL
                           AND r.post_boot_boot_id = ?3
                           AND r.status IN ('post_boot_monitoring', 'finished')
                       )
                       OR (
                           c.pending_restart_cause != 'machine_reboot'
                           AND r.post_boot_boot_id IS NULL
                           AND r.created_at >= ?4
                           AND (
                               (
                                   r.post_boot_started_at IS NOT NULL
                                   AND (
                                       r.status = 'post_boot_monitoring'
                                       OR (
                                           r.status = 'finished'
                                           AND br.host_quit_during_run_at IS NOT NULL
                                       )
                                   )
                               )
                               OR (
                                   r.status IN ('active', 'awaiting_operator')
                                   AND (
                                       (
                                           c.pending_restart_cause = 'host_quit'
                                           AND br.decision IN ('ready', 'whatever')
                                       )
                                       OR (
                                           c.pending_restart_cause IN ('session_replaced', 'uncertain')
                                           AND br.decision = 'ready'
                                       )
                                   )
                               )
                               OR (
                                   c.pending_restart_cause = 'host_quit'
                                   AND br.decision IN ('ready', 'whatever')
                                   AND (
                                       r.status IN (
                                           'launching_then', 'completed',
                                           'then_launched', 'then_uncertain'
                                       )
                                       OR (
                                           r.status = 'finished'
                                           AND br.host_quit_during_run_at IS NOT NULL
                                           AND r.run_id = (
                                               SELECT br2.run_id
                                               FROM brb_responses br2
                                               JOIN brb_runs r2 ON r2.run_id = br2.run_id
                                               WHERE br2.conversation_id = br.conversation_id
                                                 AND br2.membership_epoch = br.membership_epoch
                                               ORDER BY r2.created_at DESC, r2.run_id DESC
                                               LIMIT 1
                                           )
                                       )
                                   )
                               )
                           )
                       )
                   )
                 ORDER BY r.created_at DESC, r.run_id DESC LIMIT 1",
                params![conversation_id, epoch, current_boot_id, recency_cutoff],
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

        if let Some((
            run_id,
            run_short_id,
            run_status_str,
            run_reason,
            decision_str,
            resume_note,
            pending_cause_str,
        )) = brb_pending
        {
            let cause = match pending_cause_str.as_str() {
                "machine_reboot" => RestartCause::MachineReboot,
                "host_quit" => RestartCause::HostQuit,
                "session_replaced" => RestartCause::SessionReplaced,
                _ => RestartCause::Uncertain,
            };
            let decision: BrbDecision = decision_str.parse().unwrap_or(BrbDecision::Pending);
            let is_open_run = matches!(run_status_str.as_str(), "active" | "awaiting_operator");

            // If the run is STILL open (`active`/`awaiting_operator`, `R4-M1`):
            // - Leave `welcome_back_sent_at = NULL` (clearing `pending_restart_cause` bounds this
            //   to one notice per quit without consuming the post-reboot welcome-back or causing a
            //   `whatever` member to get a generic reboot notice later!).
            // - For `ready` members, reset decision back to `pending`, bump `roster_revision`, and
            //   re-deliver the active countdown notice so `--then` can NEVER fire on stale readiness!
            let should_send_welcome = if is_open_run {
                decision != BrbDecision::Whatever
            } else {
                let marked = tx.execute(
                    "UPDATE brb_responses
                     SET welcome_back_sent_at = ?1, updated_at = ?1
                     WHERE run_id = ?2 AND conversation_id = ?3 AND membership_epoch = ?4
                       AND welcome_back_sent_at IS NULL",
                    params![now, run_id, conversation_id, epoch],
                )?;
                marked == 1 && decision != BrbDecision::Whatever
            };

            if should_send_welcome {
                let machine_id: String =
                    tx.query_row("SELECT value FROM meta WHERE key = 'machine_id'", [], |r| {
                        r.get(0)
                    })?;
                let msg_id = Uuid::now_v7().to_string();
                let short_id = allocate_short_id_tx(&tx, "message", &msg_id, now)?;
                let unanswered = !matches!(decision, BrbDecision::Ready);
                let body = build_brb_welcome_back_body(
                    &run_short_id,
                    cause,
                    resume_note.as_deref(),
                    unanswered,
                );
                let body_sha = sha256_hex(body.as_bytes());
                let recip_json = serde_json::to_string(&[&member_name])?;
                tx.execute(
                    "INSERT INTO messages
                        (msg_id, short_id, origin_machine_id, sender_conv_id, sender_epoch, sender_name,
                         msg_type, reply_to_msg_id, causal_depth, body, body_sha256, created_at, expires_at,
                         brb_run_id, recipient_names_json)
                     VALUES (?1, ?2, ?3, NULL, NULL, 'operator', 5, NULL, 0, ?4, ?5, ?6, ?7, ?8, ?9)",
                    params![
                        msg_id,
                        short_id,
                        machine_id,
                        body,
                        body_sha,
                        now,
                        now.saturating_add(24 * 60 * 60),
                        run_id,
                        recip_json
                    ],
                )?;
                if !is_open_run {
                    tx.execute(
                        "UPDATE brb_responses SET welcome_back_msg_id = ?1
                         WHERE run_id = ?2 AND conversation_id = ?3 AND membership_epoch = ?4",
                        params![msg_id, run_id, conversation_id, epoch],
                    )?;
                }
                let _ = enqueue_priority_delivery_tx(&tx, &msg_id, conversation_id, epoch, now)?;
                outcome.welcome_back_sent = 1;
            }

            if is_open_run && decision == BrbDecision::Ready {
                tx.execute(
                    "UPDATE brb_responses
                     SET decision = 'pending',
                         resume_note = NULL,
                         wait_reason = NULL,
                         reply_msg_id = NULL,
                         welcome_back_sent_at = NULL,
                         welcome_back_msg_id = NULL,
                         host_quit_during_run_at = NULL,
                         updated_at = ?1
                     WHERE run_id = ?2 AND conversation_id = ?3 AND membership_epoch = ?4",
                    params![now, run_id, conversation_id, epoch],
                )?;
                tx.execute(
                    "UPDATE brb_runs
                     SET roster_revision = roster_revision + 1, updated_at = ?1
                     WHERE run_id = ?2",
                    params![now, run_id],
                )?;
                insert_and_enqueue_brb_countdown_reminder_tx(
                    &tx,
                    &run_id,
                    &run_short_id,
                    &run_reason,
                    conversation_id,
                    epoch,
                    &member_name,
                    now,
                )?;
            } else if is_open_run {
                // Clear `host_quit_during_run_at` once a `whatever` member reconnects during the
                // open run so a later unrelated host quit after age-out is never swallowed (`R5-#2`).
                tx.execute(
                    "UPDATE brb_responses
                     SET host_quit_during_run_at = NULL, updated_at = ?1
                     WHERE run_id = ?2 AND conversation_id = ?3 AND membership_epoch = ?4",
                    params![now, run_id, conversation_id, epoch],
                )?;
            }

            outcome.cause = Some(cause);
            tx.execute(
                "UPDATE conversations
                 SET pending_restart_cause = NULL, pending_restart_detail = NULL,
                     last_restart_notified_boot_id = ?1, updated_at = ?2
                 WHERE conversation_id = ?3",
                params![current_boot_id, now, conversation_id],
            )?;
            clear_stale_brb_reconnect_markers_tx(&tx, conversation_id, epoch, now)?;
            tx.commit()?;
            return Ok(outcome);
        }

        // 2. Otherwise check if an unplanned restart notice is pending for this conversation!
        let unplanned: Option<(Option<String>, Option<String>, Option<String>)> = tx
            .query_row(
                "SELECT pending_restart_cause, pending_restart_detail, last_restart_notified_boot_id
                 FROM conversations WHERE conversation_id = ?1",
                [conversation_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        if let Some((Some(cause_str), detail, last_boot)) = unplanned {
            let cause = match cause_str.as_str() {
                "machine_reboot" => RestartCause::MachineReboot,
                "host_quit" => RestartCause::HostQuit,
                "session_replaced" => RestartCause::SessionReplaced,
                "service_restart" => RestartCause::ServiceRestart,
                _ => RestartCause::Uncertain,
            };
            // Service restarts NEVER emit notices (`SPEC.md` L81); duplicate machine_reboot notices
            // for the same boot_id are suppressed.
            let should_notify = cause != RestartCause::ServiceRestart
                && !(cause == RestartCause::MachineReboot
                    && last_boot.as_deref() == Some(current_boot_id));
            tx.execute(
                "UPDATE conversations
                 SET pending_restart_cause = NULL, pending_restart_detail = NULL,
                     last_restart_notified_boot_id = ?1, updated_at = ?2
                 WHERE conversation_id = ?3",
                params![current_boot_id, now, conversation_id],
            )?;
            if should_notify {
                let machine_id: String =
                    tx.query_row("SELECT value FROM meta WHERE key = 'machine_id'", [], |r| {
                        r.get(0)
                    })?;
                let msg_id = Uuid::now_v7().to_string();
                let short_id = allocate_short_id_tx(&tx, "message", &msg_id, now)?;
                let body = build_unplanned_restart_body(cause, detail.as_deref().unwrap_or(""));
                let body_sha = sha256_hex(body.as_bytes());
                let recip_json = serde_json::to_string(&[&member_name])?;
                tx.execute(
                    "INSERT INTO messages
                        (msg_id, short_id, origin_machine_id, sender_conv_id, sender_epoch, sender_name,
                         msg_type, reply_to_msg_id, causal_depth, body, body_sha256, created_at, expires_at,
                         brb_run_id, recipient_names_json)
                     VALUES (?1, ?2, ?3, NULL, NULL, 'operator', 5, NULL, 0, ?4, ?5, ?6, ?7, NULL, ?8)",
                    params![
                        msg_id,
                        short_id,
                        machine_id,
                        body,
                        body_sha,
                        now,
                        now.saturating_add(24 * 60 * 60),
                        recip_json
                    ],
                )?;
                let _ = enqueue_priority_delivery_tx(&tx, &msg_id, conversation_id, epoch, now)?;
                outcome.unplanned_notice_sent = 1;
                outcome.cause = Some(cause);
            }
        }

        // If this member had been marked `departed_mid_run` on a STILL-OPEN `brb` run after a
        // crash/host-quit, reset it back to `pending`, bump `roster_revision`, and send a fresh
        // countdown reminder now that it is live again (`R7-#3`).
        let _ =
            reask_departed_member_on_open_brb_tx(&tx, conversation_id, epoch, &member_name, now)?;
        // Clear any leftover per-run restart stamps and consume already-finished `whatever` rows
        // now that the member is live again (`R8-#1`, `R8-#2`).
        clear_stale_brb_reconnect_markers_tx(&tx, conversation_id, epoch, now)?;

        tx.commit()?;
        Ok(outcome)
    }

    /// Advances awake time on `post_boot_monitoring` `brb` runs and atomically finishes any run
    /// where all members have returned OR `monitor_window_secs` (default 10 awake minutes) has
    /// elapsed since OS boot (`M3-03`, `Codex #8`). Strictly at-most-once across daemon restarts!
    pub fn advance_post_boot_monitors(
        &self,
        awake_delta_secs: i64,
        monitor_window_secs: i64,
        now: i64,
    ) -> Result<Vec<PostBootOperatorSummary>, StoreError> {
        type MonitorMemberRow = (
            String,
            String,
            String,
            String,
            String,
            Option<i64>,
            Option<String>,
        );
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        if awake_delta_secs > 0 {
            tx.execute(
                "UPDATE brb_runs
                 SET post_boot_elapsed_awake_secs = post_boot_elapsed_awake_secs + ?1,
                     updated_at = ?2
                 WHERE status = 'post_boot_monitoring'",
                params![awake_delta_secs, now],
            )?;
        }

        let mut stmt = tx.prepare(
            "SELECT run_id, short_id, post_boot_elapsed_awake_secs
             FROM brb_runs
             WHERE status = 'post_boot_monitoring'
               AND operator_summary_sent_at IS NULL",
        )?;
        let runs: Vec<(String, String, i64)> = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<Result<Vec<_>, _>>()?;
        drop(stmt);

        let mut summaries = Vec::new();
        for (run_id, short_id, elapsed_awake) in runs {
            let mut mstmt = tx.prepare(
                "SELECT br.member_name, m.status, c.harness, c.native_id, COALESCE(c.resume_cmd, ''),
                        br.welcome_back_sent_at, c.pending_restart_cause
                 FROM brb_responses br
                 JOIN memberships m
                   ON m.conversation_id = br.conversation_id AND m.epoch = br.membership_epoch
                 JOIN conversations c ON c.conversation_id = br.conversation_id
                 WHERE br.run_id = ?1
                   AND m.status != 'left'
                 ORDER BY br.member_name ASC",
            )?;
            let rows: Vec<MonitorMemberRow> = mstmt
                .query_map([&run_id], |r| {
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
            drop(mstmt);

            let mut restored = Vec::new();
            let mut missing = Vec::new();
            for (name, mstatus, harness, native_id, saved_resume, wb_sent_at, pending_cause) in rows
            {
                // Count a previously welcomed member as restored ONLY if it has no pending
                // restart cause for the current reboot (`R5-#4` + `R6-#1`): a member who was
                // welcomed after an earlier host quit, was LIVE at the OS reboot (now offline
                // with `pending_restart_cause = 'machine_reboot'`), and hasn't returned yet is
                // genuinely MISSING!
                if mstatus == "active" || (wb_sent_at.is_some() && pending_cause.is_none()) {
                    restored.push(name);
                } else {
                    let resume_hint = if saved_resume.is_empty() {
                        format_safe_resume_cmd(&harness, &native_id)
                    } else {
                        saved_resume
                    };
                    missing.push((name, resume_hint));
                }
            }

            let all_returned = missing.is_empty();
            if all_returned || elapsed_awake >= monitor_window_secs {
                let updated = tx.execute(
                    "UPDATE brb_runs
                     SET status = 'finished', operator_summary_sent_at = ?1, updated_at = ?1
                     WHERE run_id = ?2 AND operator_summary_sent_at IS NULL",
                    params![now, run_id],
                )?;
                if updated == 1 {
                    summaries.push(PostBootOperatorSummary {
                        run_id,
                        short_id,
                        all_returned,
                        restored_members: restored,
                        missing_members: missing,
                    });
                }
            }
        }

        tx.commit()?;
        Ok(summaries)
    }

    /// Lists all currently active attachments alongside their recorded terminal host metadata.
    pub fn list_active_host_attachments(&self) -> Result<Vec<HostAttachmentRecord>, StoreError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT a.attachment_id, a.conversation_id, m.epoch, m.name,
                    c.harness, c.native_id, a.root_pid, a.root_pid_start_time,
                    a.host_kind, a.host_instance, a.host_surface,
                    a.endpoint_meta_json, a.os_window_meta_json, c.cwd, c.resume_cmd
             FROM attachments a
             JOIN conversations c ON c.conversation_id = a.conversation_id
             LEFT JOIN memberships m
               ON m.conversation_id = a.conversation_id AND m.status IN ('active', 'offline')
             WHERE a.active = 1
             ORDER BY a.updated_at DESC",
        )?;
        let rows = stmt
            .query_map([], |r| {
                let em_str: String = r.get(11)?;
                let ow_str: String = r.get(12)?;
                Ok(HostAttachmentRecord {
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
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Lists recently worker-detached host attachments (`active = 0`, `updated_at >= cutoff_ts`)
    /// awaiting host-level lifecycle confirmation so a delivery worker seeing a dead PID before
    /// `RestartEngine` never masks a `HostQuit` or `Uncertain` classification (`R7-#4`).
    pub fn list_recent_worker_detached_host_attachments(
        &self,
        cutoff_ts: i64,
    ) -> Result<Vec<HostAttachmentRecord>, StoreError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT a.attachment_id, a.conversation_id, m.epoch, m.name,
                    c.harness, c.native_id, a.root_pid, a.root_pid_start_time,
                    a.host_kind, a.host_instance, a.host_surface,
                    a.endpoint_meta_json, a.os_window_meta_json, c.cwd, c.resume_cmd
             FROM attachments a
             JOIN conversations c ON c.conversation_id = a.conversation_id
             JOIN memberships m
               ON m.conversation_id = a.conversation_id AND m.status = 'offline'
             WHERE a.active = 0
               AND a.updated_at >= ?1
               AND a.host_kind IN ('cmux2', 'rex', 'tmux')
               AND c.pending_restart_cause = 'session_replaced'
               AND COALESCE(c.pending_restart_detail, '') LIKE '%(detected by delivery worker)%'
               AND NOT EXISTS (
                   SELECT 1 FROM attachments a2
                   WHERE a2.conversation_id = a.conversation_id AND a2.active = 1
               )
             ORDER BY a.updated_at DESC",
        )?;
        let rows = stmt
            .query_map([cutoff_ts], |r| {
                let em_str: String = r.get(11)?;
                let ow_str: String = r.get(12)?;
                Ok(HostAttachmentRecord {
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
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Finalizes a worker-detached conversation's restart cause after `RestartEngine` completes
    /// host-level probing (`SessionReplaced` when host is alive, or `Uncertain` when host CLI is
    /// unreachable/timed out, `R7-#4`), clearing the provisional worker marker.
    pub fn finalize_worker_detached_cause(
        &self,
        conversation_id: &str,
        cause: RestartCause,
        detail: &str,
        now: i64,
    ) -> Result<bool, StoreError> {
        let conn = self.lock_conn()?;
        let updated = conn.execute(
            "UPDATE conversations
             SET pending_restart_cause = ?1, pending_restart_detail = ?2, updated_at = ?3
             WHERE conversation_id = ?4
               AND pending_restart_cause = 'session_replaced'
               AND COALESCE(pending_restart_detail, '') LIKE '%(detected by delivery worker)%'",
            params![cause.as_str(), detail, now, conversation_id],
        )?;
        Ok(updated == 1)
    }

    /// Looks up the latest host attachment record for a live/offline member by `@name` (for `focus`).
    pub fn get_member_host_attachment(
        &self,
        member_name: &str,
    ) -> Result<Option<HostAttachmentRecord>, StoreError> {
        let clean = member_name.trim().trim_start_matches('@');
        let conn = self.lock_conn()?;
        conn.query_row(
            "SELECT a.attachment_id, a.conversation_id, m.epoch, m.name,
                    c.harness, c.native_id, a.root_pid, a.root_pid_start_time,
                    a.host_kind, a.host_instance, a.host_surface,
                    a.endpoint_meta_json, a.os_window_meta_json, c.cwd, c.resume_cmd
             FROM memberships m
             JOIN conversations c ON c.conversation_id = m.conversation_id
             JOIN attachments a ON a.conversation_id = m.conversation_id
             WHERE m.name = ?1 AND m.status IN ('active', 'offline')
             ORDER BY a.active DESC, a.attachment_gen DESC
             LIMIT 1",
            [clean],
            |r| {
                let em_str: String = r.get(11)?;
                let ow_str: String = r.get(12)?;
                Ok(HostAttachmentRecord {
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

    /// Detaches a single attachment whose PID has died and moves its membership to `offline`.
    pub fn detach_dead_attachment(
        &self,
        attachment_id: &str,
        cause: RestartCause,
        detail: &str,
        now: i64,
    ) -> Result<Option<String>, StoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let conv_id: Option<String> = tx
            .query_row(
                "SELECT conversation_id FROM attachments WHERE attachment_id = ?1 AND active = 1",
                [attachment_id],
                |r| r.get(0),
            )
            .optional()?;
        let Some(conv_id) = conv_id else {
            return Ok(None);
        };

        tx.execute(
            "UPDATE attachments SET active = 0, state = 'detached', updated_at = ?1
             WHERE attachment_id = ?2",
            params![now, attachment_id],
        )?;
        let remaining: i64 = tx.query_row(
            "SELECT COUNT(*) FROM attachments WHERE conversation_id = ?1 AND active = 1",
            [&conv_id],
            |r| r.get(0),
        )?;
        if remaining == 0 {
            tx.execute(
                "UPDATE memberships SET status = 'offline'
                 WHERE conversation_id = ?1 AND status = 'active'",
                [&conv_id],
            )?;
            tx.execute(
                "UPDATE conversations
                 SET pending_restart_cause = COALESCE(pending_restart_cause, ?1),
                     pending_restart_detail = COALESCE(pending_restart_detail, ?2),
                     updated_at = ?3
                 WHERE conversation_id = ?4
                   AND EXISTS (
                       SELECT 1 FROM memberships m
                       WHERE m.conversation_id = conversations.conversation_id
                         AND m.status IN ('active', 'offline')
                   )",
                params![cause.as_str(), detail, now, conv_id],
            )?;
            bump_daemon_alive_tx(&tx, now)?;
            if let Some(ep) = tx
                .query_row(
                    "SELECT epoch FROM memberships
                     WHERE conversation_id = ?1 AND status = 'offline'
                     ORDER BY epoch DESC LIMIT 1",
                    [&conv_id],
                    |r| r.get::<_, i64>(0),
                )
                .optional()?
            {
                let _ = mark_brb_departed_on_leave_tx(&tx, &conv_id, ep, now)?;
                // Stamp `host_quit_during_run_at` on non-finished runs for ALL same-boot restart
                // causes (`session_replaced`, `uncertain`, `host_quit`) so finished runs ONLY match
                // members who actually died during the run, never hours later (`R7-#1`).
                tx.execute(
                    "UPDATE brb_responses
                     SET host_quit_during_run_at = COALESCE(host_quit_during_run_at, ?1),
                         updated_at = ?1
                     WHERE conversation_id = ?2
                       AND membership_epoch = ?3
                       AND run_id IN (
                           SELECT run_id FROM brb_runs
                           WHERE status IN (
                               'active', 'awaiting_operator', 'launching_then',
                               'completed', 'then_launched', 'then_uncertain',
                               'post_boot_monitoring'
                           )
                       )",
                    params![now, conv_id, ep],
                )?;
            }
        }
        tx.commit()?;
        Ok(Some(conv_id))
    }

    /// Reads an active attachment's current host surface tuple and monotonic `location_rev` (`H7`).
    #[allow(clippy::type_complexity)]
    pub fn get_attachment_surface_and_rev(
        &self,
        attachment_id: &str,
    ) -> Result<Option<(String, Option<String>, Option<String>, i64)>, StoreError> {
        let conn = self.lock_conn()?;
        conn.query_row(
            "SELECT host_kind, host_instance, host_surface, location_rev
             FROM attachments WHERE attachment_id = ?1 AND active = 1",
            [attachment_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
        .map_err(StoreError::from)
    }

    /// Updates an active attachment's host surface and OS window metadata after asynchronous
    /// daemon-side host enrichment (keeps `SessionStart` hooks strictly subprocess-free and well
    /// under the 150 ms budget!). When `expected_location_rev` is supplied, atomically rejects
    /// stale out-of-order enrichment tasks and bumps `location_rev` on commit (`H7`).
    #[allow(clippy::too_many_arguments)]
    pub fn update_attachment_host_surface(
        &self,
        attachment_id: &str,
        host_kind: &str,
        host_instance: &str,
        host_surface: &str,
        os_window_meta: &serde_json::Value,
        extra_endpoint_fields: &serde_json::Map<String, serde_json::Value>,
        expected_location_rev: Option<i64>,
        now: i64,
    ) -> Result<bool, StoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing: Option<(String, i64)> = tx
            .query_row(
                "SELECT endpoint_meta_json, location_rev
                 FROM attachments WHERE attachment_id = ?1 AND active = 1",
                [attachment_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((meta_str, cur_rev)) = existing else {
            return Ok(false);
        };
        if let Some(exp_rev) = expected_location_rev
            && cur_rev != exp_rev
        {
            return Ok(false);
        }
        let mut merged: serde_json::Value =
            serde_json::from_str(&meta_str).unwrap_or_else(|_| serde_json::json!({}));
        if let Some(dst) = merged.as_object_mut() {
            for (k, v) in extra_endpoint_fields {
                if !v.is_null() {
                    dst.insert(k.clone(), v.clone());
                }
            }
        }
        let new_meta_str = serde_json::to_string(&merged)?;
        let ow_str = serde_json::to_string(os_window_meta)?;
        let updated = tx.execute(
            "UPDATE attachments
             SET host_kind = ?1,
                 host_instance = ?2,
                 host_surface = ?3,
                 os_window_meta_json = ?4,
                 endpoint_meta_json = ?5,
                 location_rev = location_rev + 1,
                 updated_at = ?6
             WHERE attachment_id = ?7 AND active = 1 AND location_rev = ?8",
            params![
                host_kind,
                host_instance,
                host_surface,
                ow_str,
                new_meta_str,
                now,
                attachment_id,
                cur_rev
            ],
        )?;
        tx.commit()?;
        Ok(updated == 1)
    }
}
