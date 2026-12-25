//! Milestone `M4.5a` storage operations (`ADR-0012`, SQLite schema `V5`):
//! - Hierarchical acyclic `@group` definitions & composite-FK `group_members`
//! - Typed [`SenderPrincipal`] recipient resolution, broadcast classification & rate limiting
//! - Durable `operator_mailbox` for replies to operator-origin messages
//! - Hardened `ConfirmDecision` / `RevokeConfirmation` / `GetConfirmationDetail` state machine
//! - Durable alert dismissal (`alerts.dismissed_at`) & `companion_trust` persistence
//! - Atomic single-transaction `RecordExternalIntent` confirmation consumption

use std::collections::{BTreeSet, HashSet};

use callyard_protocol::{
    ConfirmationDecisionKind, ConfirmationDetailView, ConfirmationSummaryView, GroupSummary,
    OperatorMailboxEntryView, PendingConfirmationPrompt, RecipientPreviewView, RecipientTarget,
    ResolvedRecipientSummary, sanitize_inline_text, sha256_hex, validate_group_name,
};
use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};
use uuid::Uuid;

use crate::error::StoreError;
use crate::store::{CONFIRMATION_DENY_COOLDOWN_SECS, RateLimitPolicy, Store, random_short_code};

/// Maximum nesting depth allowed for hierarchical groups (`ADR-0012` §7).
pub const MAX_GROUP_NESTING_DEPTH: usize = 8;

/// Maximum serialized byte budget for the full `WatchSnapshot` payload (`I8`, safely under 1 MiB).
pub const MAX_WATCH_SNAPSHOT_TOTAL_BYTES: usize = 768 * 1024;

/// Maximum serialized byte budget for `WatchSnapshot.groups`.
pub const MAX_WATCH_GROUPS_BYTES: usize = 96 * 1024;

/// Maximum serialized byte budget for `WatchSnapshot.pending_confirmations`.
pub const MAX_WATCH_CONFIRMATIONS_BYTES: usize = 96 * 1024;

/// Maximum serialized byte budget for `WatchSnapshot.operator_mailbox`.
pub const MAX_WATCH_MAILBOX_BYTES: usize = 96 * 1024;

/// Maximum unread/active entries stored in `operator_mailbox` globally (`B6`).
pub const MAX_OPERATOR_MAILBOX_UNREAD: usize = 500;

/// Maximum unread entries in `operator_mailbox` allowed from any single sender (`M7`, `ADR-0012` §6.4).
pub const MAX_OPERATOR_MAILBOX_UNREAD_PER_SENDER: usize = 50;

/// Sliding window and per-sender cap for `operator_mailbox` replies (`M7`, `ADR-0012` §6.4).
pub const OPERATOR_MAILBOX_RATE_WINDOW_SECS: i64 = 60;
pub const MAX_OPERATOR_MAILBOX_PER_SENDER_WINDOW: usize = 20;

/// Maximum sanitized character length for a group's description (`L3`).
pub const MAX_GROUP_DESCRIPTION_CHARS: usize = 512;

fn sanitize_group_description(raw: &str) -> Result<String, StoreError> {
    let clean = sanitize_inline_text(raw);
    if clean.chars().count() > MAX_GROUP_DESCRIPTION_CHARS {
        return Err(StoreError::InvalidState(format!(
            "group description exceeds {MAX_GROUP_DESCRIPTION_CHARS} characters"
        )));
    }
    Ok(clean)
}

/// Classifies a final deduplicated recipient set as broadcast whenever `@all` was used or
/// any group expansion reached `>= 2` recipients covering all eligible yard members (`M8`, `I6`).
pub(crate) fn is_final_set_broadcast_tx(
    tx: &Transaction<'_>,
    sender: &SenderPrincipal,
    recipients: &[(String, i64, String)],
    saw_all: bool,
    expanded_group: bool,
) -> Result<bool, StoreError> {
    if saw_all {
        return Ok(true);
    }
    if !expanded_group || recipients.len() < 2 {
        return Ok(false);
    }
    let total_eligible_in_yard: usize = match sender {
        SenderPrincipal::Member {
            conversation_id,
            epoch,
            ..
        } => usize::try_from(tx.query_row(
            "SELECT COUNT(*) FROM memberships
             WHERE status IN ('active', 'offline')
               AND NOT (conversation_id = ?1 AND epoch = ?2)",
            params![conversation_id, epoch],
            |r| r.get::<_, i64>(0),
        )?)
        .unwrap_or(0),
        SenderPrincipal::Operator => usize::try_from(tx.query_row(
            "SELECT COUNT(*) FROM memberships WHERE status IN ('active', 'offline')",
            [],
            |r| r.get::<_, i64>(0),
        )?)
        .unwrap_or(0),
    };
    Ok(recipients.len() >= total_eligible_in_yard)
}

/// Typed sender identity eliminating SQLite `NULL` comparison bugs in recipient resolution
/// and rate-limit accounting (`ADR-0012` §6, `B6`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SenderPrincipal {
    Member {
        conversation_id: String,
        epoch: i64,
        name: String,
    },
    Operator,
}

impl SenderPrincipal {
    pub fn sender_conv_id(&self) -> Option<&str> {
        match self {
            Self::Member {
                conversation_id, ..
            } => Some(conversation_id.as_str()),
            Self::Operator => None,
        }
    }

    pub const fn sender_epoch(&self) -> Option<i64> {
        match self {
            Self::Member { epoch, .. } => Some(*epoch),
            Self::Operator => None,
        }
    }

    pub fn sender_name(&self) -> &str {
        match self {
            Self::Member { name, .. } => name.as_str(),
            Self::Operator => "callyard operator",
        }
    }
}

/// Complete post-resolution target set returned by [`resolve_recipients_with_groups_tx`] (`I6`/`I7`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedRecipientsResult {
    /// Deduplicated `(conversation_id, epoch, name, status)` in canonical deterministic order.
    pub recipients: Vec<(String, i64, String, String)>,
    pub active_count: usize,
    pub offline_count: usize,
    pub is_broadcast: bool,
    pub recipient_digest: String,
    pub target_expr: String,
    pub matched_group_names: Vec<String>,
}

impl ResolvedRecipientsResult {
    pub fn to_preview_view(&self, raw_recipients: &[String]) -> RecipientPreviewView {
        RecipientPreviewView {
            recipients: raw_recipients.to_vec(),
            active_count: self.active_count,
            offline_count: self.offline_count,
            total_count: self.recipients.len(),
            is_broadcast: self.is_broadcast,
            recipient_digest: self.recipient_digest.clone(),
            resolved: self
                .recipients
                .iter()
                .map(|(cid, epoch, name, status)| ResolvedRecipientSummary {
                    conversation_id: cid.clone(),
                    membership_epoch: *epoch,
                    name: name.clone(),
                    status: status.clone(),
                })
                .collect(),
        }
    }

    pub fn delivery_tuples(&self) -> Vec<(String, i64, String)> {
        self.recipients
            .iter()
            .map(|(cid, epoch, name, _)| (cid.clone(), *epoch, name.clone()))
            .collect()
    }
}

/// Computes a deterministic SHA-256 digest over the sorted `(conversation_id, epoch)` target set (`I7`).
pub fn compute_recipient_digest(recipients: &[(String, i64, String, String)]) -> String {
    let mut keys: Vec<String> = recipients
        .iter()
        .map(|(cid, epoch, _, _)| format!("{cid}:{epoch}"))
        .collect();
    keys.sort();
    keys.dedup();
    sha256_hex(keys.join("\n").as_bytes())
}

/// Collects `root_group_id` and all descendant group IDs in SQLite (defensively bounded by
/// `MAX_GROUP_NESTING_DEPTH`).
fn collect_descendant_group_ids_tx(
    tx: &Transaction<'_>,
    root_group_id: &str,
) -> Result<Vec<String>, StoreError> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut ordered: Vec<String> = Vec::new();
    let mut frontier: Vec<String> = vec![root_group_id.to_string()];
    let mut depth = 0usize;

    while !frontier.is_empty() && depth <= MAX_GROUP_NESTING_DEPTH + 1 {
        let mut next = Vec::new();
        for gid in frontier {
            if !seen.insert(gid.clone()) {
                continue;
            }
            ordered.push(gid.clone());
            let mut stmt = tx.prepare(
                "SELECT group_id FROM groups WHERE parent_group_id = ?1 ORDER BY display_order ASC, name ASC",
            )?;
            let children: Vec<String> = stmt
                .query_map([&gid], |r| r.get(0))?
                .collect::<Result<Vec<_>, _>>()?;
            next.extend(children);
        }
        frontier = next;
        depth += 1;
    }
    Ok(ordered)
}

/// Resolves `@all`, `@member`, and hierarchical `@group` targets inside an active SQLite
/// transaction for either a member or operator [`SenderPrincipal`] (`ADR-0012` §§6–7, `B6`/`I6`/`I7`).
///
/// Post-resolution broadcast classification:
/// - `is_broadcast = true` if `@all` is present, OR if any `@group` target was expanded and the
///   final deduplicated recipient set has `>= 2` recipients covering every eligible yard member.
#[allow(clippy::too_many_lines)]
pub fn resolve_recipients_with_groups_tx(
    tx: &Transaction<'_>,
    sender: &SenderPrincipal,
    targets: &[RecipientTarget],
    allow_empty_for_preview: bool,
) -> Result<ResolvedRecipientsResult, StoreError> {
    let mut resolved: Vec<(String, i64, String, String)> = Vec::new();
    let mut saw_all = false;
    let mut matched_group_names: Vec<String> = Vec::new();
    let mut expr_tokens: Vec<String> = Vec::new();

    let is_sender = |cid: &str, epoch: i64| -> bool {
        match sender {
            SenderPrincipal::Member {
                conversation_id,
                epoch: se,
                ..
            } => conversation_id == cid && *se == epoch,
            SenderPrincipal::Operator => false,
        }
    };

    for target in targets {
        match target {
            RecipientTarget::All => {
                saw_all = true;
                expr_tokens.push("@all".to_string());
                let rows: Vec<(String, i64, String, String)> = match sender {
                    SenderPrincipal::Member {
                        conversation_id,
                        epoch,
                        ..
                    } => {
                        let mut stmt = tx.prepare(
                            "SELECT conversation_id, epoch, name, status
                             FROM memberships
                             WHERE status IN ('active', 'offline')
                               AND NOT (conversation_id = ?1 AND epoch = ?2)
                             ORDER BY name ASC",
                        )?;
                        stmt.query_map(params![conversation_id, epoch], |r| {
                            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                        })?
                        .collect::<Result<Vec<_>, _>>()?
                    }
                    SenderPrincipal::Operator => {
                        let mut stmt = tx.prepare(
                            "SELECT conversation_id, epoch, name, status
                             FROM memberships
                             WHERE status IN ('active', 'offline')
                             ORDER BY name ASC",
                        )?;
                        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
                            .collect::<Result<Vec<_>, _>>()?
                    }
                };
                for row in rows {
                    if !resolved.iter().any(|r| r.0 == row.0 && r.1 == row.1) {
                        resolved.push(row);
                    }
                }
            }
            RecipientTarget::Member { name, machine } => {
                if machine.is_some() {
                    // Explicit local-only group error per `ADR-0012` §7 / Refinement #11!
                    let is_local_group: bool = tx.query_row(
                        "SELECT EXISTS(SELECT 1 FROM groups WHERE name = ?1)",
                        [name],
                        |r| r.get(0),
                    )?;
                    if is_local_group {
                        return Err(StoreError::InvalidState(format!(
                            "groups are strictly local-only; federated group target `@{name}@{}` is not allowed",
                            machine.as_deref().unwrap_or("")
                        )));
                    }
                    return Err(StoreError::InvalidState(
                        "remote federated recipients (`@name@machine`) arrive in Milestone M7b"
                            .to_string(),
                    ));
                }
                expr_tokens.push(format!("@{name}"));

                // Unified `@target` namespace: check live member first, then hierarchical group.
                let member_row: Option<(String, i64, String, String)> = tx
                    .query_row(
                        "SELECT conversation_id, epoch, name, status
                         FROM memberships
                         WHERE name = ?1 AND status IN ('active', 'offline')
                         ORDER BY epoch DESC LIMIT 1",
                        [name],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                    )
                    .optional()?;
                if let Some(mem) = member_row {
                    if is_sender(&mem.0, mem.1) {
                        return Err(StoreError::InvalidState(
                            "cannot send peer mail to yourself".to_string(),
                        ));
                    }
                    if !resolved.iter().any(|r| r.0 == mem.0 && r.1 == mem.1) {
                        resolved.push(mem);
                    }
                    continue;
                }

                let group_id: Option<String> = tx
                    .query_row("SELECT group_id FROM groups WHERE name = ?1", [name], |r| {
                        r.get(0)
                    })
                    .optional()?;
                let Some(gid) = group_id else {
                    return Err(StoreError::NotFound(format!(
                        "recipient or group `@{name}` not found in yard"
                    )));
                };
                if !matched_group_names.iter().any(|g| g == name) {
                    matched_group_names.push(name.clone());
                }

                let all_gids = collect_descendant_group_ids_tx(tx, &gid)?;
                for sub_gid in all_gids {
                    let mut stmt = tx.prepare(
                        "SELECT m.conversation_id, m.epoch, m.name, m.status
                         FROM group_members gm
                         JOIN memberships m
                           ON m.conversation_id = gm.conversation_id AND m.epoch = gm.membership_epoch
                         WHERE gm.group_id = ?1
                           AND m.status IN ('active', 'offline')
                         ORDER BY gm.display_order ASC, m.name ASC",
                    )?;
                    let rows: Vec<(String, i64, String, String)> = stmt
                        .query_map([&sub_gid], |r| {
                            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                        })?
                        .collect::<Result<Vec<_>, _>>()?;
                    for row in rows {
                        if is_sender(&row.0, row.1) {
                            continue;
                        }
                        if !resolved.iter().any(|r| r.0 == row.0 && r.1 == row.1) {
                            resolved.push(row);
                        }
                    }
                }
            }
        }
    }

    if resolved.is_empty() && !allow_empty_for_preview {
        return Err(StoreError::NotFound(
            "no live or offline recipients matched target".to_string(),
        ));
    }

    // Count total eligible recipients in the yard (excluding sender) for post-resolution
    // broadcast classification (`I6`).
    let total_eligible_in_yard: usize = match sender {
        SenderPrincipal::Member {
            conversation_id,
            epoch,
            ..
        } => usize::try_from(tx.query_row(
            "SELECT COUNT(*) FROM memberships
             WHERE status IN ('active', 'offline')
               AND NOT (conversation_id = ?1 AND epoch = ?2)",
            params![conversation_id, epoch],
            |r| r.get::<_, i64>(0),
        )?)
        .unwrap_or(0),
        SenderPrincipal::Operator => usize::try_from(tx.query_row(
            "SELECT COUNT(*) FROM memberships WHERE status IN ('active', 'offline')",
            [],
            |r| r.get::<_, i64>(0),
        )?)
        .unwrap_or(0),
    };

    let is_broadcast = saw_all
        || (!matched_group_names.is_empty()
            && resolved.len() >= 2
            && resolved.len() >= total_eligible_in_yard);

    let active_count = resolved.iter().filter(|r| r.3 == "active").count();
    let offline_count = resolved.iter().filter(|r| r.3 == "offline").count();
    let recipient_digest = compute_recipient_digest(&resolved);

    Ok(ResolvedRecipientsResult {
        recipients: resolved,
        active_count,
        offline_count,
        is_broadcast,
        recipient_digest,
        target_expr: expr_tokens.join(" "),
        matched_group_names,
    })
}

/// Enforces causal-depth, fan-out, broadcast, per-pair burst, and recipient queue-depth limits
/// for either a member or operator [`SenderPrincipal`] without SQLite `NULL` comparison traps (`B6`).
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub fn check_rate_limits_for_principal_tx(
    tx: &Transaction<'_>,
    sender: &SenderPrincipal,
    recipients: &[(String, i64, String)],
    is_broadcast: bool,
    causal_depth: i64,
    limits: RateLimitPolicy,
    now: i64,
) -> Result<(), StoreError> {
    if causal_depth > limits.max_causal_depth {
        return Err(StoreError::CausalDepthExceeded {
            depth: causal_depth,
            max_depth: limits.max_causal_depth,
        });
    }
    if recipients.len() > limits.max_recipients_per_msg {
        return Err(StoreError::RateLimited(format!(
            "recipient fan-out {} exceeds limit {}",
            recipients.len(),
            limits.max_recipients_per_msg
        )));
    }

    if is_broadcast {
        let since = now.saturating_sub(limits.broadcast_window_secs);
        let recent_broadcasts = match sender {
            SenderPrincipal::Member {
                conversation_id,
                epoch,
                ..
            } => usize::try_from(tx.query_row(
                "SELECT COUNT(*) FROM messages
                 WHERE sender_conv_id = ?1 AND sender_epoch = ?2
                   AND created_at >= ?3
                   AND msg_type IN (1, 2, 3)
                   AND is_broadcast = 1",
                params![conversation_id, epoch, since],
                |r| r.get::<_, i64>(0),
            )?)
            .unwrap_or(0),
            SenderPrincipal::Operator => usize::try_from(tx.query_row(
                "SELECT COUNT(*) FROM messages
                 WHERE sender_conv_id IS NULL
                   AND sender_name = 'callyard operator'
                   AND created_at >= ?1
                   AND msg_type IN (1, 2, 3)
                   AND is_broadcast = 1",
                params![since],
                |r| r.get::<_, i64>(0),
            )?)
            .unwrap_or(0),
        };
        if recent_broadcasts >= limits.broadcast_max_messages {
            return Err(StoreError::RateLimited(format!(
                "broadcast rate limit exceeded (max {} per {}s)",
                limits.broadcast_max_messages, limits.broadcast_window_secs
            )));
        }
    }

    let pair_since = now.saturating_sub(limits.pair_window_secs);
    for (rcid, repoch, rname) in recipients {
        let pair_count = match sender {
            SenderPrincipal::Member {
                conversation_id,
                epoch,
                ..
            } => usize::try_from(tx.query_row(
                "SELECT COUNT(*)
                 FROM deliveries d
                 JOIN messages m ON m.msg_id = d.msg_id
                 WHERE m.sender_conv_id = ?1 AND m.sender_epoch = ?2
                   AND d.recipient_conv_id = ?3 AND d.recipient_epoch = ?4
                   AND m.created_at >= ?5",
                params![conversation_id, epoch, rcid, repoch, pair_since],
                |r| r.get::<_, i64>(0),
            )?)
            .unwrap_or(0),
            SenderPrincipal::Operator => usize::try_from(tx.query_row(
                "SELECT COUNT(*)
                 FROM deliveries d
                 JOIN messages m ON m.msg_id = d.msg_id
                 WHERE m.sender_conv_id IS NULL
                   AND m.sender_name = 'callyard operator'
                   AND d.recipient_conv_id = ?1 AND d.recipient_epoch = ?2
                   AND m.created_at >= ?3",
                params![rcid, repoch, pair_since],
                |r| r.get::<_, i64>(0),
            )?)
            .unwrap_or(0),
        };
        if pair_count >= limits.pair_max_messages {
            return Err(StoreError::RateLimited(format!(
                "pair burst budget exceeded for `@{rname}` (max {} per {}s)",
                limits.pair_max_messages, limits.pair_window_secs
            )));
        }

        let pending_count = usize::try_from(tx.query_row(
            "SELECT COUNT(*) FROM deliveries
             WHERE recipient_conv_id = ?1 AND recipient_epoch = ?2
               AND status IN ('stored', 'claimed', 'attempting', 'failed_retryable')
               AND inbox_fetched_at IS NULL",
            params![rcid, repoch],
            |r| r.get::<_, i64>(0),
        )?)
        .unwrap_or(0);
        if pending_count >= limits.max_pending_per_recipient {
            return Err(StoreError::RateLimited(format!(
                "recipient `@{rname}` pending queue limit reached ({})",
                limits.max_pending_per_recipient
            )));
        }
    }
    Ok(())
}

/// Checks whether a candidate group or member name collides with any existing group (`ADR-0012` §7).
pub(crate) fn group_name_exists_tx(tx: &Transaction<'_>, name: &str) -> Result<bool, StoreError> {
    let exists: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM groups WHERE name = ?1)",
        [name],
        |r| r.get(0),
    )?;
    Ok(exists)
}

fn verify_parent_acyclic_and_depth_tx(
    tx: &Transaction<'_>,
    group_id: Option<&str>,
    parent_group_id: Option<&str>,
) -> Result<(), StoreError> {
    let Some(mut cur) = parent_group_id.map(ToString::to_string) else {
        return Ok(());
    };
    let mut depth = 1usize;
    let mut visited = HashSet::new();
    loop {
        if group_id == Some(cur.as_str()) {
            return Err(StoreError::InvalidState(
                "group nesting cycle detected".to_string(),
            ));
        }
        if !visited.insert(cur.clone()) {
            return Err(StoreError::InvalidState(
                "existing group hierarchy cycle detected".to_string(),
            ));
        }
        if depth >= MAX_GROUP_NESTING_DEPTH {
            return Err(StoreError::InvalidState(format!(
                "group nesting depth exceeds maximum of {MAX_GROUP_NESTING_DEPTH}"
            )));
        }
        let next: Option<Option<String>> = tx
            .query_row(
                "SELECT parent_group_id FROM groups WHERE group_id = ?1",
                [&cur],
                |r| r.get(0),
            )
            .optional()?;
        let Some(parent_opt) = next else {
            return Err(StoreError::NotFound(format!(
                "parent group `{cur}` not found"
            )));
        };
        let Some(next_id) = parent_opt else {
            break;
        };
        cur = next_id;
        depth += 1;
    }

    // If moving an existing subtree under `parent_group_id`, ensure total depth <= MAX_GROUP_NESTING_DEPTH.
    if let Some(gid) = group_id {
        let subtree_depth = max_subtree_depth_tx(tx, gid)?;
        if depth + subtree_depth > MAX_GROUP_NESTING_DEPTH {
            return Err(StoreError::InvalidState(format!(
                "reparenting would exceed max group nesting depth {MAX_GROUP_NESTING_DEPTH}"
            )));
        }
    }
    Ok(())
}

fn max_subtree_depth_tx(tx: &Transaction<'_>, root_id: &str) -> Result<usize, StoreError> {
    let mut max_d = 1usize;
    let mut frontier = vec![(root_id.to_string(), 1usize)];
    let mut visited = HashSet::new();
    while let Some((gid, d)) = frontier.pop() {
        if !visited.insert(gid.clone()) {
            continue;
        }
        if d > max_d {
            max_d = d;
        }
        let mut stmt = tx.prepare("SELECT group_id FROM groups WHERE parent_group_id = ?1")?;
        let children: Vec<String> = stmt
            .query_map([&gid], |r| r.get(0))?
            .collect::<Result<Vec<_>, _>>()?;
        for c in children {
            frontier.push((c, d + 1));
        }
    }
    Ok(max_d)
}

fn load_group_summary_tx(tx: &Transaction<'_>, group_id: &str) -> Result<GroupSummary, StoreError> {
    let (name, parent_group_id, display_order, revision, description): (
        String,
        Option<String>,
        i64,
        i64,
        String,
    ) = tx
        .query_row(
            "SELECT name, parent_group_id, display_order, revision, description
             FROM groups WHERE group_id = ?1",
            [group_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()?
        .ok_or_else(|| StoreError::NotFound(format!("group `{group_id}` not found")))?;

    let mut stmt = tx.prepare(
        "SELECT gm.conversation_id
         FROM group_members gm
         JOIN memberships m
           ON m.conversation_id = gm.conversation_id AND m.epoch = gm.membership_epoch
         WHERE gm.group_id = ?1 AND m.status IN ('active', 'offline')
         ORDER BY gm.display_order ASC, m.name ASC",
    )?;
    let member_conv_ids: Vec<String> = stmt
        .query_map([group_id], |r| r.get(0))?
        .collect::<Result<Vec<_>, _>>()?;

    Ok(GroupSummary {
        group_id: group_id.to_string(),
        name,
        parent_group_id,
        display_order,
        revision,
        description,
        member_conv_ids,
    })
}

impl Store {
    /// Creates a new hierarchical group inside an existing `Immediate` transaction (`M4.5a-02`).
    pub fn create_group_tx(
        tx: &Transaction<'_>,
        name: &str,
        parent_group_id: Option<&str>,
        description: &str,
        now: i64,
    ) -> Result<GroupSummary, StoreError> {
        let valid_name =
            validate_group_name(name).map_err(|err| StoreError::InvalidState(err.to_string()))?;
        let clean_description = sanitize_group_description(description)?;

        // Enforce unified `@target` namespace across both `memberships` and `groups` (`ADR-0012` §7).
        let member_conflict: bool = tx.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM memberships
                WHERE name = ?1 AND status IN ('active', 'offline')
            )",
            [&valid_name],
            |r| r.get(0),
        )?;
        if member_conflict || group_name_exists_tx(tx, &valid_name)? {
            return Err(StoreError::NameConflict { name: valid_name });
        }

        verify_parent_acyclic_and_depth_tx(tx, None, parent_group_id)?;

        let next_order: i64 = tx.query_row(
            "SELECT COALESCE(MAX(display_order), -1) + 1 FROM groups
             WHERE (?1 IS NULL AND parent_group_id IS NULL) OR parent_group_id = ?1",
            [parent_group_id],
            |r| r.get(0),
        )?;
        let group_id = format!("grp-{}", Uuid::now_v7());
        tx.execute(
            "INSERT INTO groups
                (group_id, name, parent_group_id, display_order, revision, description, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, 1, ?5, ?6, ?6)",
            params![group_id, valid_name, parent_group_id, next_order, clean_description, now],
        )?;
        let summary = load_group_summary_tx(tx, &group_id)?;
        Self::append_event_log_tx(
            tx,
            "group_changed",
            &serde_json::json!({
                "action": "created",
                "group_id": summary.group_id,
                "name": summary.name,
                "parent_group_id": summary.parent_group_id,
                "revision": summary.revision,
            }),
            now,
        )?;
        Ok(summary)
    }

    /// Updates a group's name, parent, or description guarded by `expected_revision` (`I7`).
    #[allow(clippy::option_option)]
    pub fn update_group_tx(
        tx: &Transaction<'_>,
        group_id: &str,
        new_name: Option<&str>,
        new_parent: Option<Option<&str>>,
        new_description: Option<&str>,
        expected_revision: i64,
        now: i64,
    ) -> Result<GroupSummary, StoreError> {
        let (cur_name, cur_parent, cur_rev, cur_desc): (String, Option<String>, i64, String) = tx
            .query_row(
                "SELECT name, parent_group_id, revision, description FROM groups WHERE group_id = ?1",
                [group_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?
            .ok_or_else(|| StoreError::NotFound(format!("group `{group_id}` not found")))?;
        if cur_rev != expected_revision {
            return Err(StoreError::InvalidState(format!(
                "stale group revision for `{cur_name}`: expected {expected_revision}, current {cur_rev}"
            )));
        }

        let resolved_name = if let Some(n) = new_name {
            let valid =
                validate_group_name(n).map_err(|err| StoreError::InvalidState(err.to_string()))?;
            if valid != cur_name {
                let member_conflict: bool = tx.query_row(
                    "SELECT EXISTS(
                        SELECT 1 FROM memberships
                        WHERE name = ?1 AND status IN ('active', 'offline')
                    )",
                    [&valid],
                    |r| r.get(0),
                )?;
                if member_conflict || group_name_exists_tx(tx, &valid)? {
                    return Err(StoreError::NameConflict { name: valid });
                }
            }
            valid
        } else {
            cur_name
        };

        let resolved_parent = match new_parent {
            Some(p) => {
                verify_parent_acyclic_and_depth_tx(tx, Some(group_id), p)?;
                p.map(ToString::to_string)
            }
            None => cur_parent,
        };
        let resolved_desc = match new_description {
            Some(d) => sanitize_group_description(d)?,
            None => cur_desc,
        };

        tx.execute(
            "UPDATE groups
             SET name = ?1, parent_group_id = ?2, description = ?3,
                 revision = revision + 1, updated_at = ?4
             WHERE group_id = ?5 AND revision = ?6",
            params![
                resolved_name,
                resolved_parent,
                resolved_desc,
                now,
                group_id,
                expected_revision
            ],
        )?;
        let summary = load_group_summary_tx(tx, group_id)?;
        Self::append_event_log_tx(
            tx,
            "group_changed",
            &serde_json::json!({
                "action": "updated",
                "group_id": summary.group_id,
                "name": summary.name,
                "parent_group_id": summary.parent_group_id,
                "revision": summary.revision,
            }),
            now,
        )?;
        Ok(summary)
    }

    /// Deletes a group, transactionally reparenting child groups AND moving/removing direct
    /// `group_members` to `parent_group_id` BEFORE deleting the parent row (`B6`/`B7`).
    pub fn delete_group_tx(
        tx: &Transaction<'_>,
        group_id: &str,
        expected_revision: i64,
        now: i64,
    ) -> Result<(usize, usize), StoreError> {
        let (name, parent_group_id, cur_rev): (String, Option<String>, i64) = tx
            .query_row(
                "SELECT name, parent_group_id, revision FROM groups WHERE group_id = ?1",
                [group_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?
            .ok_or_else(|| StoreError::NotFound(format!("group `{group_id}` not found")))?;
        if cur_rev != expected_revision {
            return Err(StoreError::InvalidState(format!(
                "stale group revision for `{name}`: expected {expected_revision}, current {cur_rev}"
            )));
        }

        // 1. Reparent child groups to `parent_group_id` (or top-level NULL).
        let reparented_groups = tx.execute(
            "UPDATE groups
             SET parent_group_id = ?1, revision = revision + 1, updated_at = ?2
             WHERE parent_group_id = ?3",
            params![parent_group_id, now, group_id],
        )?;

        // 2. Move direct members to `parent_group_id` if nested, or return them to ungrouped if top-level!
        let reparented_members = if let Some(ref pid) = parent_group_id {
            let moved = tx.execute(
                "UPDATE group_members SET group_id = ?1 WHERE group_id = ?2",
                params![pid, group_id],
            )?;
            tx.execute(
                "UPDATE groups SET revision = revision + 1, updated_at = ?1 WHERE group_id = ?2",
                params![now, pid],
            )?;
            moved
        } else {
            tx.execute("DELETE FROM group_members WHERE group_id = ?1", [group_id])?
        };

        // 3. Delete the now child-free parent group row cleanly under `PRAGMA foreign_keys = ON`.
        tx.execute("DELETE FROM groups WHERE group_id = ?1", [group_id])?;

        Self::append_event_log_tx(
            tx,
            "group_changed",
            &serde_json::json!({
                "action": "deleted",
                "group_id": group_id,
                "name": name,
                "parent_group_id": parent_group_id,
                "reparented_groups": reparented_groups,
                "reparented_members": reparented_members,
            }),
            now,
        )?;
        Ok((reparented_groups, reparented_members))
    }

    /// Replaces the direct members of `group_id` (enforcing single-group membership via
    /// `PRIMARY KEY (conversation_id, membership_epoch)` by moving any assigned member cleanly).
    /// When `expected_members` or `expected_source_group_revisions` are supplied, validates each
    /// moved member's live epoch, current owning group, and affected source group revisions
    /// transactionally before mutating (`M3`).
    #[allow(clippy::too_many_lines)]
    pub fn set_group_members_tx(
        tx: &Transaction<'_>,
        group_id: &str,
        conversation_ids: &[String],
        expected_revision: i64,
        expected_members: &[callyard_protocol::ExpectedMemberMove],
        expected_source_group_revisions: &[(String, i64)],
        now: i64,
    ) -> Result<GroupSummary, StoreError> {
        let (name, cur_rev): (String, i64) = tx
            .query_row(
                "SELECT name, revision FROM groups WHERE group_id = ?1",
                [group_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .ok_or_else(|| StoreError::NotFound(format!("group `{group_id}` not found")))?;
        if cur_rev != expected_revision {
            return Err(StoreError::InvalidState(format!(
                "stale group revision for `{name}`: expected {expected_revision}, current {cur_rev}"
            )));
        }

        let expected_member_map: std::collections::HashMap<
            &str,
            &callyard_protocol::ExpectedMemberMove,
        > = expected_members
            .iter()
            .map(|em| (em.conversation_id.as_str(), em))
            .collect();
        let expected_src_rev_map: std::collections::HashMap<&str, i64> =
            expected_source_group_revisions
                .iter()
                .map(|(g, r)| (g.as_str(), *r))
                .collect();

        // Validate any explicitly supplied source-group revisions up front.
        for (src_gid, exp_rev) in expected_source_group_revisions {
            let src_row: Option<(String, i64)> = tx
                .query_row(
                    "SELECT name, revision FROM groups WHERE group_id = ?1",
                    [src_gid],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            let Some((src_name, actual_rev)) = src_row else {
                return Err(StoreError::InvalidState(format!(
                    "stale source group `{src_gid}`: group no longer exists"
                )));
            };
            if actual_rev != *exp_rev {
                return Err(StoreError::InvalidState(format!(
                    "stale source group revision for `{src_name}`: expected {exp_rev}, current {actual_rev}"
                )));
            }
        }

        // Resolve each requested conversation to its live `(conversation_id, epoch)` and verify
        // expected epoch + source ownership BEFORE performing any DELETE/INSERT (`M3`).
        let mut resolved: Vec<(String, i64)> = Vec::new();
        let mut affected_groups: BTreeSet<String> = BTreeSet::new();
        let mut seen = BTreeSet::new();
        for cid in conversation_ids {
            if !seen.insert(cid.clone()) {
                continue;
            }
            let epoch: Option<i64> = tx
                .query_row(
                    "SELECT epoch FROM memberships
                     WHERE conversation_id = ?1 AND status IN ('active', 'offline')
                     ORDER BY epoch DESC LIMIT 1",
                    [cid],
                    |r| r.get(0),
                )
                .optional()?;
            let Some(ep) = epoch else {
                return Err(StoreError::NotFound(format!(
                    "conversation `{cid}` has no active or offline membership"
                )));
            };
            let cur_owner: Option<String> = tx
                .query_row(
                    "SELECT group_id FROM group_members
                     WHERE conversation_id = ?1 AND membership_epoch = ?2",
                    params![cid, ep],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(exp) = expected_member_map.get(cid.as_str()) {
                if ep != exp.expected_epoch {
                    return Err(StoreError::InvalidState(format!(
                        "stale membership epoch for `{cid}`: expected {}, current {ep}",
                        exp.expected_epoch
                    )));
                }
                if cur_owner != exp.expected_source_group_id {
                    return Err(StoreError::InvalidState(format!(
                        "stale group ownership for `{cid}`: expected {:?}, current {:?}",
                        exp.expected_source_group_id, cur_owner
                    )));
                }
            }
            if let Some(prev_gid) = cur_owner
                && prev_gid != group_id
            {
                // Cross-group moves MUST always supply BOTH per-member source/epoch expectations
                // AND source-group revision expectations so concurrent editors cannot silently
                // steal a member from another group (`M4`).
                if !expected_member_map.contains_key(cid.as_str()) {
                    return Err(StoreError::InvalidState(format!(
                        "cross-group move of `{cid}` from `{prev_gid}` requires expected_members ownership & epoch guard"
                    )));
                }
                if !expected_src_rev_map.contains_key(prev_gid.as_str()) {
                    return Err(StoreError::InvalidState(format!(
                        "missing expected source group revision for prior owner `{prev_gid}` of `{cid}`"
                    )));
                }
                affected_groups.insert(prev_gid);
            }
            resolved.push((cid.clone(), ep));
        }

        // Apply membership replacement cleanly after all concurrency checks pass.
        tx.execute("DELETE FROM group_members WHERE group_id = ?1", [group_id])?;
        for (idx, (cid, ep)) in resolved.iter().enumerate() {
            tx.execute(
                "INSERT OR REPLACE INTO group_members
                    (group_id, conversation_id, membership_epoch, display_order)
                 VALUES (?1, ?2, ?3, ?4)",
                params![group_id, cid, ep, i64::try_from(idx).unwrap_or(0)],
            )?;
        }
        tx.execute(
            "UPDATE groups SET revision = revision + 1, updated_at = ?1 WHERE group_id = ?2",
            params![now, group_id],
        )?;
        for prev_gid in affected_groups {
            tx.execute(
                "UPDATE groups SET revision = revision + 1, updated_at = ?1 WHERE group_id = ?2",
                params![now, prev_gid],
            )?;
        }

        let summary = load_group_summary_tx(tx, group_id)?;
        Self::append_event_log_tx(
            tx,
            "group_changed",
            &serde_json::json!({
                "action": "members_updated",
                "group_id": summary.group_id,
                "name": summary.name,
                "revision": summary.revision,
                "member_count": summary.member_conv_ids.len(),
            }),
            now,
        )?;
        Ok(summary)
    }

    /// Updates custom `display_order` for groups and/or member conversations (grouped or ungrouped),
    /// validating `expected_group_revisions` ONCE per distinct affected group up front, rejecting
    /// unknown IDs, and bumping each distinct affected group's `revision` ONCE at the end
    /// (`M11`, `R2-Low12`, `R3-Medium1`).
    #[allow(clippy::too_many_lines)]
    pub fn reorder_groups_and_members_tx(
        tx: &Transaction<'_>,
        group_orders: &[(String, i64)],
        member_orders: &[(String, i64)],
        expected_group_revisions: &[(String, i64)],
        now: i64,
    ) -> Result<(usize, usize), StoreError> {
        let rev_map: std::collections::HashMap<&str, i64> = expected_group_revisions
            .iter()
            .map(|(g, r)| (g.as_str(), *r))
            .collect();

        // Phase 1: Collect every distinct affected group (directly reordered OR owning a reordered
        // member) and validate existence + expected_revision ONCE up front so multi-member swaps
        // inside one group never fail against their own mid-transaction revision bump (`R3-Medium1`).
        let mut affected_groups: BTreeSet<String> = BTreeSet::new();
        for (gid, _) in group_orders {
            let cur_rev: Option<(String, i64)> = tx
                .query_row(
                    "SELECT name, revision FROM groups WHERE group_id = ?1",
                    [gid],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            let Some((gname, actual_rev)) = cur_rev else {
                return Err(StoreError::NotFound(format!("group `{gid}` not found")));
            };
            let Some(&expected_rev) = rev_map.get(gid.as_str()) else {
                return Err(StoreError::InvalidState(format!(
                    "missing expected_revision for group `{gname}` (`{gid}`)"
                )));
            };
            if actual_rev != expected_rev {
                return Err(StoreError::InvalidState(format!(
                    "stale group revision for `{gname}`: expected {expected_rev}, current {actual_rev}"
                )));
            }
            affected_groups.insert(gid.clone());
        }

        let mut member_targets: Vec<(&str, i64, bool)> = Vec::with_capacity(member_orders.len());
        for (cid, order) in member_orders {
            let exists: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM memberships WHERE conversation_id = ?1 AND status IN ('active', 'offline'))",
                [cid],
                |r| r.get(0),
            )?;
            if !exists {
                return Err(StoreError::NotFound(format!(
                    "live or offline membership `{cid}` not found"
                )));
            }
            let owner_group: Option<(String, String, i64)> = tx
                .query_row(
                    "SELECT g.group_id, g.name, g.revision FROM group_members gm
                     JOIN memberships m
                       ON m.conversation_id = gm.conversation_id AND m.epoch = gm.membership_epoch
                     JOIN groups g ON g.group_id = gm.group_id
                     WHERE gm.conversation_id = ?1 AND m.status IN ('active', 'offline')
                     LIMIT 1",
                    [cid],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            let is_grouped = if let Some((gid, gname, actual_rev)) = owner_group {
                let Some(&expected_rev) = rev_map.get(gid.as_str()) else {
                    return Err(StoreError::InvalidState(format!(
                        "missing expected_revision for group `{gname}` (`{gid}`) owning member `{cid}`"
                    )));
                };
                if actual_rev != expected_rev {
                    return Err(StoreError::InvalidState(format!(
                        "stale group revision for `{gname}`: expected {expected_rev}, current {actual_rev}"
                    )));
                }
                affected_groups.insert(gid);
                true
            } else {
                false
            };
            member_targets.push((cid.as_str(), *order, is_grouped));
        }

        // Phase 2: Apply all display_order mutations cleanly, keeping grouped order strictly in
        // `group_members.display_order` without clobbering ungrouped `memberships.display_order`
        // (`M4`), then bump each distinct affected group's revision exactly ONCE!
        let mut ug = 0usize;
        for (gid, order) in group_orders {
            ug += tx.execute(
                "UPDATE groups SET display_order = ?1, updated_at = ?2 WHERE group_id = ?3",
                params![order, now, gid],
            )?;
        }
        let mut um = 0usize;
        for (cid, order, is_grouped) in member_targets {
            if is_grouped {
                tx.execute(
                    "UPDATE group_members SET display_order = ?1
                     WHERE conversation_id = ?2
                       AND membership_epoch IN (
                           SELECT epoch FROM memberships
                           WHERE conversation_id = ?2 AND status IN ('active', 'offline')
                       )",
                    params![order, cid],
                )?;
            } else {
                tx.execute(
                    "UPDATE memberships SET display_order = ?1
                     WHERE conversation_id = ?2 AND status IN ('active', 'offline')",
                    params![order, cid],
                )?;
            }
            um += 1;
        }
        for gid in &affected_groups {
            tx.execute(
                "UPDATE groups SET revision = revision + 1, updated_at = ?1 WHERE group_id = ?2",
                params![now, gid],
            )?;
        }
        if ug > 0 || um > 0 {
            Self::append_event_log_tx(
                tx,
                "group_changed",
                &serde_json::json!({
                    "action": "reordered",
                    "updated_groups": ug,
                    "updated_members": um,
                }),
                now,
            )?;
        }
        Ok((ug, um))
    }

    /// Reads all hierarchical groups ordered by `(parent_group_id, display_order, name)`.
    pub fn list_groups_readonly_tx(tx: &Transaction<'_>) -> Result<Vec<GroupSummary>, StoreError> {
        let mut stmt = tx.prepare(
            "SELECT group_id FROM groups
             ORDER BY COALESCE(parent_group_id, ''), display_order ASC, name ASC",
        )?;
        let gids: Vec<String> = stmt
            .query_map([], |r| r.get(0))?
            .collect::<Result<Vec<_>, _>>()?;
        drop(stmt);
        let mut out = Vec::with_capacity(gids.len());
        for gid in gids {
            out.push(load_group_summary_tx(tx, &gid)?);
        }
        Ok(out)
    }

    /// Resolves a group ID by either its `group_id` or its unique `name`.
    pub fn resolve_group_id_tx(
        tx: &Transaction<'_>,
        id_or_name: &str,
    ) -> Result<String, StoreError> {
        let trimmed = id_or_name.trim().trim_start_matches('@');
        let found: Option<String> = tx
            .query_row(
                "SELECT group_id FROM groups WHERE group_id = ?1 OR name = ?1 LIMIT 1",
                [trimmed],
                |r| r.get(0),
            )
            .optional()?;
        found.ok_or_else(|| StoreError::NotFound(format!("group `{id_or_name}` not found")))
    }

    // -----------------------------------------------------------------------
    // Durable Operator Mailbox & Alert Dismissal (`B5`, `I9`)
    // -----------------------------------------------------------------------

    /// Inserts a durable operator mailbox entry for a member reply to an operator-origin message.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn insert_operator_mailbox_tx(
        tx: &Transaction<'_>,
        msg_id: &str,
        parent_msg_id: Option<&str>,
        sender_conv_id: Option<&str>,
        sender_epoch: Option<i64>,
        sender_name: &str,
        now: i64,
    ) -> Result<(), StoreError> {
        // Dedicated per-sender unread & rate budget (`M7`, `ADR-0012` §6.4) so one looping agent
        // cannot fill the global mailbox and block other sessions from replying to the operator.
        if let Some(scid) = sender_conv_id {
            let sender_unread = usize::try_from(tx.query_row(
                "SELECT COUNT(*) FROM operator_mailbox
                 WHERE sender_conv_id = ?1 AND read_at IS NULL AND dismissed_at IS NULL",
                [scid],
                |r| r.get::<_, i64>(0),
            )?)
            .unwrap_or(0);
            if sender_unread >= MAX_OPERATOR_MAILBOX_UNREAD_PER_SENDER {
                return Err(StoreError::RateLimited(format!(
                    "per-sender operator mailbox unread limit reached for `@{sender_name}` ({MAX_OPERATOR_MAILBOX_UNREAD_PER_SENDER})"
                )));
            }
            let cutoff = now.saturating_sub(OPERATOR_MAILBOX_RATE_WINDOW_SECS);
            let sender_recent = usize::try_from(tx.query_row(
                "SELECT COUNT(*) FROM operator_mailbox
                 WHERE sender_conv_id = ?1 AND received_at >= ?2",
                params![scid, cutoff],
                |r| r.get::<_, i64>(0),
            )?)
            .unwrap_or(0);
            if sender_recent >= MAX_OPERATOR_MAILBOX_PER_SENDER_WINDOW {
                return Err(StoreError::RateLimited(format!(
                    "operator mailbox rate limit reached for `@{sender_name}` (max {MAX_OPERATOR_MAILBOX_PER_SENDER_WINDOW} per {OPERATOR_MAILBOX_RATE_WINDOW_SECS}s)"
                )));
            }
        }
        let unread_count = usize::try_from(tx.query_row(
            "SELECT COUNT(*) FROM operator_mailbox WHERE read_at IS NULL AND dismissed_at IS NULL",
            [],
            |r| r.get::<_, i64>(0),
        )?)
        .unwrap_or(0);
        if unread_count >= MAX_OPERATOR_MAILBOX_UNREAD {
            return Err(StoreError::RateLimited(format!(
                "operator mailbox unread limit reached ({MAX_OPERATOR_MAILBOX_UNREAD})"
            )));
        }
        tx.execute(
            "INSERT OR IGNORE INTO operator_mailbox
                (msg_id, parent_msg_id, sender_conv_id, sender_epoch, sender_name, received_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                msg_id,
                parent_msg_id,
                sender_conv_id,
                sender_epoch,
                sender_name,
                now
            ],
        )?;
        Ok(())
    }

    /// Marks a durable `operator_mailbox` reply as read and optionally dismissed (`I9`, `H4`, `M1`)
    /// inside an existing SQLite transaction so callers can execute it inside `execute_idempotent`.
    pub fn mark_operator_reply_read_tx(
        tx: &Transaction<'_>,
        msg_id_or_short: &str,
        dismiss: bool,
        now: i64,
    ) -> Result<(String, Option<i64>, Option<i64>), StoreError> {
        let resolved_msg_id: Option<String> = tx
            .query_row(
                "SELECT om.msg_id
                 FROM operator_mailbox om
                 JOIN messages m ON m.msg_id = om.msg_id
                 WHERE om.msg_id = ?1 OR m.short_id = ?2
                 LIMIT 1",
                params![msg_id_or_short, msg_id_or_short.trim_start_matches('#')],
                |r| r.get(0),
            )
            .optional()?;
        let Some(msg_id) = resolved_msg_id else {
            return Err(StoreError::NotFound(format!(
                "operator mailbox entry `{msg_id_or_short}` not found"
            )));
        };
        if dismiss {
            tx.execute(
                "UPDATE operator_mailbox
                 SET read_at = COALESCE(read_at, ?1), dismissed_at = COALESCE(dismissed_at, ?1)
                 WHERE msg_id = ?2",
                params![now, msg_id],
            )?;
        } else {
            tx.execute(
                "UPDATE operator_mailbox
                 SET read_at = COALESCE(read_at, ?1)
                 WHERE msg_id = ?2",
                params![now, msg_id],
            )?;
        }
        let (read_at, dismissed_at): (Option<i64>, Option<i64>) = tx.query_row(
            "SELECT read_at, dismissed_at FROM operator_mailbox WHERE msg_id = ?1",
            [&msg_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        Self::append_event_log_tx(
            tx,
            "operator_reply_updated",
            &serde_json::json!({
                "msg_id": msg_id,
                "read_at": read_at,
                "dismissed_at": dismissed_at,
            }),
            now,
        )?;
        Ok((msg_id, read_at, dismissed_at))
    }

    /// Marks a durable `operator_mailbox` reply as read and optionally dismissed (`I9`).
    pub fn mark_operator_reply_read(
        &self,
        msg_id_or_short: &str,
        dismiss: bool,
        now: i64,
    ) -> Result<(String, Option<i64>, Option<i64>), StoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let out = Self::mark_operator_reply_read_tx(&tx, msg_id_or_short, dismiss, now)?;
        tx.commit()?;
        Ok(out)
    }

    /// Reads active (undismissed) `operator_mailbox` entries for `WatchSnapshot` (`B5`, `I8`, `L4`),
    /// sorting unread entries FIRST so older unread replies are never hidden behind newer read items.
    pub fn list_operator_mailbox_readonly_tx(
        tx: &Transaction<'_>,
        max_bytes: usize,
    ) -> Result<(Vec<OperatorMailboxEntryView>, usize, bool), StoreError> {
        let unread_count = usize::try_from(tx.query_row(
            "SELECT COUNT(*) FROM operator_mailbox WHERE read_at IS NULL AND dismissed_at IS NULL",
            [],
            |r| r.get::<_, i64>(0),
        )?)
        .unwrap_or(0);
        let total_undismissed = usize::try_from(tx.query_row(
            "SELECT COUNT(*) FROM operator_mailbox WHERE dismissed_at IS NULL",
            [],
            |r| r.get::<_, i64>(0),
        )?)
        .unwrap_or(0);
        let mut stmt = tx.prepare(
            "SELECT om.msg_id, m.short_id, om.parent_msg_id, pm.short_id,
                    om.sender_name, om.sender_conv_id, om.sender_epoch,
                    COALESCE(m.body, ''), om.received_at, om.read_at, om.dismissed_at
             FROM operator_mailbox om
             JOIN messages m ON m.msg_id = om.msg_id
             LEFT JOIN messages pm ON pm.msg_id = om.parent_msg_id
             WHERE om.dismissed_at IS NULL
             ORDER BY (CASE WHEN om.read_at IS NULL THEN 0 ELSE 1 END) ASC,
                      om.received_at DESC
             LIMIT 100",
        )?;
        let rows = stmt
            .query_map([], |r| {
                let raw_body: String = r.get(7)?;
                let preview: String = sanitize_inline_text(&raw_body).chars().take(240).collect();
                Ok(OperatorMailboxEntryView {
                    msg_id: r.get(0)?,
                    short_id: r.get(1)?,
                    parent_msg_id: r.get(2)?,
                    parent_short_id: r.get(3)?,
                    sender_name: r.get(4)?,
                    sender_conv_id: r.get(5)?,
                    sender_epoch: r.get(6)?,
                    body_preview: preview,
                    received_at: r.get(8)?,
                    read_at: r.get(9)?,
                    dismissed_at: r.get(10)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        drop(stmt);

        let mut out = Vec::new();
        let mut used = 2usize;
        let mut truncated = total_undismissed > rows.len();
        for item in rows {
            let b = serde_json::to_vec(&item).map_or(256, |v| v.len());
            if !out.is_empty() && used.saturating_add(b + 1) > max_bytes {
                truncated = true;
                break;
            }
            used = used.saturating_add(b + 1);
            out.push(item);
        }
        Ok((out, unread_count, truncated))
    }

    /// Durably dismisses an alert from the `Attention` queue inside an existing SQLite transaction
    /// (`I9`, `H4`).
    pub fn dismiss_alert_tx(
        tx: &Transaction<'_>,
        alert_id: &str,
        now: i64,
    ) -> Result<bool, StoreError> {
        let updated = tx.execute(
            "UPDATE alerts SET dismissed_at = COALESCE(dismissed_at, ?1), updated_at = ?1
             WHERE alert_id = ?2",
            params![now, alert_id],
        )?;
        if updated > 0 {
            Self::append_event_log_tx(
                tx,
                "alert_dismissed",
                &serde_json::json!({ "alert_id": alert_id }),
                now,
            )?;
        }
        Ok(updated > 0)
    }

    /// Durably dismisses an alert from the `Attention` queue (`I9`).
    pub fn dismiss_alert(&self, alert_id: &str, now: i64) -> Result<bool, StoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let dismissed = Self::dismiss_alert_tx(&tx, alert_id, now)?;
        tx.commit()?;
        Ok(dismissed)
    }

    // -----------------------------------------------------------------------
    // Hardened V5 Confirmation Engine (`B3`, `B4`, `I8`)
    // -----------------------------------------------------------------------

    /// Creates or reuses an atomically bound V5 OOB confirmation storing full structured display
    /// payload (`display_json`) and `initiator_surface`, appending `confirmation_created` in-tx!
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub fn create_or_reuse_pending_confirmation_v5(
        &self,
        action_kind: &str,
        binding_sha256: &str,
        summary: &str,
        payload_json: &str,
        display_json: &serde_json::Value,
        initiator_surface: &str,
        now: i64,
        ttl_secs: i64,
    ) -> Result<(PendingConfirmationPrompt, bool), StoreError> {
        const MAX_PENDING_GLOBAL: usize = 32;
        const MAX_PENDING_PER_KIND: usize = 8;

        let display_json_str = serde_json::to_string(display_json)?;
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        tx.execute(
            "UPDATE pending_confirmations SET status = 'expired'
             WHERE status IN ('pending', 'confirmed') AND expires_at <= ?1",
            [now],
        )?;

        let recently_denied: bool = tx.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM pending_confirmations
                WHERE action_kind = ?1
                  AND binding_sha256 = ?2
                  AND status = 'revoked'
                  AND (decision_reason IS NULL OR decision_reason = 'denied')
                  AND revoked_at IS NOT NULL
                  AND revoked_at >= ?3
            )",
            params![
                action_kind,
                binding_sha256,
                now.saturating_sub(CONFIRMATION_DENY_COOLDOWN_SECS)
            ],
            |r| r.get(0),
        )?;
        if recently_denied {
            return Err(StoreError::Forbidden(
                "operator recently denied this confirmation request; wait before retrying"
                    .to_string(),
            ));
        }

        if let Some((existing_id, existing_summary, existing_exp)) = tx
            .query_row(
                "SELECT confirmation_id, summary, expires_at
                 FROM pending_confirmations
                 WHERE action_kind = ?1
                   AND binding_sha256 = ?2
                   AND initiator_surface = ?3
                   AND status = 'pending'
                   AND expires_at > ?4
                 ORDER BY created_at DESC LIMIT 1",
                params![action_kind, binding_sha256, initiator_surface, now],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?
        {
            tx.commit()?;
            return Ok((
                PendingConfirmationPrompt {
                    confirmation_id: existing_id,
                    action_kind: action_kind.to_string(),
                    binding_sha256: binding_sha256.to_string(),
                    summary: existing_summary,
                    expires_at: existing_exp,
                },
                false,
            ));
        }

        let global_cnt = usize::try_from(tx.query_row(
            "SELECT COUNT(*) FROM pending_confirmations WHERE status = 'pending' AND expires_at > ?1",
            [now],
            |r| r.get::<_, i64>(0),
        )?)
        .unwrap_or(0);
        if global_cnt >= MAX_PENDING_GLOBAL {
            return Err(StoreError::RateLimited(format!(
                "too many pending operator confirmations ({global_cnt}/{MAX_PENDING_GLOBAL})"
            )));
        }
        let kind_cnt = usize::try_from(tx.query_row(
            "SELECT COUNT(*) FROM pending_confirmations
             WHERE action_kind = ?1 AND status = 'pending' AND expires_at > ?2",
            params![action_kind, now],
            |r| r.get::<_, i64>(0),
        )?)
        .unwrap_or(0);
        if kind_cnt >= MAX_PENDING_PER_KIND {
            return Err(StoreError::RateLimited(format!(
                "too many pending `{action_kind}` confirmations ({kind_cnt}/{MAX_PENDING_PER_KIND})"
            )));
        }

        let confirmation_id = format!("cfm-{}", random_short_code(6));
        let expires_at = now.saturating_add(ttl_secs.max(30));

        tx.execute(
            "INSERT INTO pending_confirmations
                (confirmation_id, action_kind, binding_sha256, summary, payload_json,
                 display_json, initiator_surface, status, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'pending', ?8, ?9)",
            params![
                confirmation_id,
                action_kind,
                binding_sha256,
                summary,
                payload_json,
                display_json_str,
                initiator_surface,
                now,
                expires_at
            ],
        )?;
        // Keep full approval details OUT of general-purpose `event_log` payloads (`B4`).
        Self::append_event_log_tx(
            &tx,
            "confirmation_created",
            &serde_json::json!({
                "confirmation_id": confirmation_id,
                "action_kind": action_kind,
                "initiator_surface": initiator_surface,
                "expires_at": expires_at,
            }),
            now,
        )?;
        tx.commit()?;

        Ok((
            PendingConfirmationPrompt {
                confirmation_id,
                action_kind: action_kind.to_string(),
                binding_sha256: binding_sha256.to_string(),
                summary: summary.to_string(),
                expires_at,
            },
            true,
        ))
    }

    /// Transaction-level converged confirmation approval/denial checking
    /// `(confirmation_id, binding_sha256)` atomically in SQLite and enforcing surface separation
    /// (`ADR-0012` §5, `B3`/`B4`, `H4`).
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub fn decide_confirmation_v5_tx(
        tx: &Transaction<'_>,
        confirmation_id: &str,
        expected_binding_sha256: Option<&str>,
        decision: ConfirmationDecisionKind,
        approver_surface: &str,
        approver_pid: u32,
        allow_same_surface_terminal_fallback: bool,
        now: i64,
    ) -> Result<(String, String, String), StoreError> {
        let row: Option<(String, String, String, String, Option<String>, i64)> = tx
            .query_row(
                "SELECT action_kind, binding_sha256, status, initiator_surface, display_json, expires_at
                 FROM pending_confirmations WHERE confirmation_id = ?1",
                [confirmation_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
            )
            .optional()?;
        let Some((
            action_kind,
            stored_binding,
            status,
            initiator_surface,
            display_json,
            expires_at,
        )) = row
        else {
            return Err(StoreError::ConfirmationInvalid {
                confirmation_id: confirmation_id.to_string(),
            });
        };

        if status != "pending" || expires_at <= now {
            if status == "pending" && expires_at <= now {
                tx.execute(
                    "UPDATE pending_confirmations SET status = 'expired' WHERE confirmation_id = ?1",
                    [confirmation_id],
                )?;
            }
            return Err(StoreError::ConfirmationInvalid {
                confirmation_id: confirmation_id.to_string(),
            });
        }
        if let Some(expected) = expected_binding_sha256
            && stored_binding != expected
        {
            return Err(StoreError::Forbidden(format!(
                "confirmation `{confirmation_id}` binding digest mismatch"
            )));
        }

        // Enforce Companion/notifier anti-blind-approval & strict surface separation (`B3`/`B4`/`H1`/`R2-High1`/`R2-Low9`).
        let parsed_display = display_json
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok());
        // Fail closed when `complete` is missing OR false (`Round 2 Low 9`).
        let payload_complete = parsed_display.as_ref().is_some_and(|v| {
            if v.get("complete").and_then(serde_json::Value::as_bool) != Some(true) {
                return false;
            }
            if action_kind == "brb_then" {
                let cmd = v
                    .get("details")
                    .and_then(|d| d.get("then_cmd"))
                    .or_else(|| v.get("then_cmd"))
                    .and_then(serde_json::Value::as_str);
                return cmd.is_some_and(|c| !c.trim().is_empty());
            }
            true
        });
        let banner_truncated = parsed_display.as_ref().is_none_or(|v| {
            v.get("banner_truncated")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false)
        }) || matches!(action_kind.as_str(), "brb_then" | "event_cmd_add");

        if approver_surface == "companion" {
            if initiator_surface == "companion" {
                return Err(StoreError::Forbidden(
                    "Companion cannot approve or deny a confirmation that Companion initiated (`ADR-0012` §5)".to_string(),
                ));
            }
            if decision == ConfirmationDecisionKind::Approve && !payload_complete {
                return Err(StoreError::Forbidden(
                    "refusing inline Companion approval for confirmation lacking complete structured display payload (`ADR-0012` §5.3)".to_string(),
                ));
            }
        } else if approver_surface == "notifier_banner" {
            if decision == ConfirmationDecisionKind::Approve {
                let companion_enrolled = tx
                    .query_row(
                        "SELECT value FROM meta WHERE key = 'companion_trust_json'",
                        [],
                        |r| r.get::<_, String>(0),
                    )
                    .optional()?
                    .is_some_and(|raw| !raw.trim().is_empty());
                if companion_enrolled {
                    return Err(StoreError::Forbidden(
                        "refusing notifier banner approval while Companion is enrolled; review and approve inside Companion (`ADR-0012` §5)".to_string(),
                    ));
                }
                if !payload_complete || banner_truncated {
                    return Err(StoreError::Forbidden(
                        "refusing notifier banner approval for truncated or incomplete confirmation payload (`ADR-0012` §5.3, High 1)".to_string(),
                    ));
                }
            }
        } else if approver_surface == initiator_surface && !allow_same_surface_terminal_fallback {
            return Err(StoreError::Forbidden(format!(
                "surface `{approver_surface}` cannot approve its own confirmation request while Companion or an active macOS notification banner is waiting; approve or deny in that surface or wait for the banner to expire"
            )));
        }

        let new_status = match decision {
            ConfirmationDecisionKind::Approve => {
                let updated = tx.execute(
                    "UPDATE pending_confirmations
                     SET status = 'confirmed',
                         confirmed_at = ?1,
                         confirmed_by_pid = ?2,
                         approver_surface = ?3
                     WHERE confirmation_id = ?4
                       AND status = 'pending'
                       AND binding_sha256 = ?5
                       AND expires_at > ?1",
                    params![
                        now,
                        i64::from(approver_pid),
                        approver_surface,
                        confirmation_id,
                        stored_binding
                    ],
                )?;
                if updated != 1 {
                    return Err(StoreError::ConfirmationInvalid {
                        confirmation_id: confirmation_id.to_string(),
                    });
                }
                "confirmed"
            }
            ConfirmationDecisionKind::Deny => {
                let updated = tx.execute(
                    "UPDATE pending_confirmations
                     SET status = 'revoked',
                         revoked_at = ?1,
                         approver_surface = ?2,
                         decision_reason = 'denied'
                     WHERE confirmation_id = ?3
                       AND status = 'pending'
                       AND binding_sha256 = ?4",
                    params![now, approver_surface, confirmation_id, stored_binding],
                )?;
                if updated != 1 {
                    return Err(StoreError::ConfirmationInvalid {
                        confirmation_id: confirmation_id.to_string(),
                    });
                }
                "denied"
            }
        };

        Self::append_event_log_tx(
            tx,
            "confirmation_resolved",
            &serde_json::json!({
                "confirmation_id": confirmation_id,
                "action_kind": action_kind,
                "status": new_status,
                "approver_surface": approver_surface,
            }),
            now,
        )?;
        Ok((
            action_kind,
            new_status.to_string(),
            approver_surface.to_string(),
        ))
    }

    /// Converged confirmation approval/denial path checking `(confirmation_id, binding_sha256)`
    /// atomically in SQLite and enforcing surface separation (`ADR-0012` §5, `B3`/`B4`).
    #[allow(clippy::too_many_arguments)]
    pub fn decide_confirmation_v5(
        &self,
        confirmation_id: &str,
        expected_binding_sha256: Option<&str>,
        decision: ConfirmationDecisionKind,
        approver_surface: &str,
        approver_pid: u32,
        allow_same_surface_terminal_fallback: bool,
        now: i64,
    ) -> Result<(String, String, String), StoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let out = Self::decide_confirmation_v5_tx(
            &tx,
            confirmation_id,
            expected_binding_sha256,
            decision,
            approver_surface,
            approver_pid,
            allow_same_surface_terminal_fallback,
            now,
        )?;
        tx.commit()?;
        Ok(out)
    }

    /// Transaction-level revocation of either a `pending` OR an unconsumed `confirmed` grant
    /// (`ADR-0012` §5, `B4`, `H4`).
    pub fn revoke_confirmation_v5_tx(
        tx: &Transaction<'_>,
        confirmation_id: &str,
        actor_surface: &str,
        now: i64,
    ) -> Result<(String, String), StoreError> {
        let row: Option<(String, String)> = tx
            .query_row(
                "SELECT action_kind, status FROM pending_confirmations WHERE confirmation_id = ?1",
                [confirmation_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((action_kind, status)) = row else {
            return Err(StoreError::ConfirmationInvalid {
                confirmation_id: confirmation_id.to_string(),
            });
        };
        if status != "pending" && status != "confirmed" {
            return Err(StoreError::ConfirmationInvalid {
                confirmation_id: confirmation_id.to_string(),
            });
        }
        tx.execute(
            "UPDATE pending_confirmations
             SET status = 'revoked',
                 revoked_at = ?1,
                 approver_surface = COALESCE(approver_surface, ?2),
                 decision_reason = 'revoked'
             WHERE confirmation_id = ?3 AND status IN ('pending', 'confirmed')",
            params![now, actor_surface, confirmation_id],
        )?;
        Self::append_event_log_tx(
            tx,
            "confirmation_resolved",
            &serde_json::json!({
                "confirmation_id": confirmation_id,
                "action_kind": action_kind,
                "status": "revoked",
                "approver_surface": actor_surface,
            }),
            now,
        )?;
        Ok((action_kind, "revoked".to_string()))
    }

    /// Revokes either a `pending` OR an unconsumed `confirmed` grant (`ADR-0012` §5, `B4`).
    pub fn revoke_confirmation_v5(
        &self,
        confirmation_id: &str,
        actor_surface: &str,
        now: i64,
    ) -> Result<(String, String), StoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let out = Self::revoke_confirmation_v5_tx(&tx, confirmation_id, actor_surface, now)?;
        tx.commit()?;
        Ok(out)
    }

    /// Fetches full untruncated structured detail for an OOB confirmation (`B4`, `I8`).
    #[allow(clippy::type_complexity)]
    pub fn get_confirmation_detail(
        &self,
        confirmation_id: &str,
    ) -> Result<ConfirmationDetailView, StoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Deferred)?;
        let row: Option<(
            String,
            String,
            String,
            String,
            Option<String>,
            String,
            Option<String>,
            i64,
            i64,
        )> = tx
            .query_row(
                "SELECT action_kind, binding_sha256, status, initiator_surface, approver_surface,
                        summary, display_json, created_at, expires_at
                 FROM pending_confirmations WHERE confirmation_id = ?1",
                [confirmation_id],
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
                    ))
                },
            )
            .optional()?;
        let Some((
            action_kind,
            binding_sha256,
            status,
            initiator_surface,
            approver_surface,
            display_summary,
            display_json_raw,
            created_at,
            expires_at,
        )) = row
        else {
            return Err(StoreError::NotFound(format!(
                "confirmation `{confirmation_id}` not found"
            )));
        };
        let display_json = display_json_raw.and_then(|s| serde_json::from_str(&s).ok());
        tx.commit()?;
        Ok(ConfirmationDetailView {
            confirmation_id: confirmation_id.to_string(),
            action_kind,
            binding_sha256,
            status,
            initiator_surface,
            approver_surface,
            display_summary,
            display_json,
            created_at,
            expires_at,
        })
    }

    /// Reads active (`pending` or unconsumed `confirmed`) confirmations for `WatchSnapshot` (`I8`).
    pub fn list_pending_confirmations_readonly_tx(
        tx: &Transaction<'_>,
        now: i64,
        max_bytes: usize,
    ) -> Result<(Vec<ConfirmationSummaryView>, usize, bool), StoreError> {
        let total_count = usize::try_from(tx.query_row(
            "SELECT COUNT(*) FROM pending_confirmations
             WHERE status IN ('pending', 'confirmed') AND expires_at > ?1",
            [now],
            |r| r.get::<_, i64>(0),
        )?)
        .unwrap_or(0);

        let mut stmt = tx.prepare(
            "SELECT confirmation_id, action_kind, binding_sha256, status,
                    initiator_surface, approver_surface, summary, display_json,
                    created_at, expires_at
             FROM pending_confirmations
             WHERE status IN ('pending', 'confirmed') AND expires_at > ?1
             ORDER BY CASE status WHEN 'pending' THEN 0 ELSE 1 END ASC, created_at DESC",
        )?;
        let rows = stmt
            .query_map([now], |r| {
                let summary: String = r.get(6)?;
                let display_json: Option<String> = r.get(7)?;
                let preview: String = summary.chars().take(160).collect();
                Ok(ConfirmationSummaryView {
                    confirmation_id: r.get(0)?,
                    action_kind: r.get(1)?,
                    binding_sha256: r.get(2)?,
                    status: r.get(3)?,
                    initiator_surface: r.get(4)?,
                    approver_surface: r.get(5)?,
                    summary_preview: preview,
                    has_full_detail: display_json
                        .as_deref()
                        .is_some_and(|s| !s.trim().is_empty()),
                    created_at: r.get(8)?,
                    expires_at: r.get(9)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        drop(stmt);

        let mut items = Vec::new();
        let mut used = 2usize;
        let mut truncated = false;
        for item in rows {
            let b = serde_json::to_vec(&item).map_or(256, |v| v.len());
            if !items.is_empty() && used.saturating_add(b + 1) > max_bytes {
                truncated = true;
                break;
            }
            used = used.saturating_add(b + 1);
            items.push(item);
        }
        Ok((items, total_count, truncated))
    }

    /// Atomically consumes an OOB confirmation (when provided) AND records an `external_intents`
    /// row inside ONE single SQLite transaction (`B4` #5).
    #[allow(clippy::too_many_arguments)]
    pub fn record_external_intent_with_confirm(
        &self,
        kind: &str,
        target_paths: &[String],
        summary: &str,
        consume_confirm: Option<(&str, &str, &str)>,
        now: i64,
    ) -> Result<String, StoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some((cid, action_kind, binding_sha)) = consume_confirm {
            Self::consume_confirmation_tx(&tx, cid, action_kind, binding_sha, now)?;
        }
        let intent_id = format!("int-{}", Uuid::now_v7());
        let paths_json = serde_json::to_string(target_paths)?;
        tx.execute(
            "INSERT INTO external_intents
                (intent_id, kind, target_paths_json, summary, status, details, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, 'pending', '', ?5, ?5)",
            params![intent_id, kind, paths_json, summary, now],
        )?;
        tx.commit()?;
        Ok(intent_id)
    }

    // -----------------------------------------------------------------------
    // Companion Trust Enrollment Persistence (`ADR-0012` §4, `B1`/`B2`)
    // -----------------------------------------------------------------------

    /// Reads the raw JSON string of the enrolled Companion trust record from SQLite `meta`.
    pub fn get_companion_trust_raw(&self) -> Result<(Option<String>, u64), StoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Deferred)?;
        let out = Self::get_companion_trust_raw_tx(&tx)?;
        tx.commit()?;
        Ok(out)
    }

    pub(crate) fn get_companion_trust_raw_tx(
        tx: &Transaction<'_>,
    ) -> Result<(Option<String>, u64), StoreError> {
        let raw = tx
            .query_row(
                "SELECT value FROM meta WHERE key = 'companion_trust_json'",
                [],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .filter(|s| !s.trim().is_empty());
        let gen_num = tx
            .query_row(
                "SELECT value FROM meta WHERE key = 'companion_trust_gen'",
                [],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        Ok((raw, gen_num))
    }

    /// Commits a newly enrolled Companion trust record (optionally consuming its OOB confirmation
    /// atomically in the same transaction) and increments `companion_trust_gen`.
    pub fn set_companion_trust_with_confirm(
        &self,
        trust_json_fn: impl FnOnce(u64) -> Result<String, StoreError>,
        consume_confirm: Option<(&str, &str, &str)>,
        now: i64,
    ) -> Result<(String, u64), StoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some((cid, action_kind, binding_sha)) = consume_confirm {
            Self::consume_confirmation_tx(&tx, cid, action_kind, binding_sha, now)?;
        }
        let (_, cur_gen) = Self::get_companion_trust_raw_tx(&tx)?;
        let next_gen = cur_gen.saturating_add(1);
        let trust_json = trust_json_fn(next_gen)?;
        tx.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES ('companion_trust_json', ?1)",
            [&trust_json],
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES ('companion_trust_gen', ?1)",
            [next_gen.to_string()],
        )?;
        Self::append_event_log_tx(
            &tx,
            "companion_trust_updated",
            &serde_json::json!({ "enrolled": true, "generation": next_gen }),
            now,
        )?;
        tx.commit()?;
        Ok((trust_json, next_gen))
    }

    /// Revokes any enrolled Companion trust record immediately and increments `companion_trust_gen`.
    pub fn revoke_companion_trust(&self, now: i64) -> Result<(bool, u64), StoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (was_present, cur_gen) = Self::get_companion_trust_raw_tx(&tx)?;
        let next_gen = cur_gen.saturating_add(1);
        tx.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES ('companion_trust_json', '')",
            [],
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES ('companion_trust_gen', ?1)",
            [next_gen.to_string()],
        )?;
        Self::append_event_log_tx(
            &tx,
            "companion_trust_updated",
            &serde_json::json!({ "enrolled": false, "generation": next_gen }),
            now,
        )?;
        tx.commit()?;
        Ok((was_present.is_some(), next_gen))
    }

    /// Looks up a member's latest host attachment together with `active_attachment_gen` (`Some(gen)`
    /// ONLY when currently active, `None` when offline/detached) and `is_active` so `FocusMember`
    /// never confuses an offline member's `expected_attachment_gen: Some(0)` with a historical
    /// attachment generation (`ADR-0012` §10, `B9`, `M9`).
    pub fn get_member_host_attachment_with_gen(
        &self,
        member_name: &str,
    ) -> Result<Option<(crate::brb_store::HostAttachmentRecord, Option<i64>, bool)>, StoreError>
    {
        let clean = member_name.trim().trim_start_matches('@');
        let conn = self.lock_conn()?;
        conn.query_row(
            "SELECT a.attachment_id, a.conversation_id, m.epoch, m.name,
                    c.harness, c.native_id, a.root_pid, a.root_pid_start_time,
                    a.host_kind, a.host_instance, a.host_surface,
                    a.endpoint_meta_json, a.os_window_meta_json, c.cwd, c.resume_cmd,
                    a.attachment_gen, a.active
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
                let att_gen: i64 = r.get(15)?;
                let active_i: i64 = r.get(16)?;
                let is_active = active_i != 0;
                Ok((
                    crate::brb_store::HostAttachmentRecord {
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
                    },
                    is_active.then_some(att_gen),
                    is_active,
                ))
            },
        )
        .optional()
        .map_err(StoreError::from)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migrations::{StoreConfig, init_v4_schema_for_test};
    use crate::store::{CreateMessageParams, RateLimitPolicy, RegisterSessionParams};
    use callyard_protocol::{MessageType, RecipientTarget};
    use rusqlite::{Connection, TransactionBehavior};
    use std::path::PathBuf;

    fn reg_params(harness: &str, sid: &str, now: i64) -> RegisterSessionParams {
        RegisterSessionParams {
            harness: harness.to_string(),
            profile_ns: "default".to_string(),
            native_session_id: sid.to_string(),
            root_pid: 4242,
            harness_version: "1.0.0".to_string(),
            sandbox_mode: "sandbox-enabled".to_string(),
            permission_mode: "default".to_string(),
            cwd: "/tmp/ws".to_string(),
            git_branch: Some("main".to_string()),
            model: Some("test-model".to_string()),
            endpoint_meta: serde_json::json!({}),
            start_source: None,
            derived_from_session_id: None,
            now,
        }
    }

    fn run_tx<T, F>(store: &Store, f: F) -> Result<T, StoreError>
    where
        F: FnOnce(&rusqlite::Transaction<'_>) -> Result<T, StoreError>,
    {
        let mut conn = store.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let out = f(&tx)?;
        tx.commit()?;
        Ok(out)
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn v4_to_v5_populated_upgrade_passes_fk_check_expires_legacy_confirmations_and_renames_reserved()
     {
        let dir = PathBuf::from(format!("/tmp/callyard-v5-upgrade-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let db_path = dir.join("broker.db");
        let t0 = 1_700_000_000;

        {
            let mut conn = Connection::open(&db_path).expect("open raw");
            conn.execute_batch("PRAGMA foreign_keys = ON;").expect("fk");
            init_v4_schema_for_test(&mut conn).expect("v4 init");
            conn.execute(
                "INSERT INTO conversations
                    (conversation_id, harness, profile_ns, native_id, cwd, created_at, updated_at)
                 VALUES ('conv-op', 'claude', 'default', 'sid-op', '/tmp', ?1, ?1)",
                [t0],
            )
            .expect("conv");
            conn.execute(
                "INSERT INTO memberships
                    (conversation_id, epoch, name, description, status, joined_at)
                 VALUES ('conv-op', 1, 'operator', 'legacy op member', 'active', ?1)",
                [t0],
            )
            .expect("mem");
            conn.execute(
                "INSERT INTO short_id_registry (short_id, kind, full_id, created_at) VALUES ('old1', 'message', 'msg-1', ?1)",
                [t0],
            )
            .expect("short");
            conn.execute(
                "INSERT INTO messages
                    (msg_id, short_id, origin_machine_id, sender_conv_id, sender_epoch, sender_name, msg_type, body, body_sha256, created_at, expires_at)
                 VALUES ('msg-1', 'old1', 'machine-v4', 'conv-op', 1, 'operator', 1, 'historical body', 'sha-hist', ?1, ?2)",
                params![t0, t0 + 86_400],
            )
            .expect("msg");
            conn.execute(
                "INSERT INTO pending_confirmations
                    (confirmation_id, action_kind, binding_sha256, summary, payload_json, status, created_at, expires_at)
                 VALUES ('cfm-legacy', 'purge', 'sha-legacy', 'old v4 confirm', '{}', 'pending', ?1, ?2)",
                params![t0, t0 + 3600],
            )
            .expect("cfm");
            conn.execute(
                "INSERT INTO alerts
                    (alert_id, sender_name, urgency, message, route_taken, created_at, updated_at)
                 VALUES ('al-1', 'operator', 'normal', 'hello', 'cmux2', ?1, ?1)",
                [t0],
            )
            .expect("alert");
        }

        let store =
            Store::open_with_config(&db_path, &StoreConfig::default()).expect("upgrade v4->v5");
        assert_eq!(store.durability().schema_version, 6);

        // Verify PRAGMA foreign_key_check returns ZERO rows.
        {
            let conn = Connection::open(&db_path).expect("reopen check");
            let fk_rows: Vec<String> = conn
                .prepare("PRAGMA foreign_key_check")
                .expect("prep fk")
                .query_map([], |r| r.get::<_, String>(0))
                .expect("qm fk")
                .collect::<Result<Vec<_>, _>>()
                .expect("collect fk");
            assert!(
                fk_rows.is_empty(),
                "expected zero FK violations: {fk_rows:?}"
            );
        }

        // Legacy V4 confirmation without display_json was expired.
        let cfm = store
            .get_confirmation_detail("cfm-legacy")
            .expect("get cfm");
        assert_eq!(cfm.status, "expired");

        // Legacy V4 alert was backfilled with `dismissed_at` so Attention badge isn't inflated (`M6`).
        let recent_alerts = store.list_recent_alerts(20).expect("list alerts");
        assert_eq!(recent_alerts.len(), 1);
        assert_eq!(recent_alerts[0].alert_id, "al-1");
        assert!(
            recent_alerts[0].dismissed_at.is_some(),
            "V5 migration must backfill dismissed_at on legacy V4 alerts (M6)"
        );

        // Medium 3: A fresh alert from the same sender inside the 10s window after dismissing
        // must NOT coalesce into a dismissed alert — it must create a new undismissed alert!
        let a1 = store
            .plan_and_record_alert(&crate::m4_store::PlanAlertParams {
                sender_conv_id: None,
                sender_epoch: None,
                sender_name: "alpha".to_string(),
                is_operator: true,
                urgent: true,
                message: "first urgent alert".to_string(),
                quiet_hours_active: false,
                now: t0 + 1000,
            })
            .expect("plan a1");
        assert!(a1.should_deliver);
        assert!(
            store
                .dismiss_alert(&a1.alert_id, t0 + 1001)
                .expect("dismiss a1")
        );
        let a2 = store
            .plan_and_record_alert(&crate::m4_store::PlanAlertParams {
                sender_conv_id: None,
                sender_epoch: None,
                sender_name: "alpha".to_string(),
                is_operator: true,
                urgent: true,
                message: "second distinct urgent alert".to_string(),
                quiet_hours_active: false,
                now: t0 + 1002,
            })
            .expect("plan a2");
        assert!(
            a2.should_deliver && !a2.coalesced,
            "dismissed alert must never swallow a subsequent alert inside 10s (Medium 3)"
        );
        assert_ne!(a2.alert_id, a1.alert_id);

        // Pre-existing live membership named `operator` was renamed while historical msg kept `operator`.
        let members = store.list_members().expect("list");
        assert_eq!(members.len(), 1);
        assert!(
            members[0].name.starts_with("legacy-operator-"),
            "unexpected migrated name: {}",
            members[0].name
        );
        let msg = store.load_message_by_short_id("old1").expect("load old1");
        assert_eq!(msg.sender_name, "operator");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn groups_hierarchy_broadcast_parity_clear_reclaim_and_operator_mailbox_sql() {
        let store = Store::open_in_memory().expect("store");
        let t0 = 1_700_000_000;
        let a = store
            .register_session(&reg_params("claude", "sid-a", t0), false)
            .expect("a");
        let b = store
            .register_session(&reg_params("codex", "sid-b", t0), false)
            .expect("b");
        let c = store
            .register_session(&reg_params("claude", "sid-c", t0), false)
            .expect("c");

        let ma = store
            .join_conversation(&a.conversation_id, "alpha", "a", false, t0)
            .expect("ja");
        let mb = store
            .join_conversation(&b.conversation_id, "beta", "b", false, t0)
            .expect("jb");
        let mc = store
            .join_conversation(&c.conversation_id, "gamma", "c", false, t0)
            .expect("jc");

        // Reserved names are rejected on join/rename.
        assert!(
            run_tx(&store, |tx| Store::rename_membership_tx(
                tx,
                &a.conversation_id,
                "operator",
                t0
            ))
            .is_err()
        );
        assert!(
            run_tx(&store, |tx| Store::rename_membership_tx(
                tx,
                &a.conversation_id,
                "Callyard",
                t0
            ))
            .is_err()
        );

        // Create nested groups: `eng` -> `backend` (holds alpha, beta) and `frontend` (holds gamma).
        let (eng, backend, frontend) = run_tx(&store, |tx| {
            let eng = Store::create_group_tx(tx, "eng", None, "root eng", t0)?;
            let backend = Store::create_group_tx(tx, "backend", Some(&eng.group_id), "be", t0)?;
            let frontend = Store::create_group_tx(tx, "frontend", Some(&eng.group_id), "fe", t0)?;
            // Unified @target namespace blocks group colliding with member name.
            assert!(Store::create_group_tx(tx, "alpha", None, "", t0).is_err());
            Store::set_group_members_tx(
                tx,
                &backend.group_id,
                &[a.conversation_id.clone(), b.conversation_id.clone()],
                backend.revision,
                &[],
                &[],
                t0,
            )?;
            Store::set_group_members_tx(
                tx,
                &frontend.group_id,
                std::slice::from_ref(&c.conversation_id),
                frontend.revision,
                &[],
                &[],
                t0,
            )?;
            Ok((eng, backend, frontend))
        })
        .expect("setup groups");

        // Member rename colliding with group name is rejected.
        assert!(
            run_tx(&store, |tx| Store::rename_membership_tx(
                tx,
                &a.conversation_id,
                "backend",
                t0
            ))
            .is_err()
        );

        // `@group@machine` fails with explicit local-only error.
        let remote_err = run_tx(&store, |tx| {
            resolve_recipients_with_groups_tx(
                tx,
                &SenderPrincipal::Operator,
                &[RecipientTarget::Member {
                    name: "backend".to_string(),
                    machine: Some("remote-box".to_string()),
                }],
                false,
            )
        })
        .expect_err("remote group must fail");
        assert!(
            remote_err.to_string().contains("local-only"),
            "err={remote_err}"
        );

        // Null-safe `SenderPrincipal::Operator` resolving `@eng` expands recursively to all 3 members
        // and triggers post-resolution broadcast parity!
        let resolved_op = run_tx(&store, |tx| {
            resolve_recipients_with_groups_tx(
                tx,
                &SenderPrincipal::Operator,
                &[RecipientTarget::Member {
                    name: "eng".to_string(),
                    machine: None,
                }],
                false,
            )
        })
        .expect("resolve @eng");
        assert_eq!(resolved_op.recipients.len(), 3);
        assert!(
            resolved_op.is_broadcast,
            "resolving all 3 joined peers must classify as broadcast"
        );
        assert_eq!(resolved_op.recipient_digest.len(), 64);

        // Null-safe operator `@all` resolves all 3 members (not 0 from `NULL != conv_id`).
        let resolved_all = run_tx(&store, |tx| {
            resolve_recipients_with_groups_tx(
                tx,
                &SenderPrincipal::Operator,
                &[RecipientTarget::All],
                false,
            )
        })
        .expect("resolve @all");
        assert_eq!(resolved_all.recipients.len(), 3);
        assert!(resolved_all.is_broadcast);

        // Operator sends Type-2 Request to `@backend` (alpha + beta) and verifies rate-limit SQL works with NULL sender_conv_id.
        let op_msg = run_tx(&store, |tx| {
            let resolved_be = resolve_recipients_with_groups_tx(
                tx,
                &SenderPrincipal::Operator,
                &[RecipientTarget::Member {
                    name: "backend".to_string(),
                    machine: None,
                }],
                false,
            )?;
            let target_list: Vec<(String, i64, String)> = resolved_be
                .recipients
                .into_iter()
                .map(|(cid, ep, name, _)| (cid, ep, name))
                .collect();
            check_rate_limits_for_principal_tx(
                tx,
                &SenderPrincipal::Operator,
                &target_list,
                resolved_be.is_broadcast,
                0,
                RateLimitPolicy::default(),
                t0 + 1,
            )?;
            Store::create_message_tx(
                tx,
                &CreateMessageParams {
                    msg_type: MessageType::Request,
                    sender_conv_id: None,
                    sender_epoch: None,
                    sender_name: "callyard operator".to_string(),
                    reply_to_msg_id: None,
                    causal_depth: 0,
                    body: "please report status".to_string(),
                    recipients: target_list,
                    is_broadcast: resolved_be.is_broadcast,
                    brb_run_id: None,
                    ttl_secs: None,
                    now: t0 + 1,
                },
            )
        })
        .expect("op send");

        // Alpha replies to the operator message -> routed into `operator_mailbox` and closes ONLY alpha's obligation.
        let reply = run_tx(&store, |tx| {
            Store::record_reply_tx(
                tx,
                &a.conversation_id,
                ma.epoch,
                &ma.name,
                &op_msg.short_id,
                "alpha is green",
                &[],
                None,
                RateLimitPolicy::default(),
                t0 + 5,
            )
        })
        .expect("alpha reply");
        assert_eq!(reply.reply_to_short_id, op_msg.short_id);

        let snap = store
            .read_watch_snapshot_data(50, 20, t0 + 6)
            .expect("snap");
        assert_eq!(snap.unread_operator_replies, 1);
        assert_eq!(snap.operator_mailbox.len(), 1);
        assert_eq!(snap.operator_mailbox[0].sender_name, "alpha");
        assert_eq!(
            snap.open_owed.len(),
            1,
            "beta's obligation must still remain open"
        );
        assert_eq!(snap.open_owed[0].recipient_name, "beta");

        // Mark reply read -> unread drops to 0.
        store
            .mark_operator_reply_read(&reply.msg_id, false, t0 + 7)
            .expect("mark read");
        let snap2 = store
            .read_watch_snapshot_data(50, 20, t0 + 8)
            .expect("snap2");
        assert_eq!(snap2.unread_operator_replies, 0);

        // Custom display_order + real `/clear --reclaim` preserves group membership & display_order
        // AND bumps group revision (`M11`, `R2-Low12`)!
        let rev_before_reclaim = run_tx(&store, |tx| {
            let cur_groups = Store::list_groups_readonly_tx(tx)?;
            let be = cur_groups
                .iter()
                .find(|g| g.name == "backend")
                .expect("backend group");
            Store::reorder_groups_and_members_tx(
                tx,
                &[],
                &[(a.conversation_id.clone(), 42)],
                &[(be.group_id.clone(), be.revision)],
                t0 + 9,
            )?;
            let after_reorder = Store::list_groups_readonly_tx(tx)?;
            Ok(after_reorder
                .iter()
                .find(|g| g.name == "backend")
                .expect("backend")
                .revision)
        })
        .expect("reorder");
        store
            .record_session_end("claude", "sid-a", "clear", 4242, t0 + 10)
            .expect("end clear");
        let mut reg_new = reg_params("claude", "sid-a-new", t0 + 11);
        reg_new.start_source = Some("clear".to_string());
        let a_new = store.register_session(&reg_new, false).expect("reg new");
        assert!(a_new.reclaim_candidate.is_some());
        let reclaimed_mem = store
            .join_conversation(&a_new.conversation_id, "alpha", "a", true, t0 + 11)
            .expect("reclaim join");
        assert_eq!(reclaimed_mem.name, "alpha");
        let rev_after_reclaim = run_tx(&store, |tx| {
            Ok(Store::list_groups_readonly_tx(tx)?
                .into_iter()
                .find(|g| g.name == "backend")
                .expect("backend")
                .revision)
        })
        .expect("groups after reclaim");
        assert!(
            rev_after_reclaim > rev_before_reclaim,
            "M11: /clear --reclaim must bump group revision ({rev_before_reclaim} -> {rev_after_reclaim})"
        );

        let after_reclaim = store.list_members().expect("list after reclaim");
        let alpha_row = after_reclaim
            .iter()
            .find(|m| m.conversation_id == a_new.conversation_id)
            .expect("alpha successor");
        assert_eq!(
            alpha_row.group_id.as_deref(),
            Some(backend.group_id.as_str())
        );
        assert_eq!(alpha_row.display_order, 42);

        // Delete parent group `eng` reparents `backend` & `frontend` cleanly to root (`parent = None`).
        let (reparented_children, _unassigned) = run_tx(&store, |tx| {
            Store::delete_group_tx(tx, &eng.group_id, eng.revision, t0 + 12)
        })
        .expect("delete eng");
        assert_eq!(reparented_children, 2);
        let groups = run_tx(&store, Store::list_groups_readonly_tx).expect("list groups");
        assert_eq!(groups.len(), 2);
        assert!(groups.iter().all(|g| g.parent_group_id.is_none()));
        assert!(groups.iter().any(|g| g.group_id == frontend.group_id));

        // Leave removes `group_members` cleanly without FK errors.
        let _ = mb;
        let _ = mc;
        store
            .leave_conversation(&b.conversation_id, t0 + 13)
            .expect("leave beta");
        let snap3 = store
            .read_watch_snapshot_data(50, 20, t0 + 14)
            .expect("snap3");
        assert_eq!(
            snap3
                .groups
                .iter()
                .find(|g| g.group_id == backend.group_id)
                .expect("backend")
                .member_conv_ids
                .len(),
            1
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn v5_confirmations_enforce_surface_separation_binding_and_revoke() {
        let store = Store::open_in_memory().expect("store");
        let t0 = 1_700_000_000;
        let (prompt, created) = store
            .create_or_reuse_pending_confirmation_v5(
                "purge",
                "sha-abc",
                "purge yard",
                "{}",
                &serde_json::json!({"action": "purge", "members": 2, "complete": true}),
                "outside_terminal",
                t0,
                300,
            )
            .expect("create cfm");
        assert!(created);

        // Wrong binding rejected.
        assert!(
            store
                .decide_confirmation_v5(
                    &prompt.confirmation_id,
                    Some("sha-wrong"),
                    ConfirmationDecisionKind::Approve,
                    "companion",
                    999,
                    false,
                    t0 + 1,
                )
                .is_err()
        );

        // Companion can approve outside_terminal request when complete display_json exists.
        let (_, status, surface) = store
            .decide_confirmation_v5(
                &prompt.confirmation_id,
                Some("sha-abc"),
                ConfirmationDecisionKind::Approve,
                "companion",
                999,
                false,
                t0 + 2,
            )
            .expect("approve");
        assert_eq!(status, "confirmed");
        assert_eq!(surface, "companion");

        // Unconsumed `confirmed` grant can still be revoked!
        let (_, rev_status) = store
            .revoke_confirmation_v5(&prompt.confirmation_id, "companion", t0 + 3)
            .expect("revoke");
        assert_eq!(rev_status, "revoked");

        // Low 9: Missing `complete: true` fails closed for Companion AND notifier_banner!
        let (inc_cfm, _) = store
            .create_or_reuse_pending_confirmation_v5(
                "purge",
                "sha-inc",
                "incomplete purge",
                "{}",
                &serde_json::json!({"action": "purge"}),
                "outside_terminal",
                t0 + 3,
                300,
            )
            .expect("create incomplete cfm");
        assert!(
            store
                .decide_confirmation_v5(
                    &inc_cfm.confirmation_id,
                    Some("sha-inc"),
                    ConfirmationDecisionKind::Approve,
                    "companion",
                    999,
                    false,
                    t0 + 4,
                )
                .is_err()
        );

        // High 1: `notifier_banner` MUST refuse `Approve` on `brb_then` (truncated banner),
        // while `Deny` from `notifier_banner` succeeds!
        let (brb_cfm, _) = store
            .create_or_reuse_pending_confirmation_v5(
                "brb_then",
                "sha-brb",
                "brb --then ...",
                "{}",
                &serde_json::json!({"complete": true, "banner_truncated": true, "details": {"then_cmd": "sudo reboot"}}),
                "outside_terminal",
                t0 + 4,
                300,
            )
            .expect("create brb cfm");
        assert!(
            store
                .decide_confirmation_v5(
                    &brb_cfm.confirmation_id,
                    Some("sha-brb"),
                    ConfirmationDecisionKind::Approve,
                    "notifier_banner",
                    999,
                    true,
                    t0 + 5,
                )
                .is_err()
        );
        let (_, deny_st, _) = store
            .decide_confirmation_v5(
                &brb_cfm.confirmation_id,
                Some("sha-brb"),
                ConfirmationDecisionKind::Deny,
                "notifier_banner",
                999,
                true,
                t0 + 6,
            )
            .expect("notifier_banner Deny allowed");
        assert_eq!(deny_st, "denied");

        // Companion CANNOT approve a confirmation that Companion initiated itself!
        let (comp_cfm, _) = store
            .create_or_reuse_pending_confirmation_v5(
                "companion_trust",
                "sha-ct",
                "trust companion",
                "{}",
                &serde_json::json!({"bundle": "CallyardCompanion.app", "complete": true}),
                "companion",
                t0 + 4,
                300,
            )
            .expect("create comp cfm");
        assert!(
            store
                .decide_confirmation_v5(
                    &comp_cfm.confirmation_id,
                    Some("sha-ct"),
                    ConfirmationDecisionKind::Approve,
                    "companion",
                    999,
                    false,
                    t0 + 5,
                )
                .is_err()
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn v4_to_v5_migrates_legacy_operator_idempotency_ops_and_retention_preserves_unread_mailbox() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let db_path = tmp.path().join("v4-h1-h3-m4.db");
        let t0 = 1_790_200_000i64;

        // 1. Seed a populated V4 DB containing a legacy `"operator"` `idempotency_ops` row (`H1`).
        {
            let mut conn = rusqlite::Connection::open(&db_path).expect("open raw v4");
            crate::migrations::init_v4_schema_for_test(&mut conn).expect("init v4");
            conn.execute(
                "INSERT INTO idempotency_ops
                    (caller_principal, op_id, request_digest, result_json, created_at, expires_at)
                 VALUES ('operator', 'legacy-op-1', 'digest-abc', '{\"ok\":\"cached\"}', ?1, ?2)",
                params![t0, t0 + 86_400],
            )
            .expect("seed legacy operator op");
        }

        // 2. Open with V5 migration -> verify legacy row migrated cleanly to `"operator:terminal"`.
        let store = Store::open(&db_path).expect("upgrade to v5");
        let looked = store
            .lookup_idempotency_op::<serde_json::Value>("operator:terminal", "legacy-op-1", t0 + 10)
            .expect("lookup migrated op")
            .expect("migrated op must exist");
        assert_eq!(looked.0, "digest-abc");
        assert_eq!(looked.1, serde_json::json!({"ok": "cached"}));

        // Identical digest replay returns cached value; conflicting digest returns IdempotencyConflict!
        let replay = store
            .execute_idempotent(
                "operator:terminal",
                Some("legacy-op-1"),
                "digest-abc",
                t0 + 11,
                3600,
                |_| -> Result<serde_json::Value, StoreError> {
                    panic!("must replay cached result, not re-execute")
                },
            )
            .expect("identical replay");
        assert!(!replay.is_executed());
        assert_eq!(replay.into_inner(), serde_json::json!({"ok": "cached"}));

        let conflict = store.execute_idempotent(
            "operator:terminal",
            Some("legacy-op-1"),
            "different-digest",
            t0 + 12,
            3600,
            |_| Ok(serde_json::json!({"ok": "nope"})),
        );
        assert!(matches!(
            conflict,
            Err(StoreError::IdempotencyConflict { .. })
        ));

        // 3. `H3`: Retention sweep MUST preserve message body & short_id of unread operator mailbox
        //    entries past the 30-day retention window, then purge cleanly once read!
        let a = store
            .register_session(
                &RegisterSessionParams {
                    harness: "claude".to_string(),
                    profile_ns: "default".to_string(),
                    native_session_id: "sid-zulu".to_string(),
                    root_pid: 2001,
                    harness_version: "2.1".to_string(),
                    sandbox_mode: "sandboxed".to_string(),
                    permission_mode: "default".to_string(),
                    cwd: "/tmp/z".to_string(),
                    git_branch: None,
                    model: None,
                    endpoint_meta: serde_json::json!({}),
                    start_source: None,
                    derived_from_session_id: None,
                    now: t0,
                },
                false,
            )
            .expect("reg zulu");
        let b = store
            .register_session(
                &RegisterSessionParams {
                    harness: "codex".to_string(),
                    profile_ns: "default".to_string(),
                    native_session_id: "sid-alpha".to_string(),
                    root_pid: 2002,
                    harness_version: "0.179".to_string(),
                    sandbox_mode: "sandboxed".to_string(),
                    permission_mode: "default".to_string(),
                    cwd: "/tmp/a".to_string(),
                    git_branch: None,
                    model: None,
                    endpoint_meta: serde_json::json!({}),
                    start_source: None,
                    derived_from_session_id: None,
                    now: t0,
                },
                false,
            )
            .expect("reg alpha");
        let mz = store
            .join_conversation(&a.conversation_id, "zulu", "", false, t0)
            .expect("join zulu");
        let ma = store
            .join_conversation(&b.conversation_id, "alpha", "", false, t0)
            .expect("join alpha");
        let (ep_z, ep_a) = (mz.epoch, ma.epoch);

        // Operator sends request to zulu; zulu replies to operator mailbox.
        let op_msg = run_tx(&store, |tx| {
            Store::create_message_tx(
                tx,
                &CreateMessageParams {
                    sender_conv_id: None,
                    sender_epoch: None,
                    sender_name: "callyard operator".to_string(),
                    msg_type: MessageType::Request,
                    reply_to_msg_id: None,
                    causal_depth: 0,
                    body: "status check".to_string(),
                    recipients: vec![(a.conversation_id.clone(), ep_z, "zulu".to_string())],
                    is_broadcast: false,
                    brb_run_id: None,
                    ttl_secs: None,
                    now: t0,
                },
            )
        })
        .expect("op msg");
        let mailbox_reply = run_tx(&store, |tx| {
            Store::record_reply_tx(
                tx,
                &a.conversation_id,
                ep_z,
                "zulu",
                &op_msg.short_id,
                "critical unread reply body",
                &[],
                None,
                RateLimitPolicy::default(),
                t0 + 1,
            )
        })
        .expect("zulu reply to operator");

        // Sweep 40 days later while unread -> body & short_id MUST survive, and operator reply works!
        let t_old = t0 + 40 * 86_400;
        let _ = store.sweep_retention(t_old).expect("sweep while unread");
        let shown_unread = store
            .load_message_by_short_id(&mailbox_reply.short_id)
            .expect("unread mailbox reply still loadable");
        assert_eq!(
            shown_unread.body.as_deref(),
            Some("critical unread reply body"),
            "H3: unread operator mailbox body must survive retention sweep"
        );
        // Operator can still preview a reply to that surviving unread mailbox entry!
        let prev = run_tx(&store, |tx| {
            Store::preview_operator_reply_tx(tx, &mailbox_reply.short_id, &[])
        })
        .expect("H3: unread reply short_id must not be tombstoned");
        assert_eq!(prev.recipients, vec!["zulu".to_string()]);

        // Mark it read -> next sweep purges body cleanly!
        store
            .mark_operator_reply_read(&mailbox_reply.msg_id, false, t_old + 1)
            .expect("mark read");
        let _ = store.sweep_retention(t_old + 2).expect("sweep after read");
        let shown_read = store
            .load_message_by_short_id(&mailbox_reply.short_id)
            .expect("metadata remains");
        assert!(
            shown_read.body.is_none(),
            "read operator mailbox body should purge once past retention window"
        );

        // 4. `M4`: Single source of truth for group member order vs ungrouped order.
        let _ = ep_a;
        let grp = run_tx(&store, |tx| {
            // Set distinct ungrouped order: alpha=1, zulu=9.
            Store::reorder_groups_and_members_tx(
                tx,
                &[],
                &[
                    (b.conversation_id.clone(), 1),
                    (a.conversation_id.clone(), 9),
                ],
                &[],
                t_old + 10,
            )?;
            let g = Store::create_group_tx(tx, "team", None, "", t_old + 10)?;
            // Assign zulu FIRST (group_members.display_order=0), alpha SECOND (=1).
            Store::set_group_members_tx(
                tx,
                &g.group_id,
                &[a.conversation_id.clone(), b.conversation_id.clone()],
                g.revision,
                &[],
                &[],
                t_old + 11,
            )
        })
        .expect("assign zulu then alpha");
        assert_eq!(
            grp.member_conv_ids,
            vec![a.conversation_id.clone(), b.conversation_id.clone()]
        );
        // `list_members` must reflect `group_members.display_order` (zulu=0 before alpha=1)!
        let members_grouped = store.list_members().expect("list grouped");
        let names_grouped: Vec<&str> = members_grouped.iter().map(|m| m.name.as_str()).collect();
        assert_eq!(
            names_grouped,
            vec!["zulu", "alpha"],
            "M4: grouped roster order must match group_members.display_order"
        );
        // Reorder inside group (alpha=0, zulu=1) and remove from group -> original ungrouped
        // `memberships.display_order` (alpha=1, zulu=9) remains preserved!
        run_tx(&store, |tx| {
            Store::reorder_groups_and_members_tx(
                tx,
                &[],
                &[
                    (b.conversation_id.clone(), 0),
                    (a.conversation_id.clone(), 1),
                ],
                &[(grp.group_id.clone(), grp.revision)],
                t_old + 12,
            )?;
            Store::set_group_members_tx(
                tx,
                &grp.group_id,
                &[],
                grp.revision + 1,
                &[],
                &[],
                t_old + 13,
            )?;
            Ok(())
        })
        .expect("reorder and ungroup");
        let members_ungrouped = store.list_members().expect("list ungrouped");
        let z_ord = members_ungrouped
            .iter()
            .find(|m| m.name == "zulu")
            .expect("zulu")
            .display_order;
        let a_ord = members_ungrouped
            .iter()
            .find(|m| m.name == "alpha")
            .expect("alpha")
            .display_order;
        assert_eq!(
            (a_ord, z_ord),
            (1, 9),
            "M4: grouped reorder must not overwrite ungrouped memberships.display_order"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn tagged_v5_to_v6_upgrade_adds_location_rev_migrates_operator_ops_and_enforces_cross_group_guards()
     {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("tagged-v5.db");
        let t0 = 1_700_060_000_i64;

        // 1. Construct an EXACT tagged `edf12de` V5 database (schema_version=5, NO `location_rev`
        //    column on `attachments`, and legacy `'operator'` `idempotency_ops` row).
        {
            let mut raw = rusqlite::Connection::open(&db_path).expect("raw open");
            crate::migrations::init_tagged_v5_schema_for_test(&mut raw).expect("init tagged v5");
            let has_loc_rev: bool = {
                let mut stmt = raw
                    .prepare("PRAGMA table_info(attachments)")
                    .expect("pragma");
                stmt.query_map([], |r| r.get::<_, String>(1))
                    .expect("map")
                    .any(|c| c.as_deref() == Ok("location_rev"))
            };
            assert!(
                !has_loc_rev,
                "tagged V5 fixture must lack attachments.location_rev before V6 upgrade"
            );
            raw.execute(
                "INSERT INTO idempotency_ops
                    (caller_principal, op_id, request_digest, result_json, created_at, expires_at)
                 VALUES ('operator', 'op-tagged-v5', 'dig-v5', '\"ok\"', ?1, ?2)",
                rusqlite::params![t0, t0 + 3600],
            )
            .expect("insert legacy operator op");
        }

        // 2. Open with `Store::open` -> MUST forward-migrate V5 -> V6 cleanly (`Astra H1 / Opus H-1`)!
        let store = Store::open(&db_path).expect("upgrade tagged v5 -> v6");
        assert_eq!(store.durability().schema_version, 6);
        let replay = store
            .lookup_idempotency_op::<String>("operator:terminal", "op-tagged-v5", t0 + 10)
            .expect("lookup migrated op");
        assert_eq!(
            replay,
            Some(("dig-v5".to_string(), "ok".to_string())),
            "V6 migration must migrate legacy 'operator' idempotency rows on tagged V5 DBs"
        );

        // 3. Registration succeeds on upgraded DB AND metadata-only plugin registration does NOT
        //    bump `location_rev` (`Astra M7 / Opus M-1`)!
        let hook_reg = store
            .register_session(
                &RegisterSessionParams {
                    harness: "claude".to_string(),
                    profile_ns: "default".to_string(),
                    native_session_id: "sid-v6-plug".to_string(),
                    root_pid: 44110,
                    harness_version: "2.1.352".to_string(),
                    sandbox_mode: "sandboxed".to_string(),
                    permission_mode: "default".to_string(),
                    cwd: "/tmp/ws".to_string(),
                    git_branch: None,
                    model: None,
                    endpoint_meta: serde_json::json!({
                        "host_kind": "rex",
                        "host_instance": "rex-1",
                        "host_surface": "pane-1"
                    }),
                    start_source: None,
                    derived_from_session_id: None,
                    now: t0 + 20,
                },
                true,
            )
            .expect("hook register on upgraded v6 db");
        let plugin_reg = store
            .register_plugin_session(
                &RegisterSessionParams {
                    harness: "claude".to_string(),
                    profile_ns: "default".to_string(),
                    native_session_id: "sid-v6-plug".to_string(),
                    root_pid: 44110,
                    harness_version: "2.1.352".to_string(),
                    sandbox_mode: "default".to_string(),
                    permission_mode: "default".to_string(),
                    cwd: "/tmp/ws".to_string(),
                    git_branch: None,
                    model: None,
                    endpoint_meta: serde_json::json!({"plugin": true}),
                    start_source: None,
                    derived_from_session_id: None,
                    now: t0 + 21,
                },
                true,
            )
            .expect("plugin metadata register");
        assert_eq!(
            hook_reg.location_rev, 1,
            "ADR-0012 §7: new attachments on upgraded V6 DB must initialize location_rev to 1"
        );
        assert_eq!(
            plugin_reg.location_rev, hook_reg.location_rev,
            "metadata-only plugin registration must NOT bump location_rev"
        );

        // 4. Cross-group move WITHOUT explicit `expected_members` + `expected_source_group_revisions`
        //    MUST be rejected (`Astra M4`)!
        let ep_a = store
            .join_conversation(&hook_reg.conversation_id, "alpha", "a", false, t0 + 22)
            .expect("join alpha")
            .epoch;
        let (g1, g2) = run_tx(&store, |tx| {
            let g1 = Store::create_group_tx(tx, "team-a", None, "", t0 + 23)?;
            let g2 = Store::create_group_tx(tx, "team-b", None, "", t0 + 23)?;
            // Initial assignment from ungrouped -> team-a succeeds with empty cross-group guards.
            let g1 = Store::set_group_members_tx(
                tx,
                &g1.group_id,
                std::slice::from_ref(&hook_reg.conversation_id),
                g1.revision,
                &[],
                &[],
                t0 + 24,
            )?;
            Ok((g1, g2))
        })
        .expect("setup groups");

        let unguarded_cross_move = run_tx(&store, |tx| {
            Store::set_group_members_tx(
                tx,
                &g2.group_id,
                std::slice::from_ref(&hook_reg.conversation_id),
                g2.revision,
                &[],
                &[],
                t0 + 25,
            )
        });
        assert!(
            unguarded_cross_move.is_err(),
            "Astra M4: cross-group move omitting expected_members/source_group_revisions MUST fail"
        );

        // With complete expected_members + source_group_revisions guards, the cross-group move succeeds!
        run_tx(&store, |tx| {
            Store::set_group_members_tx(
                tx,
                &g2.group_id,
                std::slice::from_ref(&hook_reg.conversation_id),
                g2.revision,
                &[callyard_protocol::ExpectedMemberMove {
                    conversation_id: hook_reg.conversation_id.clone(),
                    expected_epoch: ep_a,
                    expected_source_group_id: Some(g1.group_id.clone()),
                }],
                &[(g1.group_id.clone(), g1.revision)],
                t0 + 26,
            )?;
            Ok(())
        })
        .expect("guarded cross-group move succeeds");
    }
}
