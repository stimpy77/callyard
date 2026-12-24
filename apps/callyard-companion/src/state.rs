//! Headless-testable Companion UI state model & deterministic reducer (`SIDEBAR_DESIGN_SPEC.md`).
//!
//! Encapsulates:
//! - Connection & trust state (`Connecting`, `Connected`, `UntrustedOrRevoked`, `DaemonOffline`).
//! - Anti-misclick `Attention` queue: hover/keyboard-focus ordering freeze, immediate disabling
//!   of obsolete rows, and `400ms` new-row disarm on `Approve`/`Deny` buttons (`ADR-0012` §5).
//! - Hierarchical Group + Roster tree builder and custom ordering.
//! - Two-mode Operator Mail Composer (`NewMessage` Info/Request vs `ReplyTo`) with
//!   `PreviewRecipients` digest staleness guard and unconditional draft preservation (`I7`).
//! - Filtered Stream & Detail Inspector drawer state (restoring filter/selection on `Esc`,
//!   copying bare short IDs per `ADR-0003` while rendering `#short_id`).
//! - `conversation_id`-keyed 2D Switchboard Traffic Graph pulse ledger (immune to renames!).

use std::collections::{HashMap, HashSet, VecDeque};

use callyard_protocol::{
    AlertRecordView, ConfirmationDetailView, ConfirmationSummaryView, EventLogEntry,
    EventStreamPacket, GroupSummary, GuardrailMode, MemberSummary, MessageType,
    OperatorMailboxEntryView, OwedObligationView, RecipientDeliveryView, RecipientPreviewView,
    WatchSnapshot,
};

use crate::theme::ThemeId;
use crate::tray::{TrayAttentionEntry, TrayViewModel};

/// Maximum live events retained in the Companion stream ring buffer.
pub const MAX_STREAM_EVENTS: usize = 512;

/// Brief safety window (ms) during which newly inserted `Approve`/`Deny` buttons stay disarmed.
pub const ATTENTION_NEW_ROW_DISARM_MS: u64 = 400;

/// Live connection state between Companion and the local headless `callyard` daemon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectionState {
    Connecting,
    Connected,
    UntrustedOrRevoked {
        reason: String,
    },
    DaemonOffline {
        reason: String,
        last_snapshot_at: Option<i64>,
    },
}

/// Active primary tab in single-column modes (`300–679px`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ActiveTab {
    #[default]
    Roster,
    Stream,
    /// Dedicated Graph tab activated in compact narrow (`300–319px`) mode so the canvas isn't cramped.
    Graph,
}

/// Stream filter chips (`SIDEBAR_DESIGN_SPEC.md` §4.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StreamFilter {
    #[default]
    All,
    Messages,
    Alerts,
    Owed,
    OperatorReplies,
    System,
}

impl StreamFilter {
    pub const ALL: [Self; 6] = [
        Self::All,
        Self::Messages,
        Self::Alerts,
        Self::Owed,
        Self::OperatorReplies,
        Self::System,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::Messages => "Messages",
            Self::Alerts => "Alerts",
            Self::Owed => "Owed",
            Self::OperatorReplies => "Replies",
            Self::System => "System",
        }
    }

    pub fn matches(self, kind: &str) -> bool {
        match self {
            Self::All => true,
            Self::Messages => matches!(
                kind,
                "message_sent"
                    | "message_replied"
                    | "delivery_attempting"
                    | "delivery_accepted"
                    | "delivery_unknown"
            ),
            Self::Alerts => kind.starts_with("alert_"),
            Self::Owed => kind == "obligation_owed" || kind == "owed_reminder_enqueued",
            Self::OperatorReplies => kind == "operator_reply_received",
            Self::System => matches!(
                kind,
                "member_joined"
                    | "member_left"
                    | "member_renamed"
                    | "member_dnd_changed"
                    | "group_changed"
                    | "yard_paused"
                    | "yard_resumed"
                    | "guardrails_changed"
                    | "confirmation_created"
                    | "confirmation_resolved"
                    | "brb_started"
                    | "brb_replied"
                    | "brb_cancelled"
                    | "companion_trust_updated"
            ),
        }
    }
}

/// Explicit two-mode Operator Mail Composer (`SIDEBAR_DESIGN_SPEC.md` §4.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ComposerMode {
    NewMessage {
        msg_type: MessageType,
    },
    ReplyTo {
        short_id: String,
        parent_sender: String,
        effective_recipients: Vec<String>,
    },
}

impl Default for ComposerMode {
    fn default() -> Self {
        Self::NewMessage {
            msg_type: MessageType::Request,
        }
    }
}

/// Unified `Attention` item category (`SIDEBAR_DESIGN_SPEC.md` §4.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttentionKind {
    Confirmation(ConfirmationSummaryView),
    OperatorReply(OperatorMailboxEntryView),
    Alert(AlertRecordView),
    WaitingApproval(MemberSummary),
    OwedRequest(OwedObligationView),
    BrbDecision {
        run_id: String,
        short_id: String,
        reason: String,
    },
}

/// One row in the pinned `Attention` queue with anti-misclick tracking metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttentionRow {
    pub key: String,
    pub title: String,
    pub subtitle: String,
    pub badge: String,
    pub is_urgent: bool,
    pub first_seen_ms: u64,
    /// `true` if the row disappeared from live broker state while the user's pointer/focus was
    /// freezing visual order — its action buttons MUST disable immediately!
    pub obsolete: bool,
    pub kind: AttentionKind,
}

impl AttentionRow {
    pub const fn is_disarmed(&self, now_ms: u64) -> bool {
        matches!(self.kind, AttentionKind::Confirmation(_))
            && now_ms.saturating_sub(self.first_seen_ms) < ATTENTION_NEW_ROW_DISARM_MS
    }
}

/// Traffic pulse kind visualized on the 2D Metal Switchboard Canvas (`SIDEBAR_DESIGN_SPEC.md` §4.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrafficKind {
    Info,
    Request,
    Reply,
    OperatorReply,
    Alert,
    DeliveryUnknown,
}

/// One live traffic pulse strictly keyed by `conversation_id` (immune to member renames!).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrafficPulse {
    pub id: String,
    /// `None` represents the central `OPERATOR` hub.
    pub from_conv_id: Option<String>,
    /// Destination `conversation_id`s (empty => targets the `OPERATOR` hub).
    pub to_conv_ids: Vec<String>,
    pub is_group_wave: bool,
    pub kind: TrafficKind,
    pub short_id: Option<String>,
    pub started_at_ms: u64,
    pub duration_ms: u64,
}

/// Slow-reader sequence gap indicator (`Codex #7`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GapNotice {
    pub dropped_count: usize,
    pub first_missed_seq: i64,
    pub last_missed_seq: i64,
}

/// Inline feedback toast / action notice (e.g. `FocusMember` outcome with copyable `resume_cmd`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionNotice {
    pub level: NoticeLevel,
    pub message: String,
    pub copyable_cmd: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoticeLevel {
    Info,
    Warning,
    Error,
}

/// Loaded message detail stored inside the Inspector Drawer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedMessageDetail {
    pub short_id: String,
    pub sender_name: String,
    pub msg_type: MessageType,
    pub body: Option<String>,
    pub deliveries: Vec<RecipientDeliveryView>,
}

/// Detail Inspector drawer content tracked by stable ID (`SIDEBAR_DESIGN_SPEC.md` §4.5).
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InspectedDetail {
    Message {
        short_id: String,
        loaded: Option<LoadedMessageDetail>,
        error: Option<String>,
    },
    Alert(AlertRecordView),
    OperatorReply(OperatorMailboxEntryView),
}

/// Inline group creation/rename dialog state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroupDialogMode {
    Create {
        parent_group_id: Option<String>,
        parent_name: Option<String>,
    },
    Rename {
        group_id: String,
        current_name: String,
        expected_revision: i64,
    },
    MoveMember {
        conversation_id: String,
        member_name: String,
    },
    MoveGroup {
        group_id: String,
        group_name: String,
        expected_revision: i64,
    },
}

/// Flattened row of the hierarchical Groups & Roster tree for deterministic rendering and keyboard nav.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RosterTreeNode {
    Group {
        group: GroupSummary,
        depth: usize,
        active_count: usize,
        offline_count: usize,
        collapsed: bool,
    },
    Member {
        member: MemberSummary,
        depth: usize,
    },
}

/// Complete, pure, headless-testable state for Callyard Companion Phase A.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone)]
pub struct CompanionState {
    pub theme: ThemeId,
    pub reduce_motion: bool,
    pub connection: ConnectionState,
    pub capabilities: Vec<String>,
    pub snapshot: Option<WatchSnapshot>,
    pub last_snapshot_at: Option<i64>,
    pub events: VecDeque<EventLogEntry>,
    pub gap_notice: Option<GapNotice>,

    // Layout & navigation
    pub active_tab: ActiveTab,
    pub canvas_collapsed: bool,
    pub attention_collapsed: bool,
    pub header_overflow_open: bool,
    pub palette_open: bool,
    pub collapsed_groups: HashSet<String>,

    // Anti-misclick Attention engine (`M1`: freeze on hover OR keyboard focus, 400ms modal disarm & obsolescence)
    pub attention_rows: Vec<AttentionRow>,
    pub attention_first_seen: HashMap<String, u64>,
    pub attention_hovered: bool,
    pub attention_focused: bool,
    pub attention_frozen: bool,
    pub active_confirmation_detail: Option<ConfirmationDetailView>,
    pub modal_opened_at_ms: u64,
    pub modal_obsolete: bool,
    pub confirmation_detail_error: Option<String>,

    // Selection & Composer (draft preserved unconditionally; `M4` reuses `pending_send_op_id`, `L8` tracks preview_failed!)
    pub selected_member_conv_id: Option<String>,
    pub selected_group_id: Option<String>,
    pub composer_mode: ComposerMode,
    pub target_tokens: Vec<String>,
    pub recipient_preview: Option<RecipientPreviewView>,
    pub preview_failed: bool,
    pub preview_stale_notice: Option<String>,
    pub draft_text: String,
    pub composer_sending: bool,
    pub pending_send_op_id: Option<String>,
    pub pending_send_draft: Option<String>,
    pub uncertain_op_id: Option<String>,
    pub composer_error: Option<String>,

    // Stream & Inspector
    pub stream_filter: StreamFilter,
    pub stream_search: String,
    pub inspected: Option<InspectedDetail>,

    // Group CRUD inline dialog
    pub group_dialog: Option<GroupDialogMode>,

    // 2D Switchboard Traffic Graph pulses (keyed strictly by conversation_id)
    pub traffic_pulses: Vec<TrafficPulse>,

    // Non-destructive action notice (FocusMember outcome, copy confirmation, etc.)
    pub notice: Option<ActionNotice>,
}

impl Default for CompanionState {
    fn default() -> Self {
        Self::new(ThemeId::default(), false)
    }
}

impl CompanionState {
    pub fn new(theme: ThemeId, reduce_motion: bool) -> Self {
        Self {
            theme,
            reduce_motion,
            connection: ConnectionState::Connecting,
            capabilities: Vec::new(),
            snapshot: None,
            last_snapshot_at: None,
            events: VecDeque::with_capacity(MAX_STREAM_EVENTS),
            gap_notice: None,
            active_tab: ActiveTab::Roster,
            canvas_collapsed: false,
            attention_collapsed: false,
            header_overflow_open: false,
            palette_open: false,
            collapsed_groups: HashSet::new(),
            attention_rows: Vec::new(),
            attention_first_seen: HashMap::new(),
            attention_hovered: false,
            attention_focused: false,
            attention_frozen: false,
            active_confirmation_detail: None,
            modal_opened_at_ms: 0,
            modal_obsolete: false,
            confirmation_detail_error: None,
            selected_member_conv_id: None,
            selected_group_id: None,
            composer_mode: ComposerMode::default(),
            target_tokens: Vec::new(),
            recipient_preview: None,
            preview_failed: false,
            preview_stale_notice: None,
            draft_text: String::new(),
            composer_sending: false,
            pending_send_op_id: None,
            pending_send_draft: None,
            uncertain_op_id: None,
            composer_error: None,
            stream_filter: StreamFilter::All,
            stream_search: String::new(),
            inspected: None,
            group_dialog: None,
            traffic_pulses: Vec::new(),
            notice: None,
        }
    }

    /// Returns the broker-authoritative total `Attention` count (accurate even when truncated).
    pub fn attention_total_count(&self) -> usize {
        self.snapshot
            .as_ref()
            .map_or(0, |s| s.attention_total_count)
    }

    /// Applies an authoritative `WatchSnapshot`, merging `recent_events` into the 512-event ring
    /// by `seq` (preserving full history & canvas animations, `M9`), updating or obsoleting any
    /// open confirmation modal (`M1`), and respecting hover/focus anti-misclick protection!
    pub fn apply_snapshot(
        &mut self,
        fresh: WatchSnapshot,
        capabilities: Vec<String>,
        clear_gap: bool,
        now_ms: u64,
        wall_secs: i64,
    ) {
        if !capabilities.is_empty() {
            self.capabilities = capabilities;
        }
        let prev_max_seq = self.events.back().map_or(0, |e| e.seq);
        let mut by_seq: std::collections::BTreeMap<i64, EventLogEntry> =
            self.events.drain(..).map(|e| (e.seq, e)).collect();
        let mut newly_seen_for_pulse = Vec::new();
        for ev in &fresh.recent_events {
            if prev_max_seq > 0 && ev.seq > prev_max_seq && !by_seq.contains_key(&ev.seq) {
                newly_seen_for_pulse.push(ev.clone());
            }
            by_seq.insert(ev.seq, ev.clone());
        }
        while by_seq.len() > MAX_STREAM_EVENTS {
            if let Some(first_key) = by_seq.keys().next().copied() {
                by_seq.remove(&first_key);
            } else {
                break;
            }
        }
        self.events.extend(by_seq.into_values());

        // Update or mark obsolete any open confirmation detail modal (`M1`).
        if let Some(ref mut detail) = self.active_confirmation_detail {
            if let Some(sum) = fresh
                .pending_confirmations
                .iter()
                .find(|c| c.confirmation_id == detail.confirmation_id)
            {
                detail.status.clone_from(&sum.status);
                detail.approver_surface.clone_from(&sum.approver_surface);
                self.modal_obsolete = false;
            } else {
                detail.status = "obsolete".to_string();
                self.modal_obsolete = true;
            }
        }

        self.snapshot = Some(fresh);
        self.last_snapshot_at = Some(wall_secs);
        self.connection = ConnectionState::Connected;
        if clear_gap {
            self.gap_notice = None;
        }
        for ev in &newly_seen_for_pulse {
            self.record_traffic_pulse(ev, now_ms);
        }
        self.rebuild_attention_rows(now_ms);
    }

    /// Returns `true` while an open confirmation detail modal is inside its 400ms safety disarm window (`M1`).
    pub const fn is_modal_disarmed(&self, now_ms: u64) -> bool {
        self.active_confirmation_detail.is_some()
            && now_ms.saturating_sub(self.modal_opened_at_ms) < ATTENTION_NEW_ROW_DISARM_MS
    }

    /// Updates Attention pointer hover freeze (`M1`).
    pub fn set_attention_hovered(&mut self, hovered: bool, now_ms: u64) {
        self.attention_hovered = hovered;
        self.set_attention_frozen(self.attention_hovered || self.attention_focused, now_ms);
    }

    /// Updates Attention keyboard focus freeze (`M1`).
    pub fn set_attention_focused(&mut self, focused: bool, now_ms: u64) {
        self.attention_focused = focused;
        self.set_attention_frozen(self.attention_hovered || self.attention_focused, now_ms);
    }

    /// Applies a single live `EventStreamPacket`, discarding obsolete `seq <= latest_seq` packets
    /// and spawning 2D Switchboard Canvas traffic pulses strictly keyed by `conversation_id`!
    pub fn apply_packet(&mut self, packet: EventStreamPacket, now_ms: u64) {
        match packet {
            EventStreamPacket::Event(ev) => {
                if let Some(ref mut snap) = self.snapshot {
                    if ev.seq <= snap.latest_seq {
                        return;
                    }
                    snap.latest_seq = ev.seq;
                    match ev.event_kind.as_str() {
                        "yard_paused" => {
                            snap.paused = true;
                            snap.paused_reason = ev
                                .payload
                                .get("reason")
                                .and_then(|v| v.as_str())
                                .map(ToString::to_string);
                        }
                        "yard_resumed" => {
                            snap.paused = false;
                            snap.paused_reason = None;
                        }
                        "alerts_mute_changed" => {
                            if let Some(m) =
                                ev.payload.get("muted").and_then(serde_json::Value::as_bool)
                            {
                                snap.alerts_muted = m;
                            }
                            snap.alerts_muted_until = ev
                                .payload
                                .get("muted_until")
                                .and_then(serde_json::Value::as_i64);
                        }
                        _ => {}
                    }
                }
                self.record_traffic_pulse(&ev, now_ms);
                if self.events.len() == MAX_STREAM_EVENTS {
                    self.events.pop_front();
                }
                self.events.push_back(ev);
            }
            EventStreamPacket::Gap {
                dropped_count,
                first_missed_seq,
                last_missed_seq,
            } => {
                if let Some(ref mut snap) = self.snapshot
                    && last_missed_seq > snap.latest_seq
                {
                    snap.latest_seq = last_missed_seq;
                }
                self.gap_notice = Some(GapNotice {
                    dropped_count,
                    first_missed_seq,
                    last_missed_seq,
                });
            }
            EventStreamPacket::Keepalive { .. } => {}
        }
    }

    pub fn set_untrusted(&mut self, reason: String) {
        self.connection = ConnectionState::UntrustedOrRevoked { reason };
        self.composer_sending = false;
    }

    pub fn set_offline(&mut self, reason: String) {
        self.connection = ConnectionState::DaemonOffline {
            reason,
            last_snapshot_at: self.last_snapshot_at,
        };
        self.composer_sending = false;
    }

    /// Toggles anti-misclick `Attention` ordering freeze (set while hovering or focused inside `Attention`).
    /// When unfreezing, immediately reconciles to fresh live ordering!
    pub fn set_attention_frozen(&mut self, frozen: bool, now_ms: u64) {
        self.attention_frozen = frozen;
        if !frozen {
            self.rebuild_attention_rows(now_ms);
        }
    }

    /// Rebuilds the unified `Attention` queue from durable `WatchSnapshot` state while enforcing
    /// anti-misclick hover/focus order freeze (`SIDEBAR_DESIGN_SPEC.md` §4.1)!
    #[allow(clippy::too_many_lines)]
    pub fn rebuild_attention_rows(&mut self, now_ms: u64) {
        let Some(ref snap) = self.snapshot else {
            self.attention_rows.clear();
            return;
        };

        let mut fresh_rows: Vec<AttentionRow> = Vec::new();
        let mut push_row = |key: String,
                            title: String,
                            subtitle: String,
                            badge: String,
                            is_urgent: bool,
                            kind: AttentionKind| {
            let first_seen = *self
                .attention_first_seen
                .entry(key.clone())
                .or_insert(now_ms);
            fresh_rows.push(AttentionRow {
                key,
                title,
                subtitle,
                badge,
                is_urgent,
                first_seen_ms: first_seen,
                obsolete: false,
                kind,
            });
        };

        // 1. Pending & approved-unconsumed OOB confirmations (highest priority).
        for c in &snap.pending_confirmations {
            let badge = if c.status == "confirmed" {
                "APPROVED · WAITING".to_string()
            } else {
                "CONFIRM".to_string()
            };
            push_row(
                format!("cfm:{}", c.confirmation_id),
                format!("{} ({})", c.action_kind, c.confirmation_id),
                c.summary_preview.clone(),
                badge,
                true,
                AttentionKind::Confirmation(c.clone()),
            );
        }

        // 2. Active `brb` run awaiting operator go-ahead.
        if let Some(ref brb) = snap.active_brb
            && matches!(
                brb.status,
                callyard_protocol::BrbRunStatus::AwaitingOperator
                    | callyard_protocol::BrbRunStatus::Active
            )
        {
            push_row(
                format!("brb:{}", brb.run_id),
                format!("Planned restart #{}", brb.short_id),
                brb.reason.clone(),
                "BRB".to_string(),
                true,
                AttentionKind::BrbDecision {
                    run_id: brb.run_id.clone(),
                    short_id: brb.short_id.clone(),
                    reason: brb.reason.clone(),
                },
            );
        }

        // 3. Undismissed alerts (urgent first).
        for a in &snap.recent_alerts {
            if a.dismissed_at.is_some() {
                continue;
            }
            let is_urgent = a.urgency.eq_ignore_ascii_case("urgent");
            push_row(
                format!("alert:{}", a.alert_id),
                format!("@{} alert", a.sender_name),
                a.message.clone(),
                if is_urgent {
                    "URGENT".to_string()
                } else {
                    "ALERT".to_string()
                },
                is_urgent,
                AttentionKind::Alert(a.clone()),
            );
        }

        // 4. Unread operator mailbox replies (`B5`).
        for r in &snap.operator_mailbox {
            if r.read_at.is_some() || r.dismissed_at.is_some() {
                continue;
            }
            push_row(
                format!("reply:{}", r.msg_id),
                format!("@{} replied #{}", r.sender_name, r.short_id),
                r.body_preview.clone(),
                "REPLY".to_string(),
                false,
                AttentionKind::OperatorReply(r.clone()),
            );
        }

        // 5. Sessions actively waiting for tool approval.
        for m in &snap.members {
            if m.attachment_state.eq_ignore_ascii_case("waiting_approval") {
                push_row(
                    format!("approval:{}", m.conversation_id),
                    format!("@{} waiting for approval", m.name),
                    format!("{} · {}", m.harness, m.cwd),
                    "APPROVAL".to_string(),
                    true,
                    AttentionKind::WaitingApproval(m.clone()),
                );
            }
        }

        // 6. Open Type-2 owed requests.
        for o in &snap.open_owed {
            let sender_disp = if o.sender_name.contains(' ') {
                o.sender_name.clone()
            } else {
                format!("@{}", o.sender_name)
            };
            push_row(
                format!("owed:{}:{}", o.msg_id, o.recipient_conv_id),
                format!("@{} owes {sender_disp} (#{})", o.recipient_name, o.short_id),
                o.body_preview.clone(),
                "OWED".to_string(),
                false,
                AttentionKind::OwedRequest(o.clone()),
            );
        }

        if self.attention_frozen && !self.attention_rows.is_empty() {
            // Preserve exact visual positions of existing rows so nothing slides under the user's
            // pointer/focus; mark vanished rows `obsolete = true` so their buttons disable IMMEDIATELY!
            let mut by_key: HashMap<String, AttentionRow> =
                fresh_rows.into_iter().map(|r| (r.key.clone(), r)).collect();
            let mut next = Vec::with_capacity(self.attention_rows.len() + by_key.len());
            for prev in &self.attention_rows {
                if let Some(updated) = by_key.remove(&prev.key) {
                    next.push(updated);
                } else {
                    let mut stale = prev.clone();
                    stale.obsolete = true;
                    next.push(stale);
                }
            }
            // Append newly arriving rows strictly at the bottom while frozen so existing rows stay still.
            for (_, new_row) in by_key {
                next.push(new_row);
            }
            self.attention_rows = next;
        } else {
            let live_keys: HashSet<&str> = fresh_rows.iter().map(|r| r.key.as_str()).collect();
            self.attention_first_seen
                .retain(|k, _| live_keys.contains(k.as_str()));
            self.attention_rows = fresh_rows;
        }
    }

    /// Builds the flattened hierarchical Groups & Roster tree (`parent_group_id` -> `display_order` -> `name`).
    #[allow(clippy::too_many_lines, clippy::items_after_statements)]
    pub fn build_roster_tree(&self) -> Vec<RosterTreeNode> {
        let Some(ref snap) = self.snapshot else {
            return Vec::new();
        };

        let mut members_by_group: HashMap<Option<&str>, Vec<&MemberSummary>> = HashMap::new();
        for m in &snap.members {
            members_by_group
                .entry(m.group_id.as_deref())
                .or_default()
                .push(m);
        }
        for list in members_by_group.values_mut() {
            list.sort_by(|a, b| {
                a.display_order
                    .cmp(&b.display_order)
                    .then_with(|| a.name.cmp(&b.name))
            });
        }

        let mut children_by_parent: HashMap<Option<&str>, Vec<&GroupSummary>> = HashMap::new();
        for g in &snap.groups {
            children_by_parent
                .entry(g.parent_group_id.as_deref())
                .or_default()
                .push(g);
        }
        for list in children_by_parent.values_mut() {
            list.sort_by(|a, b| {
                a.display_order
                    .cmp(&b.display_order)
                    .then_with(|| a.name.cmp(&b.name))
            });
        }

        fn count_recursive<'a>(
            gid: &'a str,
            children_by_parent: &HashMap<Option<&'a str>, Vec<&'a GroupSummary>>,
            members_by_group: &HashMap<Option<&'a str>, Vec<&'a MemberSummary>>,
            depth_guard: usize,
        ) -> (usize, usize) {
            if depth_guard > 8 {
                return (0, 0);
            }
            let mut active = 0usize;
            let mut offline = 0usize;
            if let Some(mems) = members_by_group.get(&Some(gid)) {
                for m in mems {
                    if m.status == "active" {
                        active += 1;
                    } else {
                        offline += 1;
                    }
                }
            }
            if let Some(kids) = children_by_parent.get(&Some(gid)) {
                for k in kids {
                    let (a, o) = count_recursive(
                        &k.group_id,
                        children_by_parent,
                        members_by_group,
                        depth_guard + 1,
                    );
                    active += a;
                    offline += o;
                }
            }
            (active, offline)
        }

        fn emit_subtree<'a>(
            parent: Option<&'a str>,
            depth: usize,
            children_by_parent: &HashMap<Option<&'a str>, Vec<&'a GroupSummary>>,
            members_by_group: &HashMap<Option<&'a str>, Vec<&'a MemberSummary>>,
            collapsed_groups: &HashSet<String>,
            out: &mut Vec<RosterTreeNode>,
        ) {
            if depth > 8 {
                return;
            }
            if let Some(groups) = children_by_parent.get(&parent) {
                for g in groups {
                    let (active_count, offline_count) =
                        count_recursive(&g.group_id, children_by_parent, members_by_group, 0);
                    let collapsed = collapsed_groups.contains(&g.group_id);
                    out.push(RosterTreeNode::Group {
                        group: (*g).clone(),
                        depth,
                        active_count,
                        offline_count,
                        collapsed,
                    });
                    if !collapsed {
                        if let Some(mems) = members_by_group.get(&Some(g.group_id.as_str())) {
                            for m in mems {
                                out.push(RosterTreeNode::Member {
                                    member: (*m).clone(),
                                    depth: depth + 1,
                                });
                            }
                        }
                        emit_subtree(
                            Some(g.group_id.as_str()),
                            depth + 1,
                            children_by_parent,
                            members_by_group,
                            collapsed_groups,
                            out,
                        );
                    }
                }
            }
        }

        let mut out = Vec::new();
        emit_subtree(
            None,
            0,
            &children_by_parent,
            &members_by_group,
            &self.collapsed_groups,
            &mut out,
        );
        // Append ungrouped sessions cleanly at root level ordered by `display_order, name`.
        if let Some(ungrouped) = members_by_group.get(&None) {
            for m in ungrouped {
                out.push(RosterTreeNode::Member {
                    member: (*m).clone(),
                    depth: 0,
                });
            }
        }
        out
    }

    /// Selects a single member for direct 1:1 Operator Mail targeting.
    pub fn select_member_target(&mut self, member: &MemberSummary) {
        self.selected_member_conv_id = Some(member.conversation_id.clone());
        self.selected_group_id = None;
        self.composer_mode = ComposerMode::NewMessage {
            msg_type: match self.composer_mode {
                ComposerMode::NewMessage { msg_type } => msg_type,
                ComposerMode::ReplyTo { .. } => MessageType::Request,
            },
        };
        self.target_tokens = vec![format!("@{}", member.name)];
        self.preview_stale_notice = None;
        self.composer_error = None;
    }

    /// Selects a hierarchical group for Operator Mail targeting.
    pub fn select_group_target(&mut self, group: &GroupSummary) {
        self.selected_group_id = Some(group.group_id.clone());
        self.selected_member_conv_id = None;
        self.composer_mode = ComposerMode::NewMessage {
            msg_type: match self.composer_mode {
                ComposerMode::NewMessage { msg_type } => msg_type,
                ComposerMode::ReplyTo { .. } => MessageType::Request,
            },
        };
        self.target_tokens = vec![format!("@{}", group.name)];
        self.preview_stale_notice = None;
        self.composer_error = None;
    }

    /// Switches Composer into explicit `Reply to #short_id` mode (`SIDEBAR_DESIGN_SPEC.md` §4.3).
    pub fn prime_reply_mode(
        &mut self,
        short_id: String,
        parent_sender: String,
        effective_recipients: Vec<String>,
    ) {
        self.composer_mode = ComposerMode::ReplyTo {
            short_id,
            parent_sender,
            effective_recipients,
        };
        self.pending_send_op_id = None;
        self.preview_stale_notice = None;
        self.composer_error = None;
    }

    /// Cleans transient window-scoped flags before persisting `CompanionState` across sidebar
    /// hide/close (`Round 2 Medium 2`):
    /// - Converts any in-flight `composer_sending` into an uncertain op (so reopening never sticks
    ///   permanently on `"Sending…"`).
    /// - Clears `attention_hovered` and `attention_focused` so stale hover/focus never keeps
    ///   Attention permanently frozen on reopen.
    pub fn sanitize_for_window_hide(&mut self, now_ms: u64) {
        if self.composer_sending {
            self.composer_sending = false;
            if let Some(op_id) = self.pending_send_op_id.clone() {
                self.uncertain_op_id = Some(op_id);
                self.composer_error = Some(
                    "Sidebar closed while send was in flight; check op status before retrying."
                        .to_string(),
                );
            }
        }
        self.attention_hovered = false;
        self.attention_focused = false;
        self.set_attention_frozen(false, now_ms);
    }

    /// Records a stale-recipient-preview failure WITHOUT ever wiping `self.draft_text`!
    pub fn mark_preview_changed_and_preserve_draft(
        &mut self,
        updated_preview: Option<RecipientPreviewView>,
    ) {
        self.composer_sending = false;
        self.recipient_preview = updated_preview;
        self.preview_stale_notice = Some(
            "Target preview changed — refreshed recipients; review and send again.".to_string(),
        );
    }

    /// Records an uncertain send outcome WITHOUT ever wiping `self.draft_text` or `pending_send_op_id` (`M4`)!
    pub fn mark_send_uncertain(&mut self, op_id: String, reason: String) {
        self.composer_sending = false;
        self.pending_send_op_id = Some(op_id.clone());
        self.uncertain_op_id = Some(op_id);
        self.composer_error = Some(reason);
    }

    /// Returns whether the Send button should be enabled (`SIDEBAR_DESIGN_SPEC.md` §§4.2–4.3, `L8`).
    pub fn can_submit_composer(&self) -> bool {
        if !matches!(self.connection, ConnectionState::Connected)
            || self.composer_sending
            || self.uncertain_op_id.is_some()
            || self.draft_text.trim().is_empty()
        {
            return false;
        }
        match self.composer_mode {
            ComposerMode::ReplyTo { .. } => true,
            ComposerMode::NewMessage { .. } => {
                if self.target_tokens.is_empty() || self.preview_failed {
                    return false;
                }
                // Disabled while preview is still in flight (`None`), when preview failed, or at
                // 0 total targets (`0 active, 0 offline`) so sends always carry an authoritative
                // digest (`SIDEBAR_DESIGN_SPEC.md` §§4.2–4.3, `L8`).
                self.recipient_preview
                    .as_ref()
                    .is_some_and(|p| p.total_count > 0)
            }
        }
    }

    /// Filters live stream events by active chip & search term.
    pub fn filtered_events(&self) -> Vec<&EventLogEntry> {
        let q = self.stream_search.trim().to_ascii_lowercase();
        self.events
            .iter()
            .rev()
            .filter(|ev| self.stream_filter.matches(&ev.event_kind))
            .filter(|ev| {
                if q.is_empty() {
                    return true;
                }
                ev.event_kind.to_ascii_lowercase().contains(&q)
                    || ev.payload.to_string().to_ascii_lowercase().contains(&q)
            })
            .collect()
    }

    /// Records a `conversation_id`-keyed animated traffic pulse for the 2D Metal Switchboard Canvas.
    #[allow(clippy::too_many_lines)]
    pub fn record_traffic_pulse(&mut self, ev: &EventLogEntry, now_ms: u64) {
        let duration_ms = if self.reduce_motion { 1500 } else { 700 };
        let short_id = ev
            .payload
            .get("short_id")
            .and_then(|v| v.as_str())
            .map(ToString::to_string);
        let from_conv = ev
            .payload
            .get("sender_conv_id")
            .and_then(|v| v.as_str())
            .map(ToString::to_string);
        let to_convs: Vec<String> = ev
            .payload
            .get("recipient_conv_ids")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str().map(ToString::to_string))
                    .collect()
            })
            .unwrap_or_default();

        let pulse = match ev.event_kind.as_str() {
            "message_sent" => {
                let mt = ev
                    .payload
                    .get("msg_type")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(1);
                let is_group = to_convs.len() > 1
                    || ev
                        .payload
                        .get("group_names")
                        .and_then(|v| v.as_array())
                        .is_some_and(|a| !a.is_empty());
                Some(TrafficPulse {
                    id: format!("ev-{}", ev.seq),
                    from_conv_id: from_conv,
                    to_conv_ids: to_convs,
                    is_group_wave: is_group,
                    kind: if mt == 2 {
                        TrafficKind::Request
                    } else {
                        TrafficKind::Info
                    },
                    short_id,
                    started_at_ms: now_ms,
                    duration_ms,
                })
            }
            "message_replied" => Some(TrafficPulse {
                id: format!("ev-{}", ev.seq),
                from_conv_id: from_conv,
                to_conv_ids: to_convs,
                is_group_wave: false,
                kind: TrafficKind::Reply,
                short_id,
                started_at_ms: now_ms,
                duration_ms,
            }),
            "operator_reply_received" => Some(TrafficPulse {
                id: format!("ev-{}", ev.seq),
                from_conv_id: from_conv,
                to_conv_ids: Vec::new(), // Empty => routes into central OPERATOR hub!
                is_group_wave: false,
                kind: TrafficKind::OperatorReply,
                short_id,
                started_at_ms: now_ms,
                duration_ms,
            }),
            "alert_sent" => Some(TrafficPulse {
                id: format!("ev-{}", ev.seq),
                from_conv_id: from_conv,
                to_conv_ids: Vec::new(),
                is_group_wave: false,
                kind: TrafficKind::Alert,
                short_id: ev
                    .payload
                    .get("alert_id")
                    .and_then(|v| v.as_str())
                    .map(ToString::to_string),
                started_at_ms: now_ms,
                duration_ms,
            }),
            "delivery_unknown" => {
                let target = ev
                    .payload
                    .get("recipient_conv_id")
                    .and_then(|v| v.as_str())
                    .map(ToString::to_string);
                Some(TrafficPulse {
                    id: format!("ev-{}", ev.seq),
                    from_conv_id: None,
                    to_conv_ids: target.into_iter().collect(),
                    is_group_wave: false,
                    kind: TrafficKind::DeliveryUnknown,
                    short_id,
                    started_at_ms: now_ms,
                    duration_ms,
                })
            }
            _ => None,
        };

        if let Some(p) = pulse {
            self.traffic_pulses.push(p);
            if self.traffic_pulses.len() > 32 {
                let excess = self.traffic_pulses.len() - 32;
                self.traffic_pulses.drain(0..excess);
            }
        }
        self.prune_expired_pulses(now_ms);
    }

    pub fn prune_expired_pulses(&mut self, now_ms: u64) {
        self.traffic_pulses
            .retain(|p| now_ms.saturating_sub(p.started_at_ms) <= p.duration_ms + 300);
    }

    /// Formats a copyable CLI command using BARE short IDs per `ADR-0003` (never `#short_id`!).
    pub fn copyable_show_command(short_id: &str) -> String {
        let bare = short_id.trim().trim_start_matches('#');
        format!("callyard show {bare}")
    }

    /// Projects current state into the OS menu bar [`TrayViewModel`].
    pub fn to_tray_view_model(&self, sidebar_visible: bool, sliver_visible: bool) -> TrayViewModel {
        let top_attention: Vec<TrayAttentionEntry> = self
            .attention_rows
            .iter()
            .filter(|r| !r.obsolete)
            .take(6)
            .map(|r| {
                let (id, is_confirmation) = match &r.kind {
                    AttentionKind::Confirmation(c) => (c.confirmation_id.clone(), true),
                    _ => (r.key.clone(), false),
                };
                TrayAttentionEntry {
                    id,
                    label: r.title.clone(),
                    is_confirmation,
                }
            })
            .collect();

        TrayViewModel {
            attention_count: self.attention_total_count(),
            top_attention,
            daemon_connected: matches!(self.connection, ConnectionState::Connected),
            untrusted: matches!(self.connection, ConnectionState::UntrustedOrRevoked { .. }),
            member_count: self.snapshot.as_ref().map_or(0, |s| s.total_members),
            paused: self.snapshot.as_ref().is_some_and(|s| s.paused),
            alerts_muted: self.snapshot.as_ref().is_some_and(|s| s.alerts_muted),
            guardrails_mode: self
                .snapshot
                .as_ref()
                .map_or(GuardrailMode::Standard, |s| s.guardrails_mode),
            theme: self.theme,
            sidebar_visible,
            sliver_visible,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use callyard_protocol::IsolationBoundary;

    fn sample_member(
        cid: &str,
        name: &str,
        group_id: Option<&str>,
        order: i64,
        status: &str,
    ) -> MemberSummary {
        MemberSummary {
            name: name.to_string(),
            description: format!("{name} desc"),
            status: status.to_string(),
            harness: "claude".to_string(),
            harness_version: "2.1.352".to_string(),
            sandbox_mode: "sandboxed".to_string(),
            permission_mode: "default".to_string(),
            isolation: IsolationBoundary::OsIsolatedWriteConfined,
            conversation_id: cid.to_string(),
            native_session_id: format!("sid-{cid}"),
            membership_epoch: 1,
            attachment_gen: 1,
            cwd: "/tmp/ws".to_string(),
            machine_id: "m1".to_string(),
            model: None,
            git_branch: None,
            attachment_state: "idle".to_string(),
            joined_at: 1000,
            last_seen_at: 1000,
            dnd_until: None,
            urgent_allowed: false,
            display_order: order,
            group_id: group_id.map(ToString::to_string),
        }
    }

    fn base_snapshot() -> WatchSnapshot {
        WatchSnapshot {
            machine_id: "tardis".to_string(),
            daemon_gen: 1,
            guardrails_mode: GuardrailMode::Standard,
            persisted_guardrails_mode: GuardrailMode::Standard,
            process_yolo_override: false,
            paused: false,
            paused_reason: None,
            alerts_muted: false,
            alerts_muted_until: None,
            quiet_hours: None,
            quiet_hours_active: false,
            urgent_sound: "default".to_string(),
            members: vec![
                sample_member("c1", "alpha", Some("g-be"), 1, "active"),
                sample_member("c2", "beta", Some("g-be"), 2, "offline"),
                sample_member("c3", "solo", None, 0, "active"),
            ],
            total_members: 3,
            members_truncated: false,
            open_owed: Vec::new(),
            total_open_owed: 0,
            open_owed_truncated: false,
            active_brb: None,
            recent_alerts: Vec::new(),
            recent_events: Vec::new(),
            latest_seq: 10,
            groups: vec![
                GroupSummary {
                    group_id: "g-eng".to_string(),
                    name: "eng".to_string(),
                    parent_group_id: None,
                    display_order: 0,
                    revision: 1,
                    description: "eng".to_string(),
                    member_conv_ids: Vec::new(),
                },
                GroupSummary {
                    group_id: "g-be".to_string(),
                    name: "backend".to_string(),
                    parent_group_id: Some("g-eng".to_string()),
                    display_order: 0,
                    revision: 1,
                    description: "be".to_string(),
                    member_conv_ids: vec!["c1".to_string(), "c2".to_string()],
                },
            ],
            total_groups: 2,
            groups_truncated: false,
            pending_confirmations: vec![ConfirmationSummaryView {
                confirmation_id: "cfm-1".to_string(),
                action_kind: "purge".to_string(),
                binding_sha256: "sha1".to_string(),
                status: "pending".to_string(),
                initiator_surface: "outside_terminal".to_string(),
                approver_surface: None,
                summary_preview: "purge yard".to_string(),
                has_full_detail: true,
                created_at: 1000,
                expires_at: 2000,
            }],
            total_pending_confirmations: 1,
            pending_confirmations_truncated: false,
            operator_mailbox: Vec::new(),
            operator_mailbox_truncated: false,
            unread_operator_replies: 0,
            attention_total_count: 1,
            companion_trusted: true,
        }
    }

    #[test]
    fn attention_hover_freeze_keeps_order_disables_obsolete_and_disarms_new_rows() {
        let mut st = CompanionState::default();
        st.apply_snapshot(base_snapshot(), Vec::new(), true, 1000, 100);
        assert_eq!(st.attention_rows.len(), 1);
        assert!(
            st.attention_rows[0].is_disarmed(1100),
            "new confirmation must stay disarmed for 400ms"
        );
        assert!(
            !st.attention_rows[0].is_disarmed(1500),
            "disarm lifts after 400ms"
        );

        // Freeze on hover, then remove cfm-1 in fresh snapshot and add cfm-2.
        st.set_attention_frozen(true, 1500);
        let mut s2 = base_snapshot();
        s2.pending_confirmations = vec![ConfirmationSummaryView {
            confirmation_id: "cfm-2".to_string(),
            action_kind: "guardrails".to_string(),
            binding_sha256: "sha2".to_string(),
            status: "pending".to_string(),
            initiator_surface: "outside_terminal".to_string(),
            approver_surface: None,
            summary_preview: "yolo".to_string(),
            has_full_detail: true,
            created_at: 1005,
            expires_at: 2005,
        }];
        st.apply_snapshot(s2, Vec::new(), false, 1600, 105);

        assert_eq!(st.attention_rows.len(), 2);
        assert_eq!(st.attention_rows[0].key, "cfm:cfm-1");
        assert!(
            st.attention_rows[0].obsolete,
            "obsolete row must disable immediately while frozen"
        );
        assert_eq!(st.attention_rows[1].key, "cfm:cfm-2");
        assert!(!st.attention_rows[1].obsolete);

        // Unfreeze cleans out obsolete rows.
        st.set_attention_frozen(false, 1700);
        assert_eq!(st.attention_rows.len(), 1);
        assert_eq!(st.attention_rows[0].key, "cfm:cfm-2");
    }

    #[test]
    fn roster_tree_recursive_counts_draft_preservation_and_bare_short_id_copy() {
        let mut st = CompanionState::default();
        st.apply_snapshot(base_snapshot(), Vec::new(), true, 1000, 100);

        let tree = st.build_roster_tree();
        assert_eq!(tree.len(), 5); // eng, backend, alpha, beta, solo
        match &tree[0] {
            RosterTreeNode::Group {
                group,
                active_count,
                offline_count,
                ..
            } => {
                assert_eq!(group.name, "eng");
                assert_eq!((*active_count, *offline_count), (1, 1));
            }
            RosterTreeNode::Member { .. } => panic!("expected root group eng"),
        }

        // Draft preserved unconditionally across staleness and uncertain errors!
        st.draft_text = "important operator instructions".to_string();
        st.mark_preview_changed_and_preserve_draft(None);
        assert_eq!(st.draft_text, "important operator instructions");
        assert!(st.preview_stale_notice.is_some());

        st.mark_send_uncertain("cmp-op-99".to_string(), "timeout".to_string());
        assert_eq!(st.draft_text, "important operator instructions");
        assert!(
            !st.can_submit_composer(),
            "composer must block resubmission until op checked"
        );

        // Bare short ID copied per ADR-0003.
        assert_eq!(
            CompanionState::copyable_show_command("#k7q"),
            "callyard show k7q"
        );
    }

    #[test]
    fn canvas_pulses_keyed_by_conversation_id_and_discard_obsolete_seq() {
        let mut st = CompanionState::default();
        st.apply_snapshot(base_snapshot(), Vec::new(), true, 1000, 100);
        // Obsolete seq <= 10 discarded.
        st.apply_packet(
            EventStreamPacket::Event(EventLogEntry {
                seq: 10,
                event_kind: "message_sent".to_string(),
                payload: serde_json::json!({
                    "short_id": "old",
                    "sender_conv_id": "c1",
                    "recipient_conv_ids": ["c2"],
                    "msg_type": 2
                }),
                created_at: 100,
            }),
            1100,
        );
        assert_eq!(st.traffic_pulses.len(), 0);

        // Newer seq = 11 creates a conversation_id-keyed traffic pulse!
        st.apply_packet(
            EventStreamPacket::Event(EventLogEntry {
                seq: 11,
                event_kind: "message_sent".to_string(),
                payload: serde_json::json!({
                    "short_id": "k7q",
                    "sender_conv_id": "c1",
                    "recipient_conv_ids": ["c2", "c3"],
                    "group_names": ["eng"],
                    "msg_type": 2
                }),
                created_at: 101,
            }),
            1200,
        );
        assert_eq!(st.traffic_pulses.len(), 1);
        assert_eq!(st.traffic_pulses[0].from_conv_id.as_deref(), Some("c1"));
        assert_eq!(st.traffic_pulses[0].to_conv_ids, vec!["c2", "c3"]);
        assert!(st.traffic_pulses[0].is_group_wave);
    }

    #[test]
    fn m4_m9_l8_event_ring_merges_op_id_reused_and_preview_failure_disables_send() {
        let mut st = CompanionState::default();
        let mut s1 = base_snapshot();
        s1.recent_events = (1..=60)
            .map(|seq| EventLogEntry {
                seq,
                event_kind: "message_sent".to_string(),
                payload: serde_json::json!({
                    "short_id": format!("m{seq}"),
                    "sender_conv_id": "c1",
                    "recipient_conv_ids": ["c2"],
                    "msg_type": 1
                }),
                created_at: 100 + seq,
            })
            .collect();
        s1.latest_seq = 60;
        st.apply_snapshot(s1, Vec::new(), true, 1000, 100);
        assert_eq!(st.events.len(), 60);

        // M9: A subsequent refresh with only the newest 50 events (41..=90) MERGES by seq
        // instead of clearing history back down to 50, and pulses newly seen events (61..=90)!
        let mut s2 = base_snapshot();
        s2.recent_events = (41..=90)
            .map(|seq| EventLogEntry {
                seq,
                event_kind: "message_sent".to_string(),
                payload: serde_json::json!({
                    "short_id": format!("m{seq}"),
                    "sender_conv_id": "c1",
                    "recipient_conv_ids": ["c2"],
                    "msg_type": 2
                }),
                created_at: 100 + seq,
            })
            .collect();
        s2.latest_seq = 90;
        st.apply_snapshot(s2, Vec::new(), true, 1200, 120);
        assert_eq!(st.events.len(), 90);
        assert_eq!(st.events.front().map(|e| e.seq), Some(1));
        assert_eq!(st.events.back().map(|e| e.seq), Some(90));
        assert_ne!(st.traffic_pulses.len(), 0);

        // M4 + L8: In-flight preview (`None`) blocks Send until resolved with digest!
        st.target_tokens = vec!["@alpha".to_string()];
        st.draft_text = "retry me idempotently".to_string();
        assert!(
            !st.can_submit_composer(),
            "L8: Send must stay disabled while recipient_preview is still in flight"
        );
        st.recipient_preview = Some(RecipientPreviewView {
            total_count: 1,
            recipients: vec!["alpha".to_string()],
            active_count: 1,
            offline_count: 0,
            is_broadcast: false,
            recipient_digest: "a".repeat(64),
            resolved: Vec::new(),
        });
        assert!(st.can_submit_composer());

        st.mark_send_uncertain("cmp-reuse-1".to_string(), "timeout".to_string());
        assert_eq!(st.pending_send_op_id.as_deref(), Some("cmp-reuse-1"));
        assert!(!st.can_submit_composer());
        // Clearing uncertain_op_id after OpLookup(found: false) re-enables Send while keeping pending_send_op_id!
        st.uncertain_op_id = None;
        assert!(st.can_submit_composer());
        assert_eq!(st.pending_send_op_id.as_deref(), Some("cmp-reuse-1"));

        // L8: Failed recipient preview disables Send so Companion never sends without digest!
        st.preview_failed = true;
        assert!(!st.can_submit_composer());
        st.preview_failed = false;
        assert!(st.can_submit_composer());

        // R2-Medium2: sanitize_for_window_hide converts in-flight send to uncertain & clears freeze!
        st.composer_sending = true;
        st.set_attention_focused(true, 1300);
        assert!(st.attention_frozen);
        st.sanitize_for_window_hide(1400);
        assert!(!st.composer_sending);
        assert_eq!(st.uncertain_op_id.as_deref(), Some("cmp-reuse-1"));
        assert!(!st.attention_frozen);
        assert!(!st.attention_focused);
    }
}
