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

use crate::client::SnapshotSyncMode;
use crate::config::{
    CompanionConfig, DEFAULT_UI_SCALE, normalize_canvas_fps, sanitize_font_family,
};
use crate::docking::{
    AttachableWindow, DEFAULT_GLOBAL_HOTKEY, DockMode, DockStatus, HotkeySpec, ManagedDockRecord,
    SavedLayout,
};
use crate::theme::ThemeId;
use crate::tray::{TrayAttentionEntry, TrayLayoutEntry, TrayViewModel};

/// Maximum live events retained in the Companion stream ring buffer.
pub const MAX_STREAM_EVENTS: usize = 512;

/// Brief safety window (ms) during which newly inserted `Approve`/`Deny` buttons stay disarmed.
pub const ATTENTION_NEW_ROW_DISARM_MS: u64 = 400;

/// Observed macOS `launchd` (`LaunchAgent`) lifecycle state for `dev.callyard.daemon`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum DaemonLaunchdState {
    #[default]
    Unknown,
    NotInstalled,
    Stopped,
    Running {
        pid: Option<u32>,
    },
    #[cfg_attr(target_os = "macos", allow(dead_code))]
    Unsupported,
}

impl DaemonLaunchdState {
    pub const fn is_installed(&self) -> bool {
        matches!(self, Self::Stopped | Self::Running { .. })
    }

    pub const fn is_launchd_running(&self) -> bool {
        matches!(self, Self::Running { .. })
    }

    pub fn summary_label(&self, connected: bool) -> String {
        match (self, connected) {
            (Self::Running { pid: Some(p) }, true) => format!("LaunchAgent running (pid {p})"),
            (Self::Running { pid: None }, true) => "LaunchAgent running".to_string(),
            (Self::Running { pid: Some(p) }, false) => {
                format!("LaunchAgent loaded (pid {p}, connecting)")
            }
            (Self::Running { pid: None }, false) => "LaunchAgent loaded (starting)".to_string(),
            (Self::Stopped, true) => "Unmanaged (started outside launchd)".to_string(),
            (Self::Stopped, false) => "Stopped (LaunchAgent installed)".to_string(),
            (Self::NotInstalled, true) => "Unmanaged (LaunchAgent not installed)".to_string(),
            (Self::NotInstalled, false) => "LaunchAgent not installed".to_string(),
            (Self::Unsupported, true) => "Connected (managed outside Companion)".to_string(),
            (Self::Unsupported, false) => "Managed outside Companion".to_string(),
            (Self::Unknown, true) => "Connected".to_string(),
            (Self::Unknown, false) => "Checking daemon status…".to_string(),
        }
    }
}

/// How Companion's currently paired GUI host app (used for surface-with-host-app z-order)
/// was selected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PairedHostSource {
    /// Automatically paired from the earliest active joined session (`0 -> 1` first join).
    AutoFirstJoin { member_name: String },
    /// Automatically paired AND magnetically docked from the first active joined session (`M3`).
    AutoDocked { member_name: String },
    /// Automatically synced from a manually magnetically docked host window.
    DockedWindow,
    /// Explicitly selected by the user without requiring magnetic docking / Accessibility.
    Manual,
}

impl PairedHostSource {
    pub fn is_auto(&self) -> bool {
        matches!(self, Self::AutoFirstJoin { .. } | Self::AutoDocked { .. })
    }
}

/// GUI host application (e.g., `cmux`, `Rex`, `Terminal`) paired with Companion so Companion
/// surfaces cleanly whenever that host app becomes active without staying always-on-top over
/// unrelated apps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairedHostApp {
    pub pid: Option<u32>,
    pub bundle_id: Option<String>,
    pub app_name: String,
    pub source: PairedHostSource,
}

impl PairedHostApp {
    pub fn matches_frontmost(&self, frontmost_pid: u32, frontmost_bundle: Option<&str>) -> bool {
        if self.pid == Some(frontmost_pid) {
            return true;
        }
        if let (Some(ours), Some(theirs)) = (self.bundle_id.as_deref(), frontmost_bundle)
            && !ours.trim().is_empty()
            && !theirs.trim().is_empty()
            && ours.eq_ignore_ascii_case(theirs)
        {
            return true;
        }
        false
    }

    pub fn display_label(&self) -> String {
        match &self.source {
            PairedHostSource::AutoFirstJoin { member_name } => {
                format!("{} (auto · @{member_name})", self.app_name)
            }
            PairedHostSource::AutoDocked { member_name } => {
                format!("{} (auto-docked · @{member_name})", self.app_name)
            }
            PairedHostSource::DockedWindow => format!("{} (docked)", self.app_name),
            PairedHostSource::Manual => self.app_name.clone(),
        }
    }
}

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
                    | "delivery_retryable"
                    | "delivery_dropped"
                    | "delivery_unknown"
            ),
            Self::Alerts => kind.starts_with("alert_"),
            Self::Owed => matches!(
                kind,
                "obligation_owed" | "owed_reminder_enqueued" | "owed_nagged" | "owed_dismissed"
            ),
            Self::OperatorReplies => {
                matches!(kind, "operator_reply_received" | "operator_reply_updated")
            }
            Self::System => matches!(
                kind,
                "member_joined"
                    | "member_left"
                    | "member_renamed"
                    | "member_described"
                    | "member_dnd_changed"
                    | "member_dnd_expired"
                    | "member_urgent_acl_changed"
                    | "member_reclaimed"
                    | "session_ended"
                    | "group_changed"
                    | "yard_paused"
                    | "yard_resumed"
                    | "alerts_mute_changed"
                    | "guardrails_changed"
                    | "confirmation_created"
                    | "confirmation_resolved"
                    | "confirmation_consumed"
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
    pub alert_id: Option<String>,
    pub started_at_ms: u64,
    pub duration_ms: u64,
}

/// Immutable record of an in-flight or uncertain Operator Mail submission (`H3`, `Astra H1`),
/// preserved across Composer edits, connection transitions, and sidebar hide/reopen until its
/// outcome is confirmed or explicitly released via `New op`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InFlightComposerOp {
    pub op_id: String,
    pub draft: String,
    pub mode: ComposerMode,
    pub target_tokens: Vec<String>,
    pub recipient_digest: Option<String>,
}

impl InFlightComposerOp {
    /// Returns `true` strictly when the current Composer payload (draft, mode, targets, and
    /// recipient digest) matches the original submitted operation (`Astra H1`).
    pub fn retry_payload_matches(
        &self,
        draft: &str,
        mode: &ComposerMode,
        targets: &[String],
        digest: Option<&str>,
    ) -> bool {
        self.draft.trim() == draft.trim()
            && &self.mode == mode
            && self.target_tokens == targets
            && self.recipient_digest.as_deref() == digest
    }
}

/// Slow-reader sequence gap indicator (`Codex #7`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GapNotice {
    pub dropped_count: usize,
    pub first_missed_seq: i64,
    pub last_missed_seq: i64,
}

/// Category of an inline `@` mention completion candidate in the Operator Mail Composer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MentionKind {
    Member {
        conversation_id: String,
        membership_epoch: i64,
        harness: String,
        active: bool,
    },
    Group {
        group_id: String,
        member_count: usize,
    },
    All {
        member_count: usize,
    },
}

/// Ranked inline `@` recipient autocomplete candidate (`@member`, `@group`, or `@all`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComposerMentionCandidate {
    pub token: String,
    pub display_name: String,
    pub detail: String,
    pub kind: MentionKind,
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

/// Anchor target for macOS-style `Shift+Click` inclusive range selection in the Roster.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SelectionAnchor {
    Member(String),
    Group(String),
}

/// Complete, pure, headless-testable state for Callyard Companion Phase A.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone)]
pub struct CompanionState {
    pub theme: ThemeId,
    pub ui_font_family: Option<String>,
    pub ui_scale: f32,
    pub canvas_fps: u32,
    pub compact_canvas_legend: bool,
    pub os_reduce_motion: bool,
    pub reduce_motion_override: Option<bool>,
    pub reduce_motion: bool,
    pub connection: ConnectionState,
    pub daemon_launchd_state: DaemonLaunchdState,
    pub daemon_lifecycle_busy: Option<String>,
    pub capabilities: Vec<String>,
    pub snapshot: Option<WatchSnapshot>,
    pub last_snapshot_at: Option<i64>,
    pub events: VecDeque<EventLogEntry>,
    /// Independent contiguous live-stream sequence cursor (never jumped ahead by partial 50-event
    /// `WatchSnapshot` refreshes so 64-recipient bursts lose zero events, `H6`).
    pub stream_cursor_seq: i64,
    /// Authoritative sequence watermark of the latest applied `WatchSnapshot` (`Astra M5`).
    /// Historical replayed events with `seq <= snapshot_watermark_seq` merge into `events` for
    /// audit visibility but NEVER overwrite newer snapshot mutable state (`paused`, `alerts_muted`).
    pub snapshot_watermark_seq: i64,
    pub gap_notice: Option<GapNotice>,

    // Layout & navigation
    pub active_tab: ActiveTab,
    pub canvas_collapsed: bool,
    pub attention_collapsed: bool,
    pub show_in_dock: bool,
    pub always_on_top: bool,
    pub surface_with_host_app: bool,
    pub auto_pair_on_first_join: bool,
    pub paired_host: Option<PairedHostApp>,
    pub header_overflow_open: bool,
    pub palette_open: bool,
    pub settings_open: bool,
    pub dock_modal_open: bool,
    pub collapsed_groups: HashSet<String>,

    // Magnetic host docking, Vorssaint-plus layouts, global hotkey & crash recovery (`M4.5b`)
    pub dock_status: DockStatus,
    pub preferred_dock_side: DockMode,
    pub attachable_windows: Vec<AttachableWindow>,
    pub saved_layouts: Vec<SavedLayout>,
    pub global_hotkey: Option<String>,
    pub global_hotkey_label: Option<String>,
    pub hotkey_errors: Vec<String>,
    pub pending_recovery: Option<(String, ManagedDockRecord)>,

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

    // Selection & Composer (draft preserved unconditionally; `H3` tracks immutable `submitted_op`,
    // `H4` binds direct member selection to `(conv_id, membership_epoch)`, `L8` tracks `preview_failed`!)
    pub selected_member_conv_id: Option<String>,
    pub selected_member_binding: Option<(String, i64)>,
    pub selected_member_bindings: Vec<(String, String, i64)>,
    pub selected_member_conv_ids: HashSet<String>,
    pub selected_group_id: Option<String>,
    pub selected_group_ids: HashSet<String>,
    pub selected_group_bindings: Vec<(String, String)>,
    pub selection_anchor: Option<SelectionAnchor>,
    pub composer_mode: ComposerMode,
    pub target_tokens: Vec<String>,
    pub composer_targets_from_prior_send: bool,
    pub recipient_preview: Option<RecipientPreviewView>,
    pub preview_failed: bool,
    pub preview_stale_notice: Option<String>,
    pub draft_text: String,
    pub mention_selected_idx: usize,
    pub mention_selected_token: Option<String>,
    pub mention_dismissed_query: Option<String>,
    pub composer_sending: bool,
    pub submitted_op: Option<InFlightComposerOp>,
    pub pending_send_op_id: Option<String>,
    pub pending_send_draft: Option<String>,
    pub uncertain_op_id: Option<String>,
    pub op_submit_gen: u64,
    pub op_check_in_flight: bool,
    pub op_check_gen: u64,
    pub owed_actions_in_flight: HashSet<(String, String)>,
    pub composer_error: Option<String>,
    pub config_save_error: Option<String>,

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
            ui_font_family: None,
            ui_scale: DEFAULT_UI_SCALE,
            canvas_fps: 120,
            compact_canvas_legend: true,
            os_reduce_motion: reduce_motion,
            reduce_motion_override: None,
            reduce_motion,
            connection: ConnectionState::Connecting,
            daemon_launchd_state: DaemonLaunchdState::Unknown,
            daemon_lifecycle_busy: None,
            capabilities: Vec::new(),
            snapshot: None,
            last_snapshot_at: None,
            events: VecDeque::with_capacity(MAX_STREAM_EVENTS),
            stream_cursor_seq: 0,
            snapshot_watermark_seq: 0,
            gap_notice: None,
            active_tab: ActiveTab::Roster,
            canvas_collapsed: false,
            attention_collapsed: false,
            show_in_dock: false,
            always_on_top: false,
            surface_with_host_app: true,
            auto_pair_on_first_join: true,
            paired_host: None,
            header_overflow_open: false,
            palette_open: false,
            settings_open: false,
            dock_modal_open: false,
            collapsed_groups: HashSet::new(),
            dock_status: DockStatus::default(),
            preferred_dock_side: DockMode::DockedLeft,
            attachable_windows: Vec::new(),
            saved_layouts: Vec::new(),
            global_hotkey: Some(DEFAULT_GLOBAL_HOTKEY.to_string()),
            global_hotkey_label: HotkeySpec::parse(DEFAULT_GLOBAL_HOTKEY)
                .ok()
                .map(|s| s.mac_display_label()),
            hotkey_errors: Vec::new(),
            pending_recovery: None,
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
            selected_member_binding: None,
            selected_member_bindings: Vec::new(),
            selected_member_conv_ids: HashSet::new(),
            selected_group_id: None,
            selected_group_ids: HashSet::new(),
            selected_group_bindings: Vec::new(),
            selection_anchor: None,
            composer_mode: ComposerMode::default(),
            target_tokens: Vec::new(),
            composer_targets_from_prior_send: false,
            recipient_preview: None,
            preview_failed: false,
            preview_stale_notice: None,
            draft_text: String::new(),
            mention_selected_idx: 0,
            mention_selected_token: None,
            mention_dismissed_query: None,
            composer_sending: false,
            submitted_op: None,
            pending_send_op_id: None,
            pending_send_draft: None,
            uncertain_op_id: None,
            op_submit_gen: 0,
            op_check_in_flight: false,
            op_check_gen: 0,
            owed_actions_in_flight: HashSet::new(),
            composer_error: None,
            config_save_error: None,
            stream_filter: StreamFilter::All,
            stream_search: String::new(),
            inspected: None,
            group_dialog: None,
            traffic_pulses: Vec::new(),
            notice: None,
        }
    }

    /// Returns the broker-authoritative total `Attention` count (0 when not connected, `M10`).
    pub fn attention_total_count(&self) -> usize {
        if !matches!(self.connection, ConnectionState::Connected) {
            return 0;
        }
        self.snapshot
            .as_ref()
            .map_or(0, |s| s.attention_total_count)
    }

    /// Normalizes `active_tab` when window width leaves `CompactNarrow` so `ActiveTab::Graph`
    /// never renders a duplicate canvas below the inline canvas (`M11`).
    pub const fn normalize_active_tab(&mut self, is_compact_narrow: bool) {
        if !is_compact_narrow && matches!(self.active_tab, ActiveTab::Graph) {
            self.active_tab = ActiveTab::Roster;
        }
    }

    /// Applies persisted [`CompanionConfig`] visual & density settings onto live state.
    pub fn apply_config(&mut self, cfg: &CompanionConfig, now_ms: u64) {
        self.theme = cfg.theme;
        self.ui_font_family = cfg.ui_font_family.as_deref().and_then(sanitize_font_family);
        self.ui_scale = if cfg.ui_scale.is_finite() {
            cfg.ui_scale.clamp(0.65, 1.30)
        } else {
            DEFAULT_UI_SCALE
        };
        self.canvas_fps = normalize_canvas_fps(cfg.canvas_fps);
        self.compact_canvas_legend = cfg.compact_canvas_legend;
        self.reduce_motion_override = cfg.reduce_motion_override;
        self.canvas_collapsed = cfg.canvas_collapsed;
        self.attention_collapsed = cfg.attention_collapsed;
        self.show_in_dock = cfg.show_in_dock;
        self.always_on_top = cfg.always_on_top;
        self.surface_with_host_app = cfg.surface_with_host_app;
        self.auto_pair_on_first_join = cfg.auto_pair_on_first_join;
        self.preferred_dock_side = if cfg.preferred_dock_side.is_docked() {
            cfg.preferred_dock_side
        } else {
            DockMode::DockedLeft
        };
        self.saved_layouts.clone_from(&cfg.saved_layouts);
        self.global_hotkey.clone_from(&cfg.global_hotkey);
        self.global_hotkey_label = cfg
            .global_hotkey
            .as_deref()
            .filter(|s| !s.eq_ignore_ascii_case("none") && !s.eq_ignore_ascii_case("off"))
            .and_then(|s| HotkeySpec::parse(s).ok())
            .map(|sp| sp.mac_display_label());
        let eff = self.reduce_motion_override.unwrap_or(self.os_reduce_motion);
        self.set_reduce_motion(eff, now_ms);
    }

    /// Updates the observed macOS Accessibility `Reduce Motion` toggle while respecting any
    /// explicit user override from Companion Preferences.
    pub fn set_os_reduce_motion(&mut self, os_enabled: bool, now_ms: u64) -> bool {
        self.os_reduce_motion = os_enabled;
        let eff = self.reduce_motion_override.unwrap_or(self.os_reduce_motion);
        if eff == self.reduce_motion {
            false
        } else {
            self.set_reduce_motion(eff, now_ms);
            true
        }
    }

    /// Sets an explicit Reduce Motion override (`None` = follow System Accessibility).
    pub fn set_reduce_motion_override(&mut self, ov: Option<bool>, now_ms: u64) {
        self.reduce_motion_override = ov;
        let eff = ov.unwrap_or(self.os_reduce_motion);
        self.set_reduce_motion(eff, now_ms);
    }

    /// Computes an 8-bin micro activity histogram (`0..=4`) from real recent events involving
    /// `conv_id` for crisp per-agent telemetry sparklines on Roster rows.
    pub fn member_activity_buckets(&self, conv_id: &str) -> [u8; 8] {
        let mut buckets = [0u8; 8];
        if self.events.is_empty() {
            return buckets;
        }
        let max_seq = self.events.back().map_or(0, |e| e.seq);
        let min_seq = self.events.front().map_or(max_seq, |e| e.seq);
        let span = (max_seq - min_seq).max(7);
        for ev in &self.events {
            let sender_match = ev
                .payload
                .get("sender_conv_id")
                .and_then(|v| v.as_str())
                .is_some_and(|s| s == conv_id);
            let recip_match = ev
                .payload
                .get("recipient_conv_id")
                .and_then(|v| v.as_str())
                .is_some_and(|s| s == conv_id)
                || ev
                    .payload
                    .get("recipient_conv_ids")
                    .and_then(|v| v.as_array())
                    .is_some_and(|arr| arr.iter().any(|x| x.as_str() == Some(conv_id)));
            if sender_match || recip_match {
                let rel = (ev.seq - min_seq).max(0);
                let idx = usize::try_from((rel * 7) / span).unwrap_or(7).min(7);
                buckets[idx] = buckets[idx].saturating_add(1).min(4);
            }
        }
        buckets
    }

    /// Updates live `Reduce Motion` state and clamps any active traffic pulses (`L2`).
    pub fn set_reduce_motion(&mut self, enabled: bool, now_ms: u64) {
        if self.reduce_motion == enabled {
            return;
        }
        self.reduce_motion = enabled;
        let next_dur = if enabled { 1500 } else { 350 };
        for pulse in &mut self.traffic_pulses {
            pulse.duration_ms = next_dur;
            if now_ms.saturating_sub(pulse.started_at_ms) >= next_dur {
                pulse.started_at_ms = now_ms.saturating_sub(next_dur);
            }
        }
    }

    /// Returns `true` when the open confirmation detail modal has expired locally (`M1`).
    pub fn is_modal_expired(&self, wall_secs: i64) -> bool {
        self.active_confirmation_detail
            .as_ref()
            .is_some_and(|d| d.expires_at <= wall_secs)
    }

    /// Applies an authoritative `WatchSnapshot`, merging `recent_events` into the 512-event ring
    /// by `seq` WITHOUT jumping `stream_cursor_seq` over queued live stream packets (`H2`, `H6`, `M9`),
    /// updating or obsoleting any open confirmation modal (`M1`, `M8`), and respecting hover/focus
    /// anti-misclick protection!
    pub fn apply_snapshot(
        &mut self,
        fresh: WatchSnapshot,
        capabilities: Vec<String>,
        sync_mode: SnapshotSyncMode,
        now_ms: u64,
        wall_secs: i64,
    ) {
        if !capabilities.is_empty() {
            self.capabilities = capabilities;
        }
        // Reset cached stream state cleanly if `InitialConnect` observed a recreated/purged DB.
        if sync_mode == SnapshotSyncMode::InitialConnect
            && fresh.latest_seq < self.stream_cursor_seq
        {
            self.events.clear();
            self.stream_cursor_seq = fresh.latest_seq;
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

        // Advance `stream_cursor_seq` and clear `gap_notice` ONLY on `InitialConnect` or explicit
        // user-confirmed `ExplicitGapResync` — NEVER on routine `Reconcile` refreshes (`H2`)!
        let clear_gap = matches!(
            sync_mode,
            SnapshotSyncMode::InitialConnect | SnapshotSyncMode::ExplicitGapResync
        );
        if clear_gap {
            self.stream_cursor_seq = self.stream_cursor_seq.max(fresh.latest_seq);
            self.gap_notice = None;
        }

        // Update or mark obsolete any open confirmation detail modal (`M1`, `M8` sleep expiry!).
        if let Some(ref mut detail) = self.active_confirmation_detail {
            if let Some(sum) = fresh
                .pending_confirmations
                .iter()
                .find(|c| c.confirmation_id == detail.confirmation_id)
            {
                detail.status.clone_from(&sum.status);
                detail.approver_surface.clone_from(&sum.approver_surface);
                detail.expires_at = sum.expires_at;
                self.modal_obsolete = detail.expires_at <= wall_secs;
            } else {
                detail.status = "obsolete".to_string();
                self.modal_obsolete = true;
            }
        }

        let fresh_latest_seq = fresh.latest_seq;
        self.snapshot = Some(fresh);
        self.snapshot_watermark_seq = fresh_latest_seq;
        self.last_snapshot_at = Some(wall_secs);
        self.connection = ConnectionState::Connected;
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

    /// Applies a single live `EventStreamPacket`, deduplicating by exact `seq` (NEVER discarding
    /// queued live packets solely because a partial 50-event `WatchSnapshot` carried a higher
    /// `latest_seq`, `H6`), detecting genuine sequence holes (`R2-Low5`), and spawning 2D
    /// Switchboard Canvas traffic pulses strictly keyed by `conversation_id`!
    #[allow(clippy::too_many_lines)]
    pub fn apply_packet(&mut self, packet: EventStreamPacket, now_ms: u64) {
        match packet {
            EventStreamPacket::Event(ev) => {
                // Deduplicate strictly by exact sequence presence in our ring OR already-passed
                // contiguous cursor (`H6`).
                let already_present = self.events.iter().any(|existing| existing.seq == ev.seq);
                if already_present
                    || (self.stream_cursor_seq > 0 && ev.seq <= self.stream_cursor_seq)
                {
                    if self.stream_cursor_seq > 0 && ev.seq == self.stream_cursor_seq + 1 {
                        self.stream_cursor_seq = ev.seq;
                    }
                    return;
                }

                // Detect genuine contiguous sequence holes (`H6`, `R2-Low5`) with exact missing bounds.
                if self.stream_cursor_seq > 0 && ev.seq > self.stream_cursor_seq + 1 {
                    let scan_start = self.stream_cursor_seq + 1;
                    let scan_end = ev.seq - 1;
                    let mut missing_count = 0usize;
                    let mut first_missing: Option<i64> = None;
                    let mut last_missing: Option<i64> = None;
                    let mut check = scan_start;
                    while check <= scan_end {
                        if !self.events.iter().any(|e| e.seq == check) {
                            missing_count = missing_count.saturating_add(1);
                            if first_missing.is_none() {
                                first_missing = Some(check);
                            }
                            last_missing = Some(check);
                        }
                        check += 1;
                    }
                    if let (Some(fm), Some(lm)) = (first_missing, last_missing) {
                        self.gap_notice = Some(GapNotice {
                            dropped_count: missing_count,
                            first_missed_seq: fm,
                            last_missed_seq: lm,
                        });
                    }
                }

                if let Some(ref mut snap) = self.snapshot {
                    if ev.seq > snap.latest_seq {
                        snap.latest_seq = ev.seq;
                    }
                    // Astra M5: only apply mutable snapshot state transitions when the event is
                    // strictly newer than the latest applied snapshot watermark! Older replayed
                    // historical events still merge into `self.events` below without regressing
                    // authoritative pause/mute state.
                    if ev.seq > self.snapshot_watermark_seq {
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
                }

                let ev_seq = ev.seq;
                self.record_traffic_pulse(&ev, now_ms);
                let mut by_seq: std::collections::BTreeMap<i64, EventLogEntry> =
                    self.events.drain(..).map(|e| (e.seq, e)).collect();
                by_seq.insert(ev_seq, ev);
                while by_seq.len() > MAX_STREAM_EVENTS {
                    if let Some(first_key) = by_seq.keys().next().copied() {
                        by_seq.remove(&first_key);
                    } else {
                        break;
                    }
                }
                self.events.extend(by_seq.into_values());

                // Advance contiguous `stream_cursor_seq` as far as consecutive entries exist.
                if self.stream_cursor_seq == 0 {
                    self.stream_cursor_seq = ev_seq;
                } else {
                    while self
                        .events
                        .iter()
                        .any(|e| e.seq == self.stream_cursor_seq + 1)
                    {
                        self.stream_cursor_seq += 1;
                    }
                    if ev_seq > self.stream_cursor_seq {
                        self.stream_cursor_seq = ev_seq;
                    }
                }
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
                self.stream_cursor_seq = self.stream_cursor_seq.max(last_missed_seq);
                self.gap_notice = Some(GapNotice {
                    dropped_count,
                    first_missed_seq,
                    last_missed_seq,
                });
            }
            EventStreamPacket::Keepalive { .. } => {}
        }
    }

    fn preserve_inflight_send_as_uncertain(&mut self, reason: &str) {
        if self.composer_sending {
            self.composer_sending = false;
            if let Some(op_id) = self
                .submitted_op
                .as_ref()
                .map(|op| op.op_id.clone())
                .or_else(|| self.pending_send_op_id.clone())
            {
                self.pending_send_op_id = Some(op_id.clone());
                self.uncertain_op_id = Some(op_id);
                self.composer_error = Some(reason.to_string());
            }
        }
    }

    pub fn set_untrusted(&mut self, reason: String) {
        self.connection = ConnectionState::UntrustedOrRevoked { reason };
        self.preserve_inflight_send_as_uncertain(
            "Connection became untrusted while send was in flight; check op status once re-enrolled.",
        );
    }

    pub fn set_offline(&mut self, reason: String) {
        self.connection = ConnectionState::DaemonOffline {
            reason,
            last_snapshot_at: self.last_snapshot_at,
        };
        self.preserve_inflight_send_as_uncertain(
            "Daemon disconnected while send was in flight; check op status before retrying.",
        );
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

        // 2. Active `brb` run requiring operator attention (exact parity with broker
        //    `brb_needs_operator`: only when a member requested `WaitPls` or `DepartedMidRun`, `M10`).
        if let Some(ref brb) = snap.active_brb
            && matches!(
                brb.status,
                callyard_protocol::BrbRunStatus::AwaitingOperator
                    | callyard_protocol::BrbRunStatus::Active
            )
            && brb.members.iter().any(|m| {
                matches!(
                    m.decision,
                    callyard_protocol::BrbDecision::WaitPls
                        | callyard_protocol::BrbDecision::DepartedMidRun
                )
            })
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

        // 3. Undismissed actionable alerts (excluding suppressed alerts for exact parity with
        //    broker `attention_total_count`, `M10`).
        for a in &snap.recent_alerts {
            if a.dismissed_at.is_some()
                || a.suppressed_reason.is_some()
                || a.route_taken.starts_with("suppressed")
            {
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

    /// Returns `true` when click/toggle selection changes are permitted (not mid-send or retry-locked).
    pub fn can_change_target_selection(&self) -> bool {
        !self.composer_sending && self.uncertain_op_id.is_none() && self.submitted_op.is_none()
    }

    /// Returns `true` when `conversation_id` is currently highlighted as a `NewMessage` target.
    pub fn is_member_selected(&self, conversation_id: &str) -> bool {
        matches!(self.composer_mode, ComposerMode::NewMessage { .. })
            && self.selected_member_conv_ids.contains(conversation_id)
    }

    /// Returns `true` when `group_id` is currently highlighted as a `NewMessage` target.
    pub fn is_group_selected(&self, group_id: &str) -> bool {
        matches!(self.composer_mode, ComposerMode::NewMessage { .. })
            && self.selected_group_ids.contains(group_id)
    }

    /// Returns `true` when `@all` is the active `NewMessage` target.
    pub fn is_all_selected(&self) -> bool {
        matches!(self.composer_mode, ComposerMode::NewMessage { .. })
            && self.target_tokens.len() == 1
            && self.target_tokens[0].eq_ignore_ascii_case("@all")
    }

    /// Removes any existing binding and `@token` for `conversation_id`, then inserts the fresh
    /// `(name, conversation_id, epoch)` binding and `@name` token (preventing stale epoch or
    /// renamed-member bindings from accumulating across range/mention/toggle actions).
    fn upsert_member_target(&mut self, name: &str, conv_id: &str, epoch: i64) {
        self.remove_member_target_internal(conv_id, Some(name));
        self.selected_member_conv_ids.insert(conv_id.to_string());
        let token = format!("@{name}");
        if !self
            .target_tokens
            .iter()
            .any(|t| t.eq_ignore_ascii_case(&token))
        {
            self.target_tokens.push(token);
        }
        self.selected_member_bindings
            .push((name.to_string(), conv_id.to_string(), epoch));
    }

    fn remove_member_target_internal(&mut self, conv_id: &str, current_name: Option<&str>) {
        self.selected_member_conv_ids.remove(conv_id);
        let mut removed_tokens: Vec<String> = self
            .selected_member_bindings
            .iter()
            .filter(|(_, cid, _)| cid == conv_id)
            .map(|(bound_name, _, _)| format!("@{bound_name}"))
            .collect();
        if let Some(name) = current_name {
            removed_tokens.push(format!("@{name}"));
        }
        self.selected_member_bindings
            .retain(|(_, cid, _)| cid != conv_id);
        self.target_tokens.retain(|tok| {
            !removed_tokens
                .iter()
                .any(|rem| tok.eq_ignore_ascii_case(rem))
        });
    }

    /// Removes any existing binding and `@token` for `group_id`, then inserts the fresh
    /// `(name, group_id)` binding and `@name` token so renamed groups never leave orphan tokens.
    fn upsert_group_target(&mut self, name: &str, group_id: &str) {
        self.remove_group_target_internal(group_id, Some(name));
        self.selected_group_ids.insert(group_id.to_string());
        let token = format!("@{name}");
        if !self
            .target_tokens
            .iter()
            .any(|t| t.eq_ignore_ascii_case(&token))
        {
            self.target_tokens.push(token);
        }
        self.selected_group_bindings
            .push((name.to_string(), group_id.to_string()));
    }

    fn remove_group_target_internal(&mut self, group_id: &str, current_name: Option<&str>) {
        self.selected_group_ids.remove(group_id);
        let mut removed_tokens: Vec<String> = self
            .selected_group_bindings
            .iter()
            .filter(|(_, gid)| gid == group_id)
            .map(|(bound_name, _)| format!("@{bound_name}"))
            .collect();
        if let Some(name) = current_name {
            removed_tokens.push(format!("@{name}"));
        }
        self.selected_group_bindings
            .retain(|(_, gid)| gid != group_id);
        self.target_tokens.retain(|tok| {
            !removed_tokens
                .iter()
                .any(|rem| tok.eq_ignore_ascii_case(rem))
        });
    }

    /// Synchronizes single-selection convenience fields (`selected_member_conv_id`,
    /// `selected_member_binding`, `selected_group_id`) with the multi-selection sets.
    fn sync_primary_selection_fields(&mut self) {
        if self.target_tokens.len() == 1
            && self.selected_member_conv_ids.len() == 1
            && self.selected_group_ids.is_empty()
            && self.selected_member_bindings.len() == 1
        {
            let (_, cid, epoch) = &self.selected_member_bindings[0];
            self.selected_member_conv_id = Some(cid.clone());
            self.selected_member_binding = Some((cid.clone(), *epoch));
            self.selected_group_id = None;
        } else if self.target_tokens.len() == 1
            && self.selected_group_ids.len() == 1
            && self.selected_member_conv_ids.is_empty()
            && self.selected_group_bindings.len() == 1
        {
            self.selected_group_id = Some(self.selected_group_bindings[0].1.clone());
            self.selected_member_conv_id = None;
            self.selected_member_binding = None;
        } else {
            self.selected_member_conv_id = None;
            self.selected_member_binding = None;
            self.selected_group_id = None;
        }
    }

    /// Selects a single member for direct 1:1 Operator Mail targeting, binding the selection to
    /// `(conversation_id, membership_epoch)` so a rename/reclaim before preview is caught (`H4`).
    pub fn select_member_target(&mut self, member: &MemberSummary) {
        self.selected_member_conv_ids.clear();
        self.selected_member_bindings.clear();
        self.selected_group_ids.clear();
        self.selected_group_bindings.clear();
        self.target_tokens.clear();
        self.composer_targets_from_prior_send = false;
        self.composer_mode = ComposerMode::NewMessage {
            msg_type: match self.composer_mode {
                ComposerMode::NewMessage { msg_type } => msg_type,
                ComposerMode::ReplyTo { .. } => MessageType::Request,
            },
        };
        self.upsert_member_target(
            &member.name,
            &member.conversation_id,
            member.membership_epoch,
        );
        self.selection_anchor = Some(SelectionAnchor::Member(member.conversation_id.clone()));
        self.sync_primary_selection_fields();
        self.preview_stale_notice = None;
        self.composer_error = None;
    }

    /// Toggles a member in/out of multi-target Operator Mail selection (`⌘-click`),
    /// keeping every selected member's `(name, conversation_id, membership_epoch)` binding intact.
    /// Operates directly on the visible selection (including targets retained after a prior send).
    pub fn toggle_member_target(&mut self, member: &MemberSummary) {
        if !self.can_change_target_selection() {
            return;
        }
        let replacing = !matches!(self.composer_mode, ComposerMode::NewMessage { .. })
            || self.target_tokens.is_empty()
            || self.is_all_selected();
        if replacing {
            self.select_member_target(member);
            return;
        }
        self.composer_targets_from_prior_send = false;
        if self
            .selected_member_conv_ids
            .contains(&member.conversation_id)
        {
            self.remove_member_target_internal(&member.conversation_id, Some(&member.name));
            if self.selection_anchor.as_ref()
                == Some(&SelectionAnchor::Member(member.conversation_id.clone()))
            {
                self.selection_anchor = self
                    .selected_member_bindings
                    .last()
                    .map(|(_, cid, _)| SelectionAnchor::Member(cid.clone()));
            }
        } else {
            self.upsert_member_target(
                &member.name,
                &member.conversation_id,
                member.membership_epoch,
            );
            self.selection_anchor = Some(SelectionAnchor::Member(member.conversation_id.clone()));
        }
        self.sync_primary_selection_fields();
        self.recipient_preview = None;
        self.preview_failed = false;
        self.preview_stale_notice = None;
        self.composer_error = None;
    }

    /// Inclusive range selection (`Shift-click`, or `⌘+Shift-click` when `additive` is true)
    /// across visible Roster members between `selection_anchor` and `member`.
    pub fn range_select_member_target(&mut self, member: &MemberSummary, additive: bool) {
        if !self.can_change_target_selection() {
            return;
        }
        let anchor_cid = match &self.selection_anchor {
            Some(SelectionAnchor::Member(cid))
                if matches!(self.composer_mode, ComposerMode::NewMessage { .. })
                    && !self.is_all_selected() =>
            {
                cid.clone()
            }
            _ => {
                self.toggle_member_target(member);
                return;
            }
        };

        let visible_members: Vec<MemberSummary> = self
            .build_roster_tree()
            .into_iter()
            .filter_map(|node| match node {
                RosterTreeNode::Member { member, .. } => Some(member),
                RosterTreeNode::Group { .. } => None,
            })
            .collect();
        let Some(anchor_idx) = visible_members
            .iter()
            .position(|m| m.conversation_id == anchor_cid)
        else {
            self.toggle_member_target(member);
            return;
        };
        let Some(target_idx) = visible_members
            .iter()
            .position(|m| m.conversation_id == member.conversation_id)
        else {
            self.toggle_member_target(member);
            return;
        };

        let (lo, hi) = if anchor_idx <= target_idx {
            (anchor_idx, target_idx)
        } else {
            (target_idx, anchor_idx)
        };
        if !additive {
            self.selected_member_conv_ids.clear();
            self.selected_member_bindings.clear();
            self.selected_group_ids.clear();
            self.selected_group_bindings.clear();
            self.target_tokens.clear();
        }
        for m in &visible_members[lo..=hi] {
            self.upsert_member_target(&m.name, &m.conversation_id, m.membership_epoch);
        }
        self.composer_targets_from_prior_send = false;
        self.sync_primary_selection_fields();
        self.recipient_preview = None;
        self.preview_failed = false;
        self.preview_stale_notice = None;
        self.composer_error = None;
    }

    /// Selects a hierarchical group for Operator Mail targeting.
    pub fn select_group_target(&mut self, group: &GroupSummary) {
        self.selected_group_ids.clear();
        self.selected_group_bindings.clear();
        self.selected_member_conv_ids.clear();
        self.selected_member_bindings.clear();
        self.target_tokens.clear();
        self.composer_targets_from_prior_send = false;
        self.composer_mode = ComposerMode::NewMessage {
            msg_type: match self.composer_mode {
                ComposerMode::NewMessage { msg_type } => msg_type,
                ComposerMode::ReplyTo { .. } => MessageType::Request,
            },
        };
        self.upsert_group_target(&group.name, &group.group_id);
        self.selection_anchor = Some(SelectionAnchor::Group(group.group_id.clone()));
        self.sync_primary_selection_fields();
        self.preview_stale_notice = None;
        self.composer_error = None;
    }

    /// Toggles a hierarchical group in/out of multi-target Operator Mail selection (`⌘-click`).
    /// Operates directly on the visible selection (including targets retained after a prior send).
    pub fn toggle_group_target(&mut self, group: &GroupSummary) {
        if !self.can_change_target_selection() {
            return;
        }
        let replacing = !matches!(self.composer_mode, ComposerMode::NewMessage { .. })
            || self.target_tokens.is_empty()
            || self.is_all_selected();
        if replacing {
            self.select_group_target(group);
            return;
        }
        self.composer_targets_from_prior_send = false;
        if self.selected_group_ids.contains(&group.group_id) {
            self.remove_group_target_internal(&group.group_id, Some(&group.name));
            if self.selection_anchor.as_ref()
                == Some(&SelectionAnchor::Group(group.group_id.clone()))
            {
                self.selection_anchor = self
                    .selected_group_bindings
                    .last()
                    .map(|(_, gid)| SelectionAnchor::Group(gid.clone()));
            }
        } else {
            self.upsert_group_target(&group.name, &group.group_id);
            self.selection_anchor = Some(SelectionAnchor::Group(group.group_id.clone()));
        }
        self.sync_primary_selection_fields();
        self.recipient_preview = None;
        self.preview_failed = false;
        self.preview_stale_notice = None;
        self.composer_error = None;
    }

    /// Inclusive range selection (`Shift-click`, or `⌘+Shift-click` when `additive` is true)
    /// across visible Roster groups between `selection_anchor` and `group`.
    pub fn range_select_group_target(&mut self, group: &GroupSummary, additive: bool) {
        if !self.can_change_target_selection() {
            return;
        }
        let anchor_gid = match &self.selection_anchor {
            Some(SelectionAnchor::Group(gid))
                if matches!(self.composer_mode, ComposerMode::NewMessage { .. })
                    && !self.is_all_selected() =>
            {
                gid.clone()
            }
            _ => {
                self.toggle_group_target(group);
                return;
            }
        };

        let visible_groups: Vec<GroupSummary> = self
            .build_roster_tree()
            .into_iter()
            .filter_map(|node| match node {
                RosterTreeNode::Group { group, .. } => Some(group),
                RosterTreeNode::Member { .. } => None,
            })
            .collect();
        let Some(anchor_idx) = visible_groups.iter().position(|g| g.group_id == anchor_gid) else {
            self.toggle_group_target(group);
            return;
        };
        let Some(target_idx) = visible_groups
            .iter()
            .position(|g| g.group_id == group.group_id)
        else {
            self.toggle_group_target(group);
            return;
        };

        let (lo, hi) = if anchor_idx <= target_idx {
            (anchor_idx, target_idx)
        } else {
            (target_idx, anchor_idx)
        };
        if !additive {
            self.selected_member_conv_ids.clear();
            self.selected_member_bindings.clear();
            self.selected_group_ids.clear();
            self.selected_group_bindings.clear();
            self.target_tokens.clear();
        }
        for g in &visible_groups[lo..=hi] {
            self.upsert_group_target(&g.name, &g.group_id);
        }
        self.composer_targets_from_prior_send = false;
        self.sync_primary_selection_fields();
        self.recipient_preview = None;
        self.preview_failed = false;
        self.preview_stale_notice = None;
        self.composer_error = None;
    }

    /// Selects `@all` broadcast targeting in `NewMessage` mode.
    pub fn select_all_target(&mut self) {
        self.selected_member_conv_ids.clear();
        self.selected_member_bindings.clear();
        self.selected_group_ids.clear();
        self.selected_group_bindings.clear();
        self.selection_anchor = None;
        self.composer_targets_from_prior_send = false;
        self.composer_mode = ComposerMode::NewMessage {
            msg_type: match self.composer_mode {
                ComposerMode::NewMessage { msg_type } => msg_type,
                ComposerMode::ReplyTo { .. } => MessageType::Request,
            },
        };
        self.target_tokens = vec!["@all".to_string()];
        self.sync_primary_selection_fields();
        self.preview_stale_notice = None;
        self.composer_error = None;
    }

    /// Strips leading whitespace, control characters, and invisible/bidi Unicode formatters
    /// (`Astra H4`) so pasted zero-width prefixes like `\u{200B}@alice` cannot bypass mention
    /// matching or the unresolved-recipient guard.
    pub fn trim_leading_ws_and_invisibles(s: &str) -> &str {
        s.trim_start_matches(|ch: char| {
            ch.is_whitespace()
                || ch.is_control()
                || matches!(
                    ch,
                    '\u{0085}'
                        | '\u{00AD}'
                        | '\u{034F}'
                        | '\u{061C}'
                        | '\u{115F}'..='\u{1160}'
                        | '\u{180B}'..='\u{180E}'
                        | '\u{200B}'..='\u{200F}'
                        | '\u{2028}'..='\u{202E}'
                        | '\u{2060}'..='\u{206F}'
                        | '\u{3164}'
                        | '\u{FE00}'..='\u{FE0F}'
                        | '\u{FEFF}'
                        | '\u{FFA0}'
                        | '\u{FFF9}'..='\u{FFFB}'
                        | '\u{E0000}'..='\u{E01EF}'
                )
        })
    }

    /// Returns `true` when the Composer may safely accept inline `@` recipient selection changes
    /// (strictly `NewMessage` mode with no in-flight or retry-locked operation).
    pub fn can_edit_composer_targets(&self) -> bool {
        matches!(self.composer_mode, ComposerMode::NewMessage { .. })
            && !self.composer_sending
            && self.uncertain_op_id.is_none()
            && self.submitted_op.is_none()
    }

    /// Returns the active leading `@<query>` prefix being typed in the Composer input when
    /// inline `@` recipient autocomplete should be open, or `None` once a space is typed or
    /// the user dismissed this exact query with Escape.
    pub fn active_mention_query(&self) -> Option<&str> {
        if !self.can_edit_composer_targets() {
            return None;
        }
        let leading = Self::trim_leading_ws_and_invisibles(&self.draft_text);
        let after_at = leading.strip_prefix('@')?;
        if after_at.chars().any(char::is_whitespace) {
            return None;
        }
        if self.mention_dismissed_query.as_deref() == Some(after_at) {
            return None;
        }
        Some(after_at)
    }

    /// Returns an unresolved leading `@token` in `NewMessage` mode when the draft still begins
    /// with `@` (after stripping whitespace/invisible formatters) and has NOT been explicitly
    /// dismissed with `Esc` (`Astra H1`/`H4`). Prevents accidentally sending `@typo` or
    /// `\u{200B}@alice` to previously selected targets (e.g. `@all`).
    pub fn unresolved_leading_mention_token(&self) -> Option<&str> {
        if !matches!(self.composer_mode, ComposerMode::NewMessage { .. }) {
            return None;
        }
        let leading = Self::trim_leading_ws_and_invisibles(&self.draft_text);
        if !leading.starts_with('@') {
            return None;
        }
        let tok_end = leading.find(char::is_whitespace).unwrap_or(leading.len());
        let tok = &leading[..tok_end];
        let tok_name = tok.strip_prefix('@').unwrap_or("");
        if self.mention_dismissed_query.as_deref() == Some(tok_name) {
            return None;
        }
        Some(tok)
    }

    /// Returns the currently highlighted candidate index pinned by token (`Astra M2`).
    /// If a live snapshot refresh removed the previously pinned candidate, returns `None`
    /// so `Tab`/`Return` NEVER silently accept a shifted candidate like `@all` until the user
    /// navigates (`Up`/`Down`) or edits the query.
    pub fn selected_mention_index(&self, cands: &[ComposerMentionCandidate]) -> Option<usize> {
        if cands.is_empty() {
            return None;
        }
        if let Some(ref pinned) = self.mention_selected_token {
            cands
                .iter()
                .position(|c| c.token.eq_ignore_ascii_case(pinned))
        } else {
            Some(self.mention_selected_idx.min(cands.len().saturating_sub(1)))
        }
    }

    /// Returns the name (without `@`) of an active mention popup query OR an unresolved leading
    /// `@token` so `Esc` can dismiss either without closing the Inspector drawer (`Astra M1`/`H1`).
    pub fn active_or_unresolved_mention_name(&self) -> Option<&str> {
        if let Some(q) = self.active_mention_query() {
            return Some(q);
        }
        self.unresolved_leading_mention_token()
            .and_then(|tok| tok.strip_prefix('@'))
    }

    /// Counts all members belonging to `group_id` or any nested descendant sub-group (`Astra L1`).
    fn recursive_group_member_count(snap: &WatchSnapshot, group_id: &str) -> usize {
        let mut children_by_parent: HashMap<&str, Vec<&str>> = HashMap::new();
        for g in &snap.groups {
            if let Some(ref pid) = g.parent_group_id {
                children_by_parent
                    .entry(pid.as_str())
                    .or_default()
                    .push(g.group_id.as_str());
            }
        }
        let mut subtree_ids: HashSet<&str> = HashSet::new();
        let mut stack: Vec<(&str, usize)> = vec![(group_id, 0)];
        while let Some((gid, depth)) = stack.pop() {
            if depth > 8 || !subtree_ids.insert(gid) {
                continue;
            }
            if let Some(kids) = children_by_parent.get(gid) {
                for &k in kids {
                    stack.push((k, depth + 1));
                }
            }
        }
        snap.members
            .iter()
            .filter(|m| {
                m.group_id
                    .as_deref()
                    .is_some_and(|gid| subtree_ids.contains(gid))
            })
            .count()
    }

    /// Returns up to 8 ranked `@member`, `@group`, and `@all` autocomplete candidates matching
    /// the currently typed leading `@<query>` in the Composer input.
    pub fn mention_candidates(&self) -> Vec<ComposerMentionCandidate> {
        let Some(query) = self.active_mention_query() else {
            return Vec::new();
        };
        let Some(ref snap) = self.snapshot else {
            return Vec::new();
        };
        let q = query.to_ascii_lowercase();

        let mut members_sorted: Vec<&MemberSummary> = snap.members.iter().collect();
        members_sorted.sort_by(|a, b| {
            let a_act = !a.status.eq_ignore_ascii_case("offline");
            let b_act = !b.status.eq_ignore_ascii_case("offline");
            b_act.cmp(&a_act).then_with(|| {
                a.name
                    .to_ascii_lowercase()
                    .cmp(&b.name.to_ascii_lowercase())
            })
        });

        let mut groups_sorted: Vec<&GroupSummary> = snap.groups.iter().collect();
        groups_sorted.sort_by(|a, b| {
            a.name
                .to_ascii_lowercase()
                .cmp(&b.name.to_ascii_lowercase())
        });

        let total_yard_members = snap.total_members.max(snap.members.len());

        let make_member = |m: &MemberSummary| -> ComposerMentionCandidate {
            let active = !m.status.eq_ignore_ascii_case("offline");
            let state_word = if active { "active" } else { "offline" };
            ComposerMentionCandidate {
                token: format!("@{}", m.name),
                display_name: m.name.clone(),
                detail: format!("{} · {}", m.harness, state_word),
                kind: MentionKind::Member {
                    conversation_id: m.conversation_id.clone(),
                    membership_epoch: m.membership_epoch,
                    harness: m.harness.clone(),
                    active,
                },
            }
        };
        let make_group = |g: &GroupSummary| -> ComposerMentionCandidate {
            let count = Self::recursive_group_member_count(snap, &g.group_id);
            let truncated = snap.members_truncated || snap.groups_truncated;
            let detail = if truncated {
                format!("group · {count}+ members")
            } else {
                format!(
                    "group · {count} member{}",
                    if count == 1 { "" } else { "s" }
                )
            };
            ComposerMentionCandidate {
                token: format!("@{}", g.name),
                display_name: g.name.clone(),
                detail,
                kind: MentionKind::Group {
                    group_id: g.group_id.clone(),
                    member_count: count,
                },
            }
        };
        let make_all = || -> ComposerMentionCandidate {
            ComposerMentionCandidate {
                token: "@all".to_string(),
                display_name: "all".to_string(),
                detail: format!(
                    "broadcast · {total_yard_members} member{}",
                    if total_yard_members == 1 { "" } else { "s" }
                ),
                kind: MentionKind::All {
                    member_count: total_yard_members,
                },
            }
        };

        let mut out: Vec<ComposerMentionCandidate> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        let mut push_unique = |cand: ComposerMentionCandidate| {
            let key = cand.token.to_ascii_lowercase();
            if seen.insert(key) {
                out.push(cand);
            }
        };

        // Tier 0 (`Astra M2`): Exact case-insensitive matches across members, groups, and `@all`
        // strictly ahead of prefix matches so `@all` beats `@allison` and `@backend` beats `@backend-bot`.
        if !q.is_empty() {
            for m in &members_sorted {
                if m.name.eq_ignore_ascii_case(&q) {
                    push_unique(make_member(m));
                }
            }
            for g in &groups_sorted {
                if g.name.eq_ignore_ascii_case(&q) {
                    push_unique(make_group(g));
                }
            }
            if total_yard_members > 0 && q == "all" {
                push_unique(make_all());
            }
        }

        // Tier 1: Prefix matches (or all candidates when query is empty) on members, groups, `@all`.
        for m in &members_sorted {
            if q.is_empty() || m.name.to_ascii_lowercase().starts_with(&q) {
                push_unique(make_member(m));
            }
        }
        for g in &groups_sorted {
            if q.is_empty() || g.name.to_ascii_lowercase().starts_with(&q) {
                push_unique(make_group(g));
            }
        }
        if total_yard_members > 0 && (q.is_empty() || "all".starts_with(&q)) {
            push_unique(make_all());
        }

        // Tier 2: Substring matches on members, then groups.
        if !q.is_empty() {
            for m in &members_sorted {
                if m.name.to_ascii_lowercase().contains(&q) {
                    push_unique(make_member(m));
                }
            }
            for g in &groups_sorted {
                if g.name.to_ascii_lowercase().contains(&q) {
                    push_unique(make_group(g));
                }
            }
        }
        out.truncate(8);
        out
    }

    /// Resolves an exact `@member`, `@group`, or `@all` token against the live snapshot
    /// (case-insensitive) for instant promotion when the user finishes typing `@token `.
    pub fn find_exact_mention_candidate(
        &self,
        raw_token: &str,
    ) -> Option<ComposerMentionCandidate> {
        let name = raw_token.trim().strip_prefix('@')?;
        if name.is_empty() {
            return None;
        }
        let snap = self.snapshot.as_ref()?;
        let total_yard_members = snap.total_members.max(snap.members.len());
        if name.eq_ignore_ascii_case("all") && total_yard_members > 0 {
            return Some(ComposerMentionCandidate {
                token: "@all".to_string(),
                display_name: "all".to_string(),
                detail: format!(
                    "broadcast · {total_yard_members} member{}",
                    if total_yard_members == 1 { "" } else { "s" }
                ),
                kind: MentionKind::All {
                    member_count: total_yard_members,
                },
            });
        }
        if let Some(m) = snap
            .members
            .iter()
            .find(|m| m.name.eq_ignore_ascii_case(name))
        {
            let active = !m.status.eq_ignore_ascii_case("offline");
            return Some(ComposerMentionCandidate {
                token: format!("@{}", m.name),
                display_name: m.name.clone(),
                detail: format!(
                    "{} · {}",
                    m.harness,
                    if active { "active" } else { "offline" }
                ),
                kind: MentionKind::Member {
                    conversation_id: m.conversation_id.clone(),
                    membership_epoch: m.membership_epoch,
                    harness: m.harness.clone(),
                    active,
                },
            });
        }
        if let Some(g) = snap
            .groups
            .iter()
            .find(|g| g.name.eq_ignore_ascii_case(name))
        {
            let count = Self::recursive_group_member_count(snap, &g.group_id);
            let truncated = snap.members_truncated || snap.groups_truncated;
            let detail = if truncated {
                format!("group · {count}+ members")
            } else {
                format!(
                    "group · {count} member{}",
                    if count == 1 { "" } else { "s" }
                )
            };
            return Some(ComposerMentionCandidate {
                token: format!("@{}", g.name),
                display_name: g.name.clone(),
                detail,
                kind: MentionKind::Group {
                    group_id: g.group_id.clone(),
                    member_count: count,
                },
            });
        }
        None
    }

    /// Detects a completed leading `@token ` (followed by whitespace) in `draft_text` that
    /// matches an exact live member, group, or `@all`, returning `(candidate, remainder_draft)`.
    /// Respects `mention_dismissed_query` (`Astra H1`) and strips invisible leading formatters
    /// (`Astra H4`).
    pub fn extract_completed_leading_mention(&self) -> Option<(ComposerMentionCandidate, String)> {
        if !self.can_edit_composer_targets() {
            return None;
        }
        let leading = Self::trim_leading_ws_and_invisibles(&self.draft_text);
        if !leading.starts_with('@') {
            return None;
        }
        let ws_idx = leading.find(char::is_whitespace)?;
        let token = &leading[..ws_idx];
        let tok_name = token.strip_prefix('@')?;
        if self.mention_dismissed_query.as_deref() == Some(tok_name) {
            return None;
        }
        let cand = self.find_exact_mention_candidate(token)?;
        let after = &leading[ws_idx..];
        let remainder = after
            .strip_prefix(' ')
            .unwrap_or_else(|| after.trim_start())
            .to_string();
        Some((cand, remainder))
    }

    /// Promotes an inline `@` mention candidate into the Composer's target list while
    /// invalidating any stale recipient preview until broker `PreviewRecipients` resolves,
    /// preserving `(bound_name, conversation_id, membership_epoch)` bindings for ALL selected
    /// members (`Astra H2`) and replacing carried-over targets from a prior send (`Astra M1`).
    pub fn apply_mention_candidate(&mut self, cand: &ComposerMentionCandidate) {
        if !self.can_edit_composer_targets() {
            return;
        }
        let replacing_targets = self.target_tokens.is_empty()
            || self.composer_targets_from_prior_send
            || (self.target_tokens.len() == 1
                && self.target_tokens[0].eq_ignore_ascii_case("@all"));
        self.composer_targets_from_prior_send = false;
        match &cand.kind {
            MentionKind::All { .. } => {
                self.selected_member_conv_ids.clear();
                self.selected_member_bindings.clear();
                self.selected_group_ids.clear();
                self.selected_group_bindings.clear();
                self.selection_anchor = None;
                self.target_tokens = vec!["@all".to_string()];
            }
            MentionKind::Member {
                conversation_id,
                membership_epoch,
                ..
            } => {
                if replacing_targets {
                    self.selected_member_conv_ids.clear();
                    self.selected_member_bindings.clear();
                    self.selected_group_ids.clear();
                    self.selected_group_bindings.clear();
                    self.target_tokens.clear();
                }
                self.upsert_member_target(&cand.display_name, conversation_id, *membership_epoch);
                self.selection_anchor = Some(SelectionAnchor::Member(conversation_id.clone()));
            }
            MentionKind::Group { group_id, .. } => {
                if replacing_targets {
                    self.selected_group_ids.clear();
                    self.selected_group_bindings.clear();
                    self.selected_member_conv_ids.clear();
                    self.selected_member_bindings.clear();
                    self.target_tokens.clear();
                }
                self.upsert_group_target(&cand.display_name, group_id);
                self.selection_anchor = Some(SelectionAnchor::Group(group_id.clone()));
            }
        }
        self.sync_primary_selection_fields();
        self.recipient_preview = None;
        self.preview_failed = false;
        self.preview_stale_notice = None;
        self.composer_error = None;
        self.mention_selected_idx = 0;
        self.mention_selected_token = None;
        self.mention_dismissed_query = None;
    }

    /// Clears all selected Composer targets when not sending or locked on a retry op.
    pub fn clear_composer_targets(&mut self) {
        if !self.can_edit_composer_targets() {
            return;
        }
        self.selected_member_conv_id = None;
        self.selected_member_binding = None;
        self.selected_member_bindings.clear();
        self.selected_member_conv_ids.clear();
        self.selected_group_id = None;
        self.selected_group_ids.clear();
        self.selected_group_bindings.clear();
        self.selection_anchor = None;
        self.composer_targets_from_prior_send = false;
        self.target_tokens.clear();
        self.recipient_preview = None;
        self.preview_failed = false;
        self.preview_stale_notice = None;
        self.composer_error = None;
    }

    /// Validates that a `PreviewRecipients` response still matches every selected roster/mention
    /// member's `(bound_name, conversation_id, membership_epoch)` in `NewMessage` mode (`H4`, `Astra H2`).
    pub fn validate_recipient_preview(&self, preview: &RecipientPreviewView) -> Result<(), String> {
        if !matches!(self.composer_mode, ComposerMode::NewMessage { .. }) {
            return Ok(());
        }
        if let Some((ref expected_cid, expected_epoch)) = self.selected_member_binding {
            let matches_bound = preview.resolved.len() == 1
                && preview.resolved[0].conversation_id == *expected_cid
                && preview.resolved[0].membership_epoch == expected_epoch;
            if !matches_bound {
                return Err(
                    "Selected member changed identity or epoch since click — re-select target before sending."
                        .to_string(),
                );
            }
        }
        for (bound_name, expected_cid, expected_epoch) in &self.selected_member_bindings {
            let found = preview.resolved.iter().any(|r| {
                r.conversation_id == *expected_cid
                    && r.membership_epoch == *expected_epoch
                    && r.name.eq_ignore_ascii_case(bound_name)
            });
            if !found {
                return Err(
                    "Selected member changed name, identity, or epoch since selection — re-select target before sending."
                        .to_string(),
                );
            }
        }
        Ok(())
    }

    /// Records the immutable identity of a newly submitted Composer operation (`H3`, `Astra H1`),
    /// advancing `op_submit_gen` so stale async completions from any prior op are ignored.
    pub fn begin_composer_submit(
        &mut self,
        op_id: String,
        draft: String,
        recipient_digest: Option<String>,
    ) -> u64 {
        self.op_submit_gen = self.op_submit_gen.wrapping_add(1);
        self.submitted_op = Some(InFlightComposerOp {
            op_id: op_id.clone(),
            draft: draft.clone(),
            mode: self.composer_mode.clone(),
            target_tokens: self.target_tokens.clone(),
            recipient_digest,
        });
        self.pending_send_op_id = Some(op_id);
        self.pending_send_draft = Some(draft);
        self.composer_sending = true;
        self.composer_error = None;
        self.preview_stale_notice = None;
        self.op_submit_gen
    }

    /// Re-arms an identical retry of `submitted_op` while advancing `op_submit_gen` so an older
    /// late-finishing async send attempt cannot race with the active retry (`Astra R6 H1`).
    pub fn begin_composer_retry(&mut self) -> u64 {
        self.op_submit_gen = self.op_submit_gen.wrapping_add(1);
        self.composer_sending = true;
        self.composer_error = None;
        self.preview_stale_notice = None;
        self.op_submit_gen
    }

    /// Returns `true` when a retained retry `submitted_op` no longer matches the current Composer
    /// draft, mode, target tokens, or recipient digest (`Astra H1`).
    pub fn retry_payload_diverged(&self) -> bool {
        let Some(ref sub) = self.submitted_op else {
            return false;
        };
        let cur_digest = self
            .recipient_preview
            .as_ref()
            .map(|p| p.recipient_digest.as_str());
        !sub.retry_payload_matches(
            &self.draft_text,
            &self.composer_mode,
            &self.target_tokens,
            cur_digest,
        )
    }

    /// Clears all in-flight / pending Composer operation tracking after a terminal outcome or
    /// explicit `New op` release, bumping both `op_submit_gen` and `op_check_gen` (`Astra R6 H1`).
    pub fn clear_composer_op_tracking(&mut self) {
        self.composer_sending = false;
        self.submitted_op = None;
        self.pending_send_op_id = None;
        self.pending_send_draft = None;
        self.uncertain_op_id = None;
        self.op_check_in_flight = false;
        self.op_submit_gen = self.op_submit_gen.wrapping_add(1);
        self.op_check_gen = self.op_check_gen.wrapping_add(1);
    }

    /// Switches Composer into explicit `Reply to #short_id` mode (`SIDEBAR_DESIGN_SPEC.md` §4.3).
    /// Preserves `selected_member_binding` alongside `target_tokens` so cancelling or completing
    /// the reply returns to `NewMessage` with the direct member `(conv_id, epoch)` binding intact!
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
        if !self.composer_sending && self.uncertain_op_id.is_none() && self.submitted_op.is_none() {
            self.pending_send_op_id = None;
            self.pending_send_draft = None;
        }
        self.recipient_preview = None;
        self.preview_failed = false;
        self.preview_stale_notice = None;
        self.composer_error = None;
    }

    /// Cleans transient window-scoped flags before persisting `CompanionState` across sidebar
    /// hide/close (`M1`, `H3`, `Round 2 Medium 2`):
    /// - Converts any in-flight `composer_sending` into an uncertain op (preserving `submitted_op`).
    /// - Resets window-scoped `op_check_in_flight` and bumps `op_check_gen` so reopening never
    ///   leaves `"Check op"` permanently stuck on `"Checking…"` (`M1`).
    /// - Clears `attention_hovered` and `attention_focused` so stale hover/focus never keeps
    ///   Attention permanently frozen on reopen.
    pub fn sanitize_for_window_hide(&mut self, now_ms: u64) {
        self.preserve_inflight_send_as_uncertain(
            "Sidebar closed while send was in flight; check op status before retrying.",
        );
        self.op_check_in_flight = false;
        self.op_check_gen = self.op_check_gen.wrapping_add(1);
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
            ComposerMode::ReplyTo { .. } => {
                // Require broker-authoritative `PreviewReply` before sending so operator-originated
                // outgoing messages NEVER mislead the operator about effective recipients (`H2`).
                !self.preview_failed
                    && self
                        .recipient_preview
                        .as_ref()
                        .is_some_and(|p| p.total_count > 0)
            }
            ComposerMode::NewMessage { .. } => {
                if self.target_tokens.is_empty()
                    || self.preview_failed
                    || self.unresolved_leading_mention_token().is_some()
                {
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

    /// Records a `conversation_id`-keyed animated traffic pulse for the 2D Metal Switchboard Canvas
    /// (`350ms` normal duration per `SIDEBAR_DESIGN_SPEC.md` §4.4, `1500ms` static highlight under
    /// `Reduce Motion`, `L2`).
    #[allow(clippy::too_many_lines)]
    pub fn record_traffic_pulse(&mut self, ev: &EventLogEntry, now_ms: u64) {
        let duration_ms = if self.reduce_motion { 1500 } else { 350 };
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
                    alert_id: None,
                    started_at_ms: now_ms,
                    duration_ms,
                })
            }
            "message_replied" => {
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
                    kind: TrafficKind::Reply,
                    short_id,
                    alert_id: None,
                    started_at_ms: now_ms,
                    duration_ms,
                })
            }
            "operator_reply_received" => Some(TrafficPulse {
                id: format!("ev-{}", ev.seq),
                from_conv_id: from_conv,
                to_conv_ids: Vec::new(), // Empty => routes into central OPERATOR hub!
                is_group_wave: false,
                kind: TrafficKind::OperatorReply,
                short_id,
                alert_id: None,
                started_at_ms: now_ms,
                duration_ms,
            }),
            "alert_sent" => Some(TrafficPulse {
                id: format!("ev-{}", ev.seq),
                from_conv_id: from_conv,
                to_conv_ids: Vec::new(),
                is_group_wave: false,
                kind: TrafficKind::Alert,
                short_id: None,
                alert_id: ev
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
                    alert_id: None,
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
            .retain(|p| now_ms.saturating_sub(p.started_at_ms) <= p.duration_ms + 650);
    }

    /// Formats a copyable CLI command using BARE short IDs per `ADR-0003` (never `#short_id`!).
    pub fn copyable_show_command(short_id: &str) -> String {
        let bare = short_id.trim().trim_start_matches('#');
        format!("callyard show {bare}")
    }

    /// Projects current state into the OS menu bar [`TrayViewModel`].
    pub fn to_tray_view_model(&self, sidebar_visible: bool, sliver_visible: bool) -> TrayViewModel {
        let connected = matches!(self.connection, ConnectionState::Connected);
        let top_attention: Vec<TrayAttentionEntry> = if connected {
            self.attention_rows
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
                .collect()
        } else {
            Vec::new()
        };

        TrayViewModel {
            attention_count: self.attention_total_count(),
            top_attention,
            daemon_connected: connected,
            untrusted: matches!(self.connection, ConnectionState::UntrustedOrRevoked { .. }),
            launchd_state: self.daemon_launchd_state.clone(),
            lifecycle_busy: self.daemon_lifecycle_busy.clone(),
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
            show_in_dock: self.show_in_dock,
            global_hotkey_label: self.global_hotkey_label.clone(),
            dock_mode: self.dock_status.mode,
            dock_host_label: self.dock_status.attached_host_label.clone(),
            accessibility_trusted: self.dock_status.trust.is_trusted(),
            saved_layouts: self
                .saved_layouts
                .iter()
                .map(|l| {
                    let hk = l
                        .hotkey
                        .as_deref()
                        .and_then(|h| HotkeySpec::parse(h).ok())
                        .map(|sp| format!(" ({})", sp.mac_display_label()))
                        .unwrap_or_default();
                    TrayLayoutEntry {
                        id: l.id.clone(),
                        label: format!("{}{hk}", l.name),
                    }
                })
                .collect(),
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
            host_window_hint: None,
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
            alerts_truncated: false,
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
        st.apply_snapshot(
            base_snapshot(),
            Vec::new(),
            SnapshotSyncMode::InitialConnect,
            1000,
            100,
        );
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
        st.apply_snapshot(s2, Vec::new(), SnapshotSyncMode::Reconcile, 1600, 105);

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
        st.apply_snapshot(
            base_snapshot(),
            Vec::new(),
            SnapshotSyncMode::InitialConnect,
            1000,
            100,
        );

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
        st.apply_snapshot(
            base_snapshot(),
            Vec::new(),
            SnapshotSyncMode::InitialConnect,
            1000,
            100,
        );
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
        st.apply_snapshot(s1, Vec::new(), SnapshotSyncMode::InitialConnect, 1000, 100);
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
        st.apply_snapshot(
            s2,
            Vec::new(),
            SnapshotSyncMode::ExplicitGapResync,
            1200,
            120,
        );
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

    #[test]
    fn h6_64_recipient_burst_interleaved_with_50_event_snapshot_loses_zero_events_and_detects_real_gaps()
     {
        let mut st = CompanionState::default();
        let mut init = base_snapshot();
        init.latest_seq = 100;
        init.recent_events = vec![EventLogEntry {
            seq: 100,
            event_kind: "member_joined".to_string(),
            payload: serde_json::json!({}),
            created_at: 1000,
        }];
        st.apply_snapshot(
            init,
            Vec::new(),
            SnapshotSyncMode::InitialConnect,
            1000,
            100,
        );
        assert_eq!(st.stream_cursor_seq, 100);

        // A 64-recipient Type-2 request generates 65 sequential events: 101..=165.
        let burst: Vec<EventLogEntry> = (101..=165)
            .map(|seq| EventLogEntry {
                seq,
                event_kind: if seq == 165 {
                    "message_sent".to_string()
                } else {
                    "obligation_owed".to_string()
                },
                payload: serde_json::json!({ "short_id": "b64", "seq": seq }),
                created_at: 1000 + seq,
            })
            .collect();

        // 1. Live stream delivers event 101 -> triggers a mutation/routine `Reconcile` refresh
        //    carrying ONLY the latest 50 events (116..=165) with `latest_seq = 165`!
        st.apply_packet(EventStreamPacket::Event(burst[0].clone()), 1010);
        let mut mid_snap = base_snapshot();
        mid_snap.latest_seq = 165;
        mid_snap.recent_events = burst[15..].to_vec(); // 116..=165 (50 events)
        st.apply_snapshot(mid_snap, Vec::new(), SnapshotSyncMode::Reconcile, 1020, 102);

        // 2. Queued live events 102..=165 now arrive from the healthy 512-entry stream ring!
        for ev in &burst[1..] {
            st.apply_packet(EventStreamPacket::Event(ev.clone()), 1030);
        }

        // 3. Assert ALL 65 events (101..=165) are retained in exact order with ZERO dropped events
        //    and ZERO false gap notices!
        let retained_seqs: Vec<i64> = st.events.iter().map(|e| e.seq).collect();
        let expected_seqs: Vec<i64> = (100..=165).collect();
        assert_eq!(
            retained_seqs, expected_seqs,
            "H6: 64-recipient burst interleaved with 50-event WatchSnapshot must retain every sequence"
        );
        assert!(
            st.gap_notice.is_none(),
            "H6: contiguous delivery must not raise a false gap notice"
        );

        // 4. Genuine missing sequence hole (skip 166..=168, deliver 169) MUST raise an explicit gap notice!
        st.apply_packet(
            EventStreamPacket::Event(EventLogEntry {
                seq: 169,
                event_kind: "message_sent".to_string(),
                payload: serde_json::json!({}),
                created_at: 1200,
            }),
            1040,
        );
        let gap = st
            .gap_notice
            .as_ref()
            .expect("H6/R2-Low5: genuine sequence hole must surface explicit gap notice");
        assert_eq!(gap.dropped_count, 3);
        assert_eq!(gap.first_missed_seq, 166);
        assert_eq!(gap.last_missed_seq, 168);
    }

    #[test]
    fn h2_m10_l2_reply_preview_gate_suppressed_alerts_excluded_and_live_reduce_motion() {
        let mut st = CompanionState::default();
        let mut snap = base_snapshot();
        snap.pending_confirmations.clear();
        snap.total_pending_confirmations = 0;
        // Suppressed alert must be excluded from Attention rows, matching broker `attention_total_count = 0` (`M10`).
        snap.recent_alerts = vec![AlertRecordView {
            alert_id: "alrt-sup".to_string(),
            sender_name: "alpha".to_string(),
            urgency: "normal".to_string(),
            message: "muted alert".to_string(),
            route_taken: "suppressed".to_string(),
            suppressed_reason: Some("muted".to_string()),
            coalesced_count: 1,
            target_host_kind: None,
            target_resume_cmd: None,
            dismissed_at: None,
            created_at: 1000,
        }];
        snap.attention_total_count = 0;
        st.apply_snapshot(
            snap,
            Vec::new(),
            SnapshotSyncMode::InitialConnect,
            1000,
            100,
        );
        assert!(
            st.attention_rows.is_empty(),
            "M10: suppressed alert must not render in Attention strip when attention_total_count=0"
        );

        // `H2`: ReplyTo stays disabled until broker `PreviewReply` resolves!
        st.draft_text = "follow up".to_string();
        st.prime_reply_mode(
            "k7q".to_string(),
            "callyard operator".to_string(),
            Vec::new(),
        );
        assert!(
            !st.can_submit_composer(),
            "H2: ReplyTo must stay disabled until broker PreviewReply resolves"
        );
        st.recipient_preview = Some(RecipientPreviewView {
            recipients: vec!["alpha".to_string(), "beta".to_string()],
            active_count: 2,
            offline_count: 0,
            total_count: 2,
            is_broadcast: false,
            recipient_digest: "d".repeat(64),
            resolved: Vec::new(),
        });
        assert!(st.can_submit_composer());

        // `L2`: Regular traffic pulse duration is 350ms, and live `set_reduce_motion(true)` updates
        // both state and active pulses cleanly!
        let ev = EventLogEntry {
            seq: 20,
            event_kind: "message_sent".to_string(),
            payload: serde_json::json!({
                "short_id": "p1",
                "sender_conv_id": "c1",
                "recipient_conv_ids": ["c2"],
                "msg_type": 1
            }),
            created_at: 1010,
        };
        st.record_traffic_pulse(&ev, 2000);
        assert_eq!(st.traffic_pulses.last().map(|p| p.duration_ms), Some(350));
        st.set_reduce_motion(true, 2050);
        assert!(st.reduce_motion);
        assert_eq!(st.traffic_pulses.last().map(|p| p.duration_ms), Some(1500));

        // `M11`: `normalize_active_tab` clears `ActiveTab::Graph` when leaving compact narrow!
        st.active_tab = ActiveTab::Graph;
        st.normalize_active_tab(true);
        assert_eq!(st.active_tab, ActiveTab::Graph);
        st.normalize_active_tab(false);
        assert_eq!(st.active_tab, ActiveTab::Roster);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn r3_h2_h3_h4_m1_m2_m8_m12_state_invariants() {
        let mut st = CompanionState::default();
        st.apply_snapshot(
            base_snapshot(),
            Vec::new(),
            SnapshotSyncMode::InitialConnect,
            1000,
            100,
        );

        // H3 + M1 + Astra H1: In-flight send survives disconnect AND window hide; op_check_in_flight
        // resets; payload divergence is detected across draft & recipient digest changes!
        st.draft_text = "deploy patch".to_string();
        st.recipient_preview = Some(RecipientPreviewView {
            recipients: vec!["alpha".to_string()],
            resolved: Vec::new(),
            active_count: 1,
            offline_count: 0,
            total_count: 1,
            is_broadcast: false,
            recipient_digest: "dig-77".to_string(),
        });
        st.begin_composer_submit(
            "cmp-op-77".to_string(),
            "deploy patch".to_string(),
            Some("dig-77".to_string()),
        );
        assert!(!st.retry_payload_diverged());
        st.draft_text = "edited unsent draft".to_string();
        assert!(st.retry_payload_diverged());
        st.draft_text = "deploy patch".to_string();
        assert!(!st.retry_payload_diverged());
        st.set_offline("socket closed".to_string());
        assert!(!st.composer_sending);
        assert_eq!(st.uncertain_op_id.as_deref(), Some("cmp-op-77"));
        assert!(st.submitted_op.is_some());
        assert!(
            st.to_tray_view_model(true, false).top_attention.is_empty(),
            "M2: disconnected tray must not expose stale top_attention rows"
        );

        // Astra M5: historical replayed event older than `snapshot_watermark_seq` merges into
        // `events` without regressing authoritative `paused` / `alerts_muted` state!
        let mut snap_unpaused = base_snapshot();
        snap_unpaused.latest_seq = 50;
        snap_unpaused.paused = false;
        snap_unpaused.alerts_muted = false;
        st.stream_cursor_seq = 5;
        st.apply_snapshot(
            snap_unpaused,
            Vec::new(),
            SnapshotSyncMode::Reconcile,
            1050,
            105,
        );
        assert_eq!(st.snapshot_watermark_seq, 50);
        st.apply_packet(
            EventStreamPacket::Event(EventLogEntry {
                seq: 6,
                event_kind: "yard_paused".to_string(),
                payload: serde_json::json!({"reason": "stale pause"}),
                created_at: 80,
            }),
            1060,
        );
        assert!(
            st.events.iter().any(|e| e.seq == 6),
            "historical replayed event should still merge into stream log"
        );
        assert!(
            !st.snapshot.as_ref().expect("snap").paused,
            "Astra M5: historical event seq=6 <= watermark=50 must NOT regress authoritative paused=false"
        );

        st.op_check_in_flight = true;
        let prev_gen = st.op_check_gen;
        st.sanitize_for_window_hide(1200);
        assert!(
            !st.op_check_in_flight,
            "M1: hide must clear op_check_in_flight"
        );
        assert_ne!(st.op_check_gen, prev_gen, "M1: hide must bump op_check_gen");
        assert_eq!(st.uncertain_op_id.as_deref(), Some("cmp-op-77"));

        // H4: Direct member selection binds `(conv_id, epoch)` and rejects renamed/replaced preview!
        let m_alpha = st.snapshot.as_ref().unwrap().members[0].clone();
        st.select_member_target(&m_alpha);
        let mismatched = RecipientPreviewView {
            recipients: vec!["alpha".to_string()],
            active_count: 1,
            offline_count: 0,
            total_count: 1,
            is_broadcast: false,
            recipient_digest: "e".repeat(64),
            resolved: vec![callyard_protocol::ResolvedRecipientSummary {
                conversation_id: "c-other".to_string(),
                membership_epoch: 1,
                name: "alpha".to_string(),
                status: "active".to_string(),
            }],
        };
        assert!(
            st.validate_recipient_preview(&mismatched).is_err(),
            "H4: preview resolving a different conversation_id must be rejected"
        );
        let matched = RecipientPreviewView {
            resolved: vec![callyard_protocol::ResolvedRecipientSummary {
                conversation_id: "c1".to_string(),
                membership_epoch: 1,
                name: "alpha".to_string(),
                status: "active".to_string(),
            }],
            ..mismatched
        };
        assert!(st.validate_recipient_preview(&matched).is_ok());

        // M8: Snapshot refreshes confirmation detail `expires_at` (sleep reconciliation extension).
        st.active_confirmation_detail = Some(ConfirmationDetailView {
            confirmation_id: "cfm-1".to_string(),
            action_kind: "purge".to_string(),
            binding_sha256: "sha1".to_string(),
            status: "pending".to_string(),
            initiator_surface: "outside_terminal".to_string(),
            approver_surface: None,
            display_summary: "purge".to_string(),
            display_json: Some(serde_json::json!({"complete": true})),
            created_at: 1000,
            expires_at: 1500,
        });
        let mut s_ext = base_snapshot();
        s_ext.pending_confirmations[0].expires_at = 2500;
        st.apply_snapshot(s_ext, Vec::new(), SnapshotSyncMode::Reconcile, 1300, 1600);
        assert_eq!(
            st.active_confirmation_detail.as_ref().map(|d| d.expires_at),
            Some(2500),
            "M8: open confirmation modal must adopt updated expires_at from snapshot"
        );
        assert!(!st.modal_obsolete);

        // M12: `alert_sent` uses `sender_conv_id` + `alert_id` (not `short_id`), and multi-recipient
        // `message_replied` activates `is_group_wave`!
        st.record_traffic_pulse(
            &EventLogEntry {
                seq: 30,
                event_kind: "alert_sent".to_string(),
                payload: serde_json::json!({
                    "alert_id": "alrt-42",
                    "sender_conv_id": "c1",
                    "sender_name": "alpha"
                }),
                created_at: 1600,
            },
            2000,
        );
        let alert_p = st.traffic_pulses.last().expect("alert pulse");
        assert_eq!(alert_p.from_conv_id.as_deref(), Some("c1"));
        assert_eq!(alert_p.alert_id.as_deref(), Some("alrt-42"));
        assert!(alert_p.short_id.is_none());

        st.record_traffic_pulse(
            &EventLogEntry {
                seq: 31,
                event_kind: "message_replied".to_string(),
                payload: serde_json::json!({
                    "short_id": "r8z",
                    "sender_conv_id": "c1",
                    "recipient_conv_ids": ["c2", "c3"],
                    "group_names": ["eng"]
                }),
                created_at: 1601,
            },
            2010,
        );
        let reply_p = st.traffic_pulses.last().expect("reply pulse");
        assert!(
            reply_p.is_group_wave,
            "M12: group reply must emit group wave"
        );
        assert_eq!(reply_p.short_id.as_deref(), Some("r8z"));

        // Astra R4 + R7 Low 1: Returning from ReplyTo preserves prior NewMessage `(conv_id, epoch)`
        // binding, AND while in ReplyTo mode `validate_recipient_preview` does NOT reject multi-recipient replies!
        let saved_binding = st.selected_member_binding.clone();
        st.prime_reply_mode("k7q".to_string(), "alpha".to_string(), Vec::new());
        assert_eq!(
            st.selected_member_binding, saved_binding,
            "entering ReplyTo must preserve prior NewMessage selected_member_binding for Cancel/return"
        );
        let reply_preview = RecipientPreviewView {
            recipients: vec!["alpha".to_string(), "beta".to_string()],
            active_count: 2,
            offline_count: 0,
            total_count: 2,
            is_broadcast: false,
            recipient_digest: "f".repeat(64),
            resolved: vec![
                callyard_protocol::ResolvedRecipientSummary {
                    conversation_id: "c1".to_string(),
                    membership_epoch: 1,
                    name: "alpha".to_string(),
                    status: "active".to_string(),
                },
                callyard_protocol::ResolvedRecipientSummary {
                    conversation_id: "c2".to_string(),
                    membership_epoch: 1,
                    name: "beta".to_string(),
                    status: "active".to_string(),
                },
            ],
        };
        assert!(
            st.validate_recipient_preview(&reply_preview).is_ok(),
            "R7 Low 1: ReplyTo preview validation must not reject using preserved NewMessage binding"
        );
        assert!(StreamFilter::Messages.matches("delivery_retryable"));
        assert!(StreamFilter::Messages.matches("delivery_dropped"));
        assert!(StreamFilter::OperatorReplies.matches("operator_reply_updated"));
        assert!(StreamFilter::System.matches("confirmation_consumed"));
        assert!(StreamFilter::System.matches("member_described"));
        assert!(StreamFilter::System.matches("session_ended"));
        assert!(StreamFilter::System.matches("alerts_mute_changed"));
    }

    #[test]
    fn composer_inline_at_mention_matching_and_promotion_preserves_invariants() {
        let mut st = CompanionState::new(ThemeId::default(), false);
        st.connection = ConnectionState::Connected;
        let mut snap = base_snapshot();
        snap.total_members = 12;
        snap.members = vec![
            sample_member("c1", "callyard-support", Some("g-be"), 0, "active"),
            sample_member("c2", "claude-offline", Some("g-be-sub"), 1, "offline"),
            sample_member("c3", "allison", None, 2, "active"),
            sample_member("c4", "backend-bot", None, 3, "active"),
        ];
        snap.groups = vec![
            GroupSummary {
                group_id: "g-be".to_string(),
                name: "backend".to_string(),
                parent_group_id: None,
                display_order: 0,
                revision: 1,
                description: "backend".to_string(),
                member_conv_ids: vec!["c1".to_string()],
            },
            GroupSummary {
                group_id: "g-be-sub".to_string(),
                name: "db".to_string(),
                parent_group_id: Some("g-be".to_string()),
                display_order: 1,
                revision: 1,
                description: "db".to_string(),
                member_conv_ids: vec!["c2".to_string()],
            },
        ];
        st.apply_snapshot(
            snap,
            Vec::new(),
            SnapshotSyncMode::InitialConnect,
            1000,
            1000,
        );

        // 1. Typing `@` lists active members before offline, then groups, then `@all`
        //    with recursive nested group counts and `total_members` for `@all` (`Astra L1`).
        st.draft_text = "@".to_string();
        let all_cands = st.mention_candidates();
        assert_eq!(all_cands[0].token, "@allison");
        assert_eq!(all_cands[1].token, "@backend-bot");
        assert_eq!(all_cands[2].token, "@callyard-support");
        assert_eq!(all_cands[3].token, "@claude-offline");
        assert_eq!(all_cands[4].token, "@backend");
        assert_eq!(all_cands[4].detail, "group · 2 members");
        assert_eq!(all_cands[5].token, "@db");
        assert_eq!(all_cands[5].detail, "group · 1 member");
        assert_eq!(all_cands[6].token, "@all");
        assert_eq!(all_cands[6].detail, "broadcast · 12 members");

        // 2. Exact match Tier 0 strictly beats prefix matches (`Astra M2`):
        //    `@all` beats `@allison`, and exact group `@backend` beats `@backend-bot`.
        st.draft_text = "@all".to_string();
        let all_q = st.mention_candidates();
        assert_eq!(all_q[0].token, "@all");
        assert_eq!(all_q[1].token, "@allison");

        st.draft_text = "@backend".to_string();
        let be_q = st.mention_candidates();
        assert_eq!(be_q[0].token, "@backend");
        assert_eq!(be_q[1].token, "@backend-bot");

        // 3. Completing `@callyard-support hello` extracts the exact member and preserves `"hello"`.
        st.draft_text = "@callyard-support hello".to_string();
        assert!(st.active_mention_query().is_none());
        let (cand, rem) = st
            .extract_completed_leading_mention()
            .expect("completed leading mention");
        assert_eq!(cand.token, "@callyard-support");
        assert_eq!(rem, "hello");
        st.apply_mention_candidate(&cand);
        assert_eq!(st.target_tokens, vec!["@callyard-support"]);
        assert_eq!(st.selected_member_binding, Some(("c1".to_string(), 1)));
        assert_eq!(
            st.selected_member_bindings,
            vec![("callyard-support".to_string(), "c1".to_string(), 1)]
        );
        assert!(st.recipient_preview.is_none());

        // 4. Multi-target selection retains per-member `(name, conv_id, epoch)` bindings (`Astra H2`),
        //    catching BOTH epoch drift AND rename+reacquire attacks inside a group!
        st.draft_text = "@allison ping".to_string();
        let (cand2, rem2) = st
            .extract_completed_leading_mention()
            .expect("second member mention");
        assert_eq!(cand2.token, "@allison");
        assert_eq!(rem2, "ping");
        st.apply_mention_candidate(&cand2);
        assert_eq!(st.target_tokens, vec!["@callyard-support", "@allison"]);
        assert_eq!(st.selected_member_binding, None);
        assert_eq!(
            st.selected_member_bindings,
            vec![
                ("callyard-support".to_string(), "c1".to_string(), 1),
                ("allison".to_string(), "c3".to_string(), 1),
            ]
        );
        let ok_preview = RecipientPreviewView {
            recipients: vec!["@callyard-support".to_string(), "@allison".to_string()],
            resolved: vec![
                callyard_protocol::ResolvedRecipientSummary {
                    conversation_id: "c1".to_string(),
                    name: "callyard-support".to_string(),
                    membership_epoch: 1,
                    status: "active".to_string(),
                },
                callyard_protocol::ResolvedRecipientSummary {
                    conversation_id: "c3".to_string(),
                    name: "allison".to_string(),
                    membership_epoch: 1,
                    status: "active".to_string(),
                },
            ],
            active_count: 2,
            offline_count: 0,
            total_count: 2,
            is_broadcast: false,
            recipient_digest: "d-ok".to_string(),
        };
        assert!(st.validate_recipient_preview(&ok_preview).is_ok());
        let mut drifted = ok_preview.clone();
        drifted.resolved[1].membership_epoch = 2;
        assert!(
            st.validate_recipient_preview(&drifted).is_err(),
            "multi-target preview must reject epoch drift on ANY selected member (Astra H2)"
        );
        let mut renamed_reacquired = ok_preview.clone();
        renamed_reacquired.resolved[1].name = "allison-renamed".to_string();
        renamed_reacquired
            .resolved
            .push(callyard_protocol::ResolvedRecipientSummary {
                conversation_id: "c-impostor".to_string(),
                name: "allison".to_string(),
                membership_epoch: 1,
                status: "active".to_string(),
            });
        assert!(
            st.validate_recipient_preview(&renamed_reacquired).is_err(),
            "multi-target preview must reject rename+reacquire identity swaps (Astra H2)"
        );

        // 5. Unresolved leading `@typo` AND invisible-prefixed `\u{200B}@allison` both block
        //    sending even when valid targets exist (`Astra H1`/`H4`), and Esc dismissal prevents
        //    subsequent space from auto-promoting `@all` (`Astra H1`).
        st.recipient_preview = Some(ok_preview.clone());
        st.draft_text = "@typo".to_string();
        assert_eq!(st.unresolved_leading_mention_token(), Some("@typo"));
        assert!(!st.can_submit_composer());
        st.draft_text = "\u{200B}@allison private".to_string();
        assert_eq!(st.unresolved_leading_mention_token(), Some("@allison"));
        assert!(!st.can_submit_composer());
        st.draft_text = "@all hi".to_string();
        st.mention_dismissed_query = Some("all".to_string());
        assert!(
            st.extract_completed_leading_mention().is_none(),
            "Astra H1: Esc-dismissed `@all` must NOT auto-promote when space is typed"
        );
        assert!(st.can_submit_composer());

        // 6. Carried-over targets from a prior send are REPLACED by a new leading `@` mention
        //    instead of silently accumulating (`Astra M1`).
        st.mention_dismissed_query = None;
        st.composer_targets_from_prior_send = true;
        st.draft_text = "@allison private".to_string();
        let (cand3, _) = st
            .extract_completed_leading_mention()
            .expect("replace carried-over target");
        st.apply_mention_candidate(&cand3);
        assert_eq!(
            st.target_tokens,
            vec!["@allison"],
            "Astra M1: new `@bob` after a completed send must replace prior targets"
        );
        assert!(!st.composer_targets_from_prior_send);

        // 7. Pinned token selection (`Astra M2`): if a live roster refresh removes the pinned
        //    member, `selected_mention_index` returns `None` instead of silently jumping to `@all`.
        st.draft_text = "@all".to_string();
        let cands_before = st.mention_candidates();
        assert_eq!(cands_before[0].token, "@all");
        assert_eq!(cands_before[1].token, "@allison");
        st.mention_selected_token = Some("@allison".to_string());
        assert_eq!(st.selected_mention_index(&cands_before), Some(1));
        let only_all = vec![cands_before[0].clone()];
        assert_eq!(
            st.selected_mention_index(&only_all),
            None,
            "Astra M2: vanishing pinned member must NOT silently shift selection to `@all`"
        );

        // 8. Truncated snapshot annotates group counts with `+` (`Astra L1`).
        if let Some(ref mut s) = st.snapshot {
            s.members_truncated = true;
        }
        st.draft_text = "@backend".to_string();
        let trunc_cands = st.mention_candidates();
        assert_eq!(trunc_cands[0].detail, "group · 2+ members");

        // 9. ReplyTo mode never triggers inline `@` matching or unresolved-mention blocking.
        st.mention_dismissed_query = None;
        st.prime_reply_mode(
            "a4k".to_string(),
            "callyard-support".to_string(),
            Vec::new(),
        );
        st.draft_text = "@cal".to_string();
        assert!(st.active_mention_query().is_none());
        assert!(st.unresolved_leading_mention_token().is_none());
        assert!(st.mention_candidates().is_empty());
    }

    #[test]
    fn window_behavior_defaults_and_paired_host_matching() {
        let cfg = CompanionConfig::default();
        assert!(
            !cfg.always_on_top,
            "Companion must NOT default to always-on-top"
        );
        assert!(cfg.surface_with_host_app);
        assert!(cfg.auto_pair_on_first_join);

        let st = CompanionState::new(ThemeId::default(), false);
        assert!(!st.always_on_top);
        assert!(st.surface_with_host_app);
        assert!(st.auto_pair_on_first_join);
        assert!(st.paired_host.is_none());

        let cmux = PairedHostApp {
            pid: Some(4200),
            bundle_id: Some("com.cmuxterm.app".to_string()),
            app_name: "cmux".to_string(),
            source: PairedHostSource::AutoFirstJoin {
                member_name: "callyard-support".to_string(),
            },
        };
        assert!(cmux.matches_frontmost(4200, None));
        assert!(cmux.matches_frontmost(9999, Some("COM.CMUXTERM.APP")));
        assert!(!cmux.matches_frontmost(9999, Some("com.google.Chrome")));
        assert_eq!(cmux.display_label(), "cmux (auto · @callyard-support)");
    }

    #[test]
    fn multi_target_modifier_click_and_at_mentions_preserve_visible_highlights() {
        let mut st = CompanionState::new(ThemeId::default(), false);
        let mut m1 = sample_member("c1", "alpha", Some("g1"), 0, "active");
        m1.membership_epoch = 2;
        let mut m2 = sample_member("c2", "beta", None, 1, "active");
        m2.membership_epoch = 3;
        let g1 = GroupSummary {
            group_id: "g1".to_string(),
            name: "backend".to_string(),
            parent_group_id: None,
            display_order: 0,
            revision: 1,
            description: String::new(),
            member_conv_ids: vec!["c1".to_string()],
        };
        let mut snap = base_snapshot();
        snap.members = vec![m1.clone(), m2.clone()];
        snap.total_members = 2;
        snap.groups = vec![g1.clone()];
        st.apply_snapshot(snap, Vec::new(), SnapshotSyncMode::Reconcile, 1000, 1000);

        // 1. Plain click selects one member and highlights it.
        st.select_member_target(&m1);
        assert!(st.is_member_selected("c1"));
        assert!(!st.is_member_selected("c2"));
        assert_eq!(st.selected_member_conv_id.as_deref(), Some("c1"));
        assert_eq!(st.selected_member_binding, Some(("c1".to_string(), 2)));

        // 2. ⌘-click (`toggle_member_target`) adds second member while keeping BOTH highlighted!
        st.toggle_member_target(&m2);
        assert!(st.is_member_selected("c1"));
        assert!(st.is_member_selected("c2"));
        assert_eq!(st.target_tokens, vec!["@alpha", "@beta"]);
        assert_eq!(st.selected_member_conv_id, None);
        assert_eq!(st.selected_member_binding, None);
        assert_eq!(
            st.selected_member_bindings,
            vec![
                ("alpha".to_string(), "c1".to_string(), 2),
                ("beta".to_string(), "c2".to_string(), 3),
            ]
        );

        // 3. ⌘-click (`toggle_group_target`) adds a group alongside the two members — all 3 stay highlighted!
        st.toggle_group_target(&g1);
        assert!(st.is_member_selected("c1"));
        assert!(st.is_member_selected("c2"));
        assert!(st.is_group_selected("g1"));
        assert_eq!(st.target_tokens, vec!["@alpha", "@beta", "@backend"]);

        // 4. Even if `g1` was renamed after selection, ⌘-clicking it off removes its bound `@backend`
        //    token without leaving an invisible orphan (`M2`)!
        let mut g1_renamed = g1.clone();
        g1_renamed.name = "backend-v2".to_string();
        st.toggle_group_target(&g1_renamed);
        assert!(!st.is_group_selected("g1"));
        assert_eq!(st.target_tokens, vec!["@alpha", "@beta"]);

        // Even if `m2` was renamed before deselection, ⌘-clicking by `conversation_id` removes its bound token!
        let mut m2_renamed = m2.clone();
        m2_renamed.name = "beta-renamed".to_string();
        st.toggle_member_target(&m2_renamed);
        assert!(!st.is_member_selected("c2"));
        assert!(st.is_member_selected("c1"));
        assert_eq!(st.target_tokens, vec!["@alpha"]);
        assert_eq!(st.selected_member_conv_id.as_deref(), Some("c1"));
        assert_eq!(st.selected_member_binding, Some(("c1".to_string(), 2)));

        // 5. ⌘-clicking the last selected member off clears selection cleanly.
        st.toggle_member_target(&m1);
        assert!(!st.is_member_selected("c1"));
        assert!(st.target_tokens.is_empty());
        assert!(st.selected_member_bindings.is_empty());

        // 6. Typing `@alpha` then `@beta` keeps BOTH visibly highlighted (regression fix!).
        st.draft_text = "@alpha hi".to_string();
        let (c_a, _) = st.extract_completed_leading_mention().expect("alpha");
        st.apply_mention_candidate(&c_a);
        st.draft_text = "@beta hi".to_string();
        let (c_b, _) = st.extract_completed_leading_mention().expect("beta");
        st.apply_mention_candidate(&c_b);
        assert_eq!(st.target_tokens, vec!["@alpha", "@beta"]);
        assert!(st.is_member_selected("c1"));
        assert!(st.is_member_selected("c2"));

        // 7. After a send (`composer_targets_from_prior_send = true`), targets remain visually
        //    highlighted, so ⌘-clicking a highlighted member deselects it (`M1`)!
        st.composer_targets_from_prior_send = true;
        st.toggle_member_target(&m1);
        assert_eq!(st.target_tokens, vec!["@beta"]);
        assert!(!st.is_member_selected("c1"));
        assert!(st.is_member_selected("c2"));
        assert!(!st.composer_targets_from_prior_send);

        // 8. `@all` clears individual highlights and marks `is_all_selected()`; ⌘-clicking a
        //    member replaces `@all` cleanly.
        st.select_all_target();
        assert!(st.is_all_selected());
        assert!(!st.is_member_selected("c2"));
        // Entering ReplyTo hides `@all` / member / group highlights (`L2`), and cancelling restores them!
        st.prime_reply_mode("a4k".to_string(), "alpha".to_string(), Vec::new());
        assert!(!st.is_all_selected());
        st.composer_mode = ComposerMode::NewMessage {
            msg_type: MessageType::Request,
        };
        assert!(st.is_all_selected());

        st.toggle_member_target(&m1);
        assert!(!st.is_all_selected());
        assert!(st.is_member_selected("c1"));
        assert_eq!(st.target_tokens, vec!["@alpha"]);

        // 9. Selection changes are ignored while `composer_sending` is true.
        st.composer_sending = true;
        st.toggle_member_target(&m2);
        assert!(!st.is_member_selected("c2"));
        assert_eq!(st.target_tokens, vec!["@alpha"]);
        st.composer_sending = false;

        // 10. Shift-click selects inclusive range between anchor and clicked item in Roster order;
        //     subsequent Shift-click extends/shrinks from the same fixed anchor; `⌘+Shift-click`
        //     (`additive = true`) keeps prior non-contiguous selections!
        let m3 = sample_member("c3", "gamma", None, 2, "active");
        let m4 = sample_member("c4", "delta", None, 3, "active");
        let g2 = GroupSummary {
            group_id: "g2".to_string(),
            name: "frontend".to_string(),
            parent_group_id: None,
            display_order: 1,
            revision: 1,
            description: String::new(),
            member_conv_ids: Vec::new(),
        };
        let mut snap4 = base_snapshot();
        snap4.members = vec![m1.clone(), m2.clone(), m3.clone(), m4.clone()];
        snap4.total_members = 4;
        snap4.groups = vec![g1.clone(), g2.clone()];
        st.apply_snapshot(snap4, Vec::new(), SnapshotSyncMode::Reconcile, 1100, 1100);

        // Visible Roster order: group `backend` -> `alpha`; group `frontend`; ungrouped `beta`, `gamma`, `delta`.
        st.select_member_target(&m1);
        st.composer_targets_from_prior_send = true;
        // Shift-click right after a send still honors the visible `alpha` anchor (`M1`)!
        st.range_select_member_target(&m3, false);
        assert_eq!(st.target_tokens, vec!["@alpha", "@beta", "@gamma"]);
        assert_eq!(
            st.selected_member_bindings,
            vec![
                ("alpha".to_string(), "c1".to_string(), 2),
                ("beta".to_string(), "c2".to_string(), 3),
                ("gamma".to_string(), "c3".to_string(), 1),
            ]
        );
        assert!(st.is_member_selected("c1"));
        assert!(st.is_member_selected("c2"));
        assert!(st.is_member_selected("c3"));
        assert!(!st.is_member_selected("c4"));
        assert!(!st.is_group_selected("g1"));

        // Shrinking the range from the same anchor (`c1` -> `c2`) drops `gamma` cleanly!
        st.range_select_member_target(&m2, false);
        assert_eq!(st.target_tokens, vec!["@alpha", "@beta"]);
        assert!(!st.is_member_selected("c3"));

        // Backward range (`delta` -> `beta`) selects `[beta, gamma, delta]`.
        st.select_member_target(&m4);
        st.range_select_member_target(&m2, false);
        assert_eq!(st.target_tokens, vec!["@beta", "@gamma", "@delta"]);

        // Additive range (`⌘+Shift-click`) after an epoch change & rename updates bindings cleanly (`M4`)!
        st.select_member_target(&m1);
        st.toggle_member_target(&m3);
        let mut m3_reclaimed = m3.clone();
        m3_reclaimed.name = "gamma-new".to_string();
        m3_reclaimed.membership_epoch = 9;
        let mut snap4b = base_snapshot();
        snap4b.members = vec![m1.clone(), m2.clone(), m3_reclaimed.clone(), m4.clone()];
        snap4b.total_members = 4;
        snap4b.groups = vec![g1.clone(), g2.clone()];
        st.apply_snapshot(snap4b, Vec::new(), SnapshotSyncMode::Reconcile, 1150, 1150);
        st.range_select_member_target(&m4, true);
        assert_eq!(st.target_tokens, vec!["@alpha", "@gamma-new", "@delta"]);
        assert_eq!(
            st.selected_member_bindings,
            vec![
                ("alpha".to_string(), "c1".to_string(), 2),
                ("gamma-new".to_string(), "c3".to_string(), 9),
                ("delta".to_string(), "c4".to_string(), 1),
            ]
        );

        // Anchor hidden inside a collapsed group falls back cleanly to toggling the clicked member.
        st.select_member_target(&m1);
        st.collapsed_groups.insert("g1".to_string());
        st.range_select_member_target(&m4, false);
        assert!(st.is_member_selected("c1"));
        assert!(st.is_member_selected("c4"));
        assert!(!st.is_member_selected("c2"));
        st.collapsed_groups.remove("g1");

        // Group inclusive range (`g1` -> `g2`) selects both groups cleanly, and switching to a
        // member Shift-click falls back cleanly to adding that member.
        st.select_group_target(&g1);
        st.range_select_group_target(&g2, false);
        assert_eq!(st.target_tokens, vec!["@backend", "@frontend"]);
        assert!(st.is_group_selected("g1"));
        assert!(st.is_group_selected("g2"));
        st.range_select_member_target(&m2, false);
        assert_eq!(st.target_tokens, vec!["@backend", "@frontend", "@beta"]);
        assert!(st.is_member_selected("c2"));

        // ReplyTo hides member/group highlights; Shift-clicking exits ReplyTo into NewMessage cleanly.
        st.prime_reply_mode("a4k".to_string(), "alpha".to_string(), Vec::new());
        assert!(!st.is_member_selected("c2"));
        assert!(!st.is_group_selected("g1"));
        st.range_select_member_target(&m1, false);
        assert!(matches!(st.composer_mode, ComposerMode::NewMessage { .. }));
        assert_eq!(st.target_tokens, vec!["@alpha"]);
        assert!(st.is_member_selected("c1"));
    }
}
