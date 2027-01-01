//! Complete Phase A Companion Sidebar & Switchboard UI (`M4.5a-04`..`05`, `SIDEBAR_DESIGN_SPEC.md`).
//!
//! Supports all four responsive width tiers (`300–319px` compact narrow, `320–440px` docked rail,
//! `441–679px` medium single-column, `>= 680px` wide two-column split), all four WCAG-verified
//! themes, anti-misclick `Attention` hover/focus freeze & 400ms disarm, full untruncated
//! confirmation review modal, hierarchical Groups & Roster tree, two-mode Operator Mail Composer,
//! filtered Stream & Inspector Drawer, `⌘K` Command Palette, and live 2D Metal Switchboard Canvas.

use std::io::Write as _;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use callyard_protocol::{
    ConfirmationDecisionKind, ErrorCode, FocusedWindowHint, GuardrailMode, MemberSummary,
    MessageType, RpcResult, sanitize_inline_text,
};
use gpui_kit::base::FocusTrapElement as _;
use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::input::{
    Escape as InputEscape, IndentInline as InputIndentInline, Input, InputEvent, InputState,
    MoveDown as InputMoveDown, MoveUp as InputMoveUp,
};
use gpui_kit::component::label::Label;
use gpui_kit::component::{Disableable, Selectable, Sizable};
use gpui_kit::prelude::*;
use gpui_kit::{
    App, Context, Entity, FocusHandle, Focusable, KeyBinding, ScrollHandle, SharedString, Window,
    actions, div, px, rgb,
};
use uuid::Uuid;

use crate::canvas::{CanvasHit, render_switchboard_canvas};
use crate::client::{ClientError, CompanionClient, StreamHandle, now_ms};
use crate::config::{
    CompanionConfig, DEFAULT_UI_SCALE, SYSTEM_UI_FONT_FAMILY, normalize_canvas_fps,
    sanitize_font_family,
};
use crate::docking::{
    AccessibilityTrust, DEFAULT_GLOBAL_HOTKEY, DockMode, DockSuspendReason, HotkeySpec,
    SIDEBAR_MAX_WIDTH, SIDEBAR_MIN_WIDTH, SPLIT_DIVIDER_PX,
};
use crate::state::{
    ActionNotice, ActiveTab, AttentionKind, CompanionState, ComposerMentionCandidate, ComposerMode,
    ConnectionState, DaemonLaunchdState, GroupDialogMode, InspectedDetail, LoadedMessageDetail,
    MentionKind, NoticeLevel, RosterTreeNode, StreamFilter,
};
use crate::theme::{
    ThemeId, ThemePalette, apply_ui_font_to_gpui_theme, curated_installed_ui_fonts,
    enumerate_user_font_families, resolve_active_ui_font,
};

actions!(
    companion_ui,
    [
        TabRoster,
        TabStream,
        TabGraph,
        TogglePalette,
        ToggleSettings,
        ZoomIn,
        ZoomOut,
        ZoomReset,
        FocusComposer,
        SubmitComposer,
        DismissOverlay,
        ReorderMemberUp,
        ReorderMemberDown,
    ]
);

/// Registers Companion in-app keyboard shortcuts (`SIDEBAR_DESIGN_SPEC.md` §6).
pub fn register_keybindings(cx: &mut App) {
    cx.bind_keys([
        KeyBinding::new("cmd-1", TabRoster, None),
        KeyBinding::new("cmd-2", TabStream, None),
        KeyBinding::new("cmd-3", TabGraph, None),
        KeyBinding::new("cmd-k", TogglePalette, None),
        KeyBinding::new("cmd-,", ToggleSettings, None),
        KeyBinding::new("cmd-=", ZoomIn, None),
        KeyBinding::new("cmd--", ZoomOut, None),
        KeyBinding::new("cmd-0", ZoomReset, None),
        KeyBinding::new("cmd-l", FocusComposer, None),
        KeyBinding::new("cmd-enter", SubmitComposer, None),
        KeyBinding::new("cmd-up", ReorderMemberUp, None),
        KeyBinding::new("cmd-down", ReorderMemberDown, None),
        KeyBinding::new("escape", DismissOverlay, None),
    ]);
}

/// Copies plain text to the macOS pasteboard strictly via `execve` `/usr/bin/pbcopy` (zero shell).
pub fn copy_to_clipboard(text: &str) {
    if let Ok(mut child) = Command::new("/usr/bin/pbcopy")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(text.as_bytes());
        }
        let _ = child.wait();
    }
}

fn wall_epoch_secs() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
    )
    .unwrap_or(0)
}

/// Returns `true` for Unicode bidi overrides, isolates, invisible/zero-width formatters,
/// fillers, variation selectors, interlinear annotations, tag characters, or non-ASCII line
/// separators that could visually reorder or conceal approval payload text (`M2`, `R2-Low8`, `R3-Low8`).
const fn is_bidi_or_invisible_format(ch: char) -> bool {
    matches!(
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
}

/// Formats untrusted text for human inspection while visibly escaping control, bidi, and
/// zero-width format characters (`B4`, `M2`).
pub(crate) fn escape_visible_controls(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\n' => out.push('\n'),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            c if c.is_control() || is_bidi_or_invisible_format(c) => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{{{:04X}}}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out
}

/// Responsive layout tier computed strictly from live window width (`SIDEBAR_DESIGN_SPEC.md` §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WidthTier {
    /// `300–319px`: ultra-compact single column; canvas moves into `Graph` tab; badges overflow.
    CompactNarrow,
    /// `320–440px`: primary docked rail; pinned Attention + inline canvas + `Roster | Stream` tabs.
    DockedRail,
    /// `441–679px`: medium single column with roomier canvas and uncollapsed metadata.
    MediumSingle,
    /// `>= 680px`: two-column workspace (left rail + right live canvas & stream/inspector).
    WideSplit,
}

impl WidthTier {
    pub fn from_width(w: f32) -> Self {
        if w < 320.0 {
            Self::CompactNarrow
        } else if w <= 440.0 {
            Self::DockedRail
        } else if w < 680.0 {
            Self::MediumSingle
        } else {
            Self::WideSplit
        }
    }
}

/// Callback pushing live Companion state snapshots back to the app-owned OS menu bar tray.
pub type TraySyncCallback = Arc<dyn Fn(&CompanionState, &mut App) + Send + Sync>;

/// Callback updating the app-level OS font cache when Preferences refreshes installed fonts (`Astra R6 L1`).
pub type FontsSyncCallback = Arc<dyn Fn(&[String], &mut App) + Send + Sync>;

/// Commands emitted from `CompanionView` to the app-owned `WindowDockingBackend` & `GlobalHotkeyManager` (`M4.5b`).
#[derive(Debug, Clone)]
pub enum DockUiCommand {
    RefreshWindowsAndTrust,
    Attach {
        window_id: u32,
        side: DockMode,
        desired_width: Option<f64>,
    },
    Detach {
        restore_frame: bool,
    },
    ToggleCollapseToSliver,
    BeginSplitDrag,
    EndSplitDrag,
    SplitResizeDrag {
        desired_width: f64,
        commit: bool,
    },
    OpenAccessibilitySettings,
    RestorePendingRecovery,
    DismissPendingRecovery,
    SaveCurrentLayout {
        name: String,
        hotkey: Option<String>,
        bound_group_id: Option<String>,
    },
    ApplyLayout {
        layout_id: String,
    },
    DeleteLayout {
        layout_id: String,
    },
    UpdateGlobalHotkey {
        raw: String,
    },
    RaiseFocusedWindow {
        member_name: String,
        outcome: String,
        detail: String,
        resume_cmd: Option<String>,
        hint: Option<FocusedWindowHint>,
    },
    RefreshDaemonStatus,
    StartDaemon,
    RestartDaemon,
    StopDaemon,
    QuitCompanion,
    QuitAndStopDaemon,
    SetAlwaysOnTop(bool),
    SetSurfaceWithHostApp(bool),
    SetAutoPairOnFirstJoin(bool),
    SyncWindowBehaviorFromConfig {
        always_on_top: bool,
        surface_with_host_app: bool,
        auto_pair_on_first_join: bool,
    },
    ClearPairedHost,
}

/// Marker payload for GPUI `on_drag` / `on_drag_move` on `#dock-split-divider` so dragging
/// continues seamlessly even when widening the sidebar past its current window bounds (`H2`).
#[derive(Clone, Copy)]
pub struct SplitDividerDrag;

struct EmptySplitDragView;

impl Render for EmptySplitDragView {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        div().w_0().h_0()
    }
}

/// Callback dispatching magnetic docking, layout, hotkey, and OS window-raise commands (`M4.5b`).
pub type DockingActionCallback = Arc<dyn Fn(DockUiCommand, &mut App) + Send + Sync>;

/// Interactive GPUI root view for Callyard Companion (`M4.5a` + `M4.5b`).
#[allow(clippy::struct_excessive_bools)]
pub struct CompanionView {
    pub state: CompanionState,
    pub client: CompanionClient,
    pub stream_handle: Option<Arc<StreamHandle>>,
    pub focus_handle: FocusHandle,
    pub attention_focus_handle: FocusHandle,
    pub confirmation_focus_handle: FocusHandle,
    pub settings_focus_handle: FocusHandle,
    pub palette_focus_handle: FocusHandle,
    pub dock_focus_handle: FocusHandle,
    pub composer_input: Entity<InputState>,
    pub mention_scroll_handle: ScrollHandle,
    pub search_input: Entity<InputState>,
    pub group_name_input: Entity<InputState>,
    pub font_filter_input: Entity<InputState>,
    pub layout_name_input: Entity<InputState>,
    pub layout_hotkey_input: Entity<InputState>,
    pub font_filter_query: String,
    pub font_browser_open: bool,
    pub layout_name_draft: String,
    pub layout_hotkey_draft: String,
    pub layout_group_draft: Option<String>,
    pub split_drag_active: bool,
    pub split_drag_cancelled: bool,
    pub split_drag_last_width: f64,
    pub pre_settings_focus: Option<FocusHandle>,
    pub available_fonts: Option<Vec<String>>,
    pub on_tray_sync: Option<TraySyncCallback>,
    pub on_fonts_sync: Option<FontsSyncCallback>,
    pub on_dock_action: Option<DockingActionCallback>,
    pub burst_ticker_running: bool,
}

impl Focusable for CompanionView {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl CompanionView {
    #[cfg(all(test, feature = "test-support"))]
    pub fn new(
        state: CompanionState,
        client: CompanionClient,
        stream_handle: Option<Arc<StreamHandle>>,
        on_tray_sync: Option<TraySyncCallback>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        Self::new_with_fonts(
            state,
            client,
            stream_handle,
            on_tray_sync,
            None,
            None,
            None,
            window,
            cx,
        )
    }

    #[allow(clippy::too_many_lines, clippy::too_many_arguments)]
    pub fn new_with_fonts(
        state: CompanionState,
        client: CompanionClient,
        stream_handle: Option<Arc<StreamHandle>>,
        on_tray_sync: Option<TraySyncCallback>,
        on_fonts_sync: Option<FontsSyncCallback>,
        on_dock_action: Option<DockingActionCallback>,
        preloaded_fonts: Option<Vec<String>>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let available_fonts = if let Some(fonts) = preloaded_fonts {
            Some(fonts)
        } else if state.ui_font_family.is_some() || state.settings_open {
            Some(enumerate_user_font_families(cx))
        } else {
            None
        };
        let (initial_font, _) =
            resolve_active_ui_font(state.ui_font_family.as_deref(), available_fonts.as_deref());
        state.theme.apply_gpui_theme(&initial_font, cx);
        window.set_rem_size(px(16.0 * state.ui_scale));
        let composer_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("@member message… (↵ to send)"));
        let search_input = cx.new(|cx| InputState::new(window, cx).placeholder("Filter stream…"));
        let group_name_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("Group name (e.g. backend)"));
        let font_filter_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("Filter system fonts…"));
        let layout_name_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("Layout name (e.g. Work Pair)"));
        let layout_hotkey_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("Optional hotkey (ctrl+opt+1)"));

        // Seed inputs from restored CompanionState BEFORE subscribing so reopening the sidebar
        // never shows an empty box over a preserved `draft_text` or `stream_search` (`H7`).
        if !state.draft_text.is_empty() {
            let draft_seed = state.draft_text.clone();
            composer_input.update(cx, |inp, cx| inp.set_value(&draft_seed, window, cx));
        }
        if !state.stream_search.is_empty() {
            let search_seed = state.stream_search.clone();
            search_input.update(cx, |inp, cx| inp.set_value(&search_seed, window, cx));
        }

        cx.subscribe_in(
            &composer_input,
            window,
            |this, entity, ev: &InputEvent, window, cx| match ev {
                InputEvent::Change => {
                    let next_val = entity.read(cx).value().to_string();
                    if next_val != this.state.draft_text {
                        this.state.draft_text = next_val;
                        this.state.mention_selected_idx = 0;
                        this.mention_scroll_handle.scroll_to_item(0);
                        let cur_tok_name =
                            CompanionState::trim_leading_ws_and_invisibles(&this.state.draft_text)
                                .strip_prefix('@')
                                .map(|after| after.split_whitespace().next().unwrap_or(""));
                        if this.state.mention_dismissed_query.as_deref() != cur_tok_name {
                            this.state.mention_dismissed_query = None;
                        }
                        // Never clear `pending_send_op_id`, `pending_send_draft`, or `submitted_op`
                        // while a send is in flight or awaiting uncertain-op resolution (`H3`, `M7`).
                        if !this.state.composer_sending
                            && this.state.uncertain_op_id.is_none()
                            && this.state.submitted_op.is_none()
                        {
                            this.state.pending_send_op_id = None;
                            this.state.pending_send_draft = None;
                        }
                        this.state.composer_error = None;

                        // Instantly promote any completed leading `@member ` / `@group ` / `@all `
                        // tokens into Composer targets so typing `@callyard-support hi` works
                        // without clicking a node in the Roster/Switchboard!
                        this.promote_leading_mentions_if_any(window, cx);
                        // Pin initial highlighted candidate by token so live roster refreshes
                        // cannot silently shift `@all` into index 0 before Tab/Return (`Astra M2`).
                        this.state.mention_selected_token = this
                            .state
                            .mention_candidates()
                            .first()
                            .map(|c| c.token.clone());
                        cx.notify();
                    }
                }
                InputEvent::PressEnter { secondary, shift } => {
                    if *shift || this.has_blocking_overlay() {
                        return;
                    }
                    let cands = this.state.mention_candidates();
                    if !*secondary && !cands.is_empty() {
                        if let Some(idx) = this.state.selected_mention_index(&cands) {
                            let picked = cands[idx].clone();
                            this.accept_mention_candidate(&picked, String::new(), window, cx);
                        } else {
                            this.state.composer_error = Some(
                                "Highlighted recipient changed — press ↑/↓ to re-select or Esc to dismiss."
                                    .to_string(),
                            );
                            cx.notify();
                        }
                        return;
                    }
                    if let Some(tok) = this
                        .state
                        .unresolved_leading_mention_token()
                        .map(str::to_string)
                    {
                        this.state.composer_error = Some(format!(
                            "Unknown recipient `{tok}` — pick a live @member, @group, or @all (or press Esc to send literally)."
                        ));
                        cx.notify();
                        return;
                    }
                    if this.state.can_submit_composer() {
                        this.submit_composer(window, cx);
                        return;
                    }
                    if matches!(this.state.composer_mode, ComposerMode::NewMessage { .. })
                        && !this.state.composer_sending
                        && this.state.uncertain_op_id.is_none()
                    {
                        let trimmed = this.state.draft_text.trim();
                        if !trimmed.is_empty() && this.state.target_tokens.is_empty() {
                            this.state.composer_error = Some(
                                "Pick a recipient first (type @member, @group, or @all)."
                                    .to_string(),
                            );
                            cx.notify();
                        }
                    }
                }
                InputEvent::Focus | InputEvent::Blur => {}
            },
        )
        .detach();

        cx.subscribe(&search_input, |this, entity, ev: &InputEvent, cx| {
            if matches!(ev, InputEvent::Change) {
                this.state.stream_search = entity.read(cx).value().to_string();
                cx.notify();
            }
        })
        .detach();

        cx.subscribe(&font_filter_input, |this, entity, ev: &InputEvent, cx| {
            if matches!(ev, InputEvent::Change) {
                this.font_filter_query = entity.read(cx).value().to_string();
                cx.notify();
            }
        })
        .detach();

        cx.subscribe(&layout_name_input, |this, entity, ev: &InputEvent, cx| {
            if matches!(ev, InputEvent::Change) {
                this.layout_name_draft = entity.read(cx).value().to_string();
                cx.notify();
            }
        })
        .detach();

        cx.subscribe(&layout_hotkey_input, |this, entity, ev: &InputEvent, cx| {
            if matches!(ev, InputEvent::Change) {
                this.layout_hotkey_draft = entity.read(cx).value().to_string();
                cx.notify();
            }
        })
        .detach();

        // Freeze Attention ordering while keyboard focus is inside the Attention strip (`M1`).
        let attention_focus_handle = cx.focus_handle();
        cx.on_focus_in(&attention_focus_handle, window, |this, _, cx| {
            this.state.set_attention_focused(true, now_ms());
            cx.notify();
        })
        .detach();
        cx.on_focus_out(&attention_focus_handle, window, |this, _, _, cx| {
            this.state.set_attention_focused(false, now_ms());
            cx.notify();
        })
        .detach();

        // Lightweight 1000ms OS `Reduce Motion` observer (zero repaints when unchanged).
        // Active Switchboard Canvas pulses & 400ms confirmation disarm windows are driven with
        // 0ms wake latency by `ensure_burst_ticker()` (`M12`)!
        cx.spawn(async move |weak, cx| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(1000))
                    .await;
                let alive = weak
                    .update(cx, |this, cx| {
                        let os_rm = crate::panel_macos::os_reduce_motion_enabled();
                        if this.state.set_os_reduce_motion(os_rm, now_ms()) {
                            cx.notify();
                        }
                    })
                    .is_ok();
                if !alive {
                    break;
                }
            }
        })
        .detach();

        let mut view = Self {
            state,
            client,
            stream_handle,
            focus_handle: cx.focus_handle(),
            attention_focus_handle,
            confirmation_focus_handle: cx.focus_handle(),
            settings_focus_handle: cx.focus_handle(),
            palette_focus_handle: cx.focus_handle(),
            dock_focus_handle: cx.focus_handle(),
            composer_input,
            mention_scroll_handle: ScrollHandle::new(),
            search_input,
            group_name_input,
            font_filter_input,
            layout_name_input,
            layout_hotkey_input,
            font_filter_query: String::new(),
            font_browser_open: false,
            layout_name_draft: String::new(),
            layout_hotkey_draft: String::new(),
            layout_group_draft: None,
            split_drag_active: false,
            split_drag_cancelled: false,
            split_drag_last_width: 380.0,
            pre_settings_focus: None,
            available_fonts,
            on_tray_sync,
            on_fonts_sync,
            on_dock_action,
            burst_ticker_running: false,
        };
        view.ensure_burst_ticker(cx);
        view
    }

    /// Wakes the 120fps/60fps/30fps active-burst animation ticker IMMEDIATELY (`0ms` wake latency)
    /// whenever new traffic pulses or 400ms anti-misclick confirmation disarm windows are active,
    /// and stops completely with zero idle polling once all bursts & disarms finish (`M12`).
    pub fn ensure_burst_ticker(&mut self, cx: &mut Context<Self>) {
        let now = now_ms();
        let active = !self.state.traffic_pulses.is_empty()
            || self.state.attention_rows.iter().any(|r| r.is_disarmed(now))
            || self.state.is_modal_disarmed(now);
        if !active || self.burst_ticker_running {
            return;
        }
        self.burst_ticker_running = true;
        cx.spawn(async move |weak, cx| {
            let mut prev_had_disarmed = false;
            loop {
                let sleep_ms = weak
                    .update(cx, |this, cx| {
                        let now = now_ms();
                        let had_pulses = !this.state.traffic_pulses.is_empty();
                        let has_disarmed =
                            this.state.attention_rows.iter().any(|r| r.is_disarmed(now))
                                || this.state.is_modal_disarmed(now);
                        let disarm_just_lifted = prev_had_disarmed && !has_disarmed;
                        prev_had_disarmed = has_disarmed;
                        this.state.prune_expired_pulses(now);
                        let still_active = !this.state.traffic_pulses.is_empty() || has_disarmed;
                        if had_pulses || has_disarmed || disarm_just_lifted {
                            cx.notify();
                        }
                        if still_active {
                            match normalize_canvas_fps(this.state.canvas_fps) {
                                120 => 8u64,
                                60 => 16u64,
                                _ => 33u64,
                            }
                        } else {
                            this.burst_ticker_running = false;
                            0u64
                        }
                    })
                    .unwrap_or(0);
                if sleep_ms == 0 {
                    break;
                }
                cx.background_executor()
                    .timer(Duration::from_millis(sleep_ms))
                    .await;
            }
        })
        .detach();
    }

    pub fn sync_tray(&self, cx: &mut Context<Self>) {
        if let Some(ref cb) = self.on_tray_sync {
            let cb_c = Arc::clone(cb);
            cb_c(&self.state, cx);
        }
    }

    /// Dispatches docking actions deferred onto `App::defer` (with zero active `CompanionView`
    /// borrow held) so `handle_dock_ui_command` can safely read/update `sidebar_view` and windows
    /// without GPUI re-entrant entity borrow panics (`C1`)!
    pub fn emit_dock_action(&self, cmd: DockUiCommand, cx: &mut Context<Self>) {
        if let Some(ref cb) = self.on_dock_action {
            let cb_c = Arc::clone(cb);
            App::defer(cx, move |cx| cb_c(cmd, cx));
        }
    }

    /// Computes desired docked sidebar width from a window-local pointer X (or global macOS
    /// pointer coordinate when docked so widening past the window edge works smoothly, `H2`).
    fn compute_split_drag_width(&self, local_x: f64, cur_w: f64) -> f64 {
        match self.state.dock_status.mode {
            DockMode::DockedLeft => local_x.clamp(SIDEBAR_MIN_WIDTH, SIDEBAR_MAX_WIDTH),
            DockMode::DockedRight => (cur_w - local_x).clamp(SIDEBAR_MIN_WIDTH, SIDEBAR_MAX_WIDTH),
            DockMode::Floating => cur_w,
        }
    }

    fn commit_split_drag(&mut self, cx: &mut Context<Self>) {
        self.split_drag_cancelled = false;
        if !self.split_drag_active {
            return;
        }
        self.split_drag_active = false;
        let final_w = self
            .split_drag_last_width
            .clamp(SIDEBAR_MIN_WIDTH, SIDEBAR_MAX_WIDTH);
        self.emit_dock_action(
            DockUiCommand::SplitResizeDrag {
                desired_width: final_w,
                commit: true,
            },
            cx,
        );
        self.emit_dock_action(DockUiCommand::EndSplitDrag, cx);
        cx.notify();
    }

    fn persist_config(&mut self) {
        let mut cfg = CompanionConfig::load();
        cfg.theme = self.state.theme;
        cfg.ui_font_family.clone_from(&self.state.ui_font_family);
        cfg.ui_scale = self.state.ui_scale;
        cfg.canvas_fps = self.state.canvas_fps;
        cfg.compact_canvas_legend = self.state.compact_canvas_legend;
        cfg.reduce_motion_override = self.state.reduce_motion_override;
        cfg.canvas_collapsed = self.state.canvas_collapsed;
        cfg.attention_collapsed = self.state.attention_collapsed;
        cfg.always_on_top = self.state.always_on_top;
        cfg.surface_with_host_app = self.state.surface_with_host_app;
        cfg.auto_pair_on_first_join = self.state.auto_pair_on_first_join;
        match cfg.save() {
            Ok(()) => self.state.config_save_error = None,
            Err(err) => self.state.config_save_error = Some(err),
        }
    }

    pub fn ensure_fonts_loaded(&mut self, cx: &App) {
        if self.available_fonts.is_none() {
            self.available_fonts = Some(enumerate_user_font_families(cx));
        }
    }

    pub fn active_ui_font(&self) -> (SharedString, bool) {
        resolve_active_ui_font(
            self.state.ui_font_family.as_deref(),
            self.available_fonts.as_deref(),
        )
    }

    pub fn apply_theme_and_font(&mut self, cx: &mut Context<Self>) {
        if self.state.ui_font_family.is_some() {
            self.ensure_fonts_loaded(cx);
        }
        let (font, _) = self.active_ui_font();
        self.state.theme.apply_gpui_theme(&font, cx);
    }

    fn capture_pre_overlay_focus(&mut self, window: &Window, cx: &App) {
        if self.pre_settings_focus.is_some() {
            return;
        }
        if self
            .composer_input
            .read(cx)
            .focus_handle(cx)
            .is_focused(window)
        {
            self.pre_settings_focus = Some(self.composer_input.read(cx).focus_handle(cx));
        } else if self
            .search_input
            .read(cx)
            .focus_handle(cx)
            .is_focused(window)
        {
            self.pre_settings_focus = Some(self.search_input.read(cx).focus_handle(cx));
        } else if self
            .group_name_input
            .read(cx)
            .focus_handle(cx)
            .is_focused(window)
        {
            self.pre_settings_focus = Some(self.group_name_input.read(cx).focus_handle(cx));
        }
    }

    fn restore_focus_after_overlay_dismiss(&mut self, window: &mut Window, cx: &mut App) {
        if self.state.active_confirmation_detail.is_some() {
            window.focus(&self.confirmation_focus_handle, cx);
        } else if self.state.dock_modal_open {
            window.focus(&self.dock_focus_handle, cx);
        } else if self.state.settings_open {
            window.focus(&self.settings_focus_handle, cx);
        } else if self.state.palette_open {
            window.focus(&self.palette_focus_handle, cx);
        } else if let Some(prev) = self.pre_settings_focus.take() {
            window.focus(&prev, cx);
        } else {
            window.focus(&self.focus_handle, cx);
        }
    }

    pub fn open_settings(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        // Capture current background focus handle once so dismissal restores focus cleanly (`Astra M2`).
        self.capture_pre_overlay_focus(window, cx);
        // Refresh OS font list on each Preferences open, update app-level cache (`Astra R6 L1`),
        // AND resync GPUI theme layers!
        let refreshed = enumerate_user_font_families(cx);
        if let Some(ref cb) = self.on_fonts_sync {
            let cb_c = Arc::clone(cb);
            cb_c(&refreshed, cx);
        }
        self.available_fonts = Some(refreshed);
        let (resolved, _) = self.active_ui_font();
        apply_ui_font_to_gpui_theme(&resolved, cx);
        self.state.settings_open = true;
        self.state.palette_open = false;
        self.state.dock_modal_open = false;
        self.emit_dock_action(DockUiCommand::RefreshDaemonStatus, cx);
        window.focus(&self.settings_focus_handle, cx);
        cx.notify();
    }

    pub fn open_dock_modal(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.capture_pre_overlay_focus(window, cx);
        self.state.dock_modal_open = true;
        self.state.settings_open = false;
        self.state.palette_open = false;
        self.font_browser_open = false;
        self.emit_dock_action(DockUiCommand::RefreshWindowsAndTrust, cx);
        window.focus(&self.dock_focus_handle, cx);
        cx.notify();
    }

    pub fn close_dock_modal(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.state.dock_modal_open = false;
        self.restore_focus_after_overlay_dismiss(window, cx);
        cx.notify();
    }

    pub fn close_settings(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.state.settings_open = false;
        self.font_browser_open = false;
        self.restore_focus_after_overlay_dismiss(window, cx);
        cx.notify();
    }

    pub fn open_palette(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.capture_pre_overlay_focus(window, cx);
        self.state.palette_open = true;
        self.state.settings_open = false;
        self.state.dock_modal_open = false;
        self.font_browser_open = false;
        window.focus(&self.palette_focus_handle, cx);
        cx.notify();
    }

    pub fn close_palette(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.state.palette_open = false;
        self.restore_focus_after_overlay_dismiss(window, cx);
        cx.notify();
    }

    pub fn close_confirmation_modal(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.state.active_confirmation_detail = None;
        self.state.modal_obsolete = false;
        self.restore_focus_after_overlay_dismiss(window, cx);
        cx.notify();
    }

    pub fn set_ui_font_family(&mut self, family: Option<&str>, cx: &mut Context<Self>) {
        let clean = family.and_then(sanitize_font_family);
        if clean.is_some() {
            self.ensure_fonts_loaded(cx);
        }
        self.state.ui_font_family = clean;
        let (resolved, _) = self.active_ui_font();
        apply_ui_font_to_gpui_theme(&resolved, cx);
        self.persist_config();
        cx.notify();
    }

    pub fn set_theme(&mut self, theme: ThemeId, cx: &mut Context<Self>) {
        self.state.theme = theme;
        self.apply_theme_and_font(cx);
        self.persist_config();
        self.sync_tray(cx);
        cx.notify();
    }

    pub fn set_ui_scale(&mut self, scale: f32, window: &mut Window, cx: &mut Context<Self>) {
        let clamped = if scale.is_finite() {
            (scale * 100.0).round() / 100.0
        } else {
            DEFAULT_UI_SCALE
        }
        .clamp(0.65, 1.30);
        self.state.ui_scale = clamped;
        window.set_rem_size(px(16.0 * clamped));
        self.persist_config();
        cx.notify();
    }

    pub fn set_canvas_fps(&mut self, fps: u32, cx: &mut Context<Self>) {
        self.state.canvas_fps = normalize_canvas_fps(fps);
        self.persist_config();
        cx.notify();
    }

    pub fn set_compact_canvas_legend(&mut self, compact: bool, cx: &mut Context<Self>) {
        self.state.compact_canvas_legend = compact;
        self.persist_config();
        cx.notify();
    }

    pub fn set_reduce_motion_override(&mut self, ov: Option<bool>, cx: &mut Context<Self>) {
        self.state.set_reduce_motion_override(ov, now_ms());
        self.persist_config();
        cx.notify();
    }

    pub fn reset_visual_defaults(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let def = CompanionConfig::default();
        self.state.apply_config(&def, now_ms());
        self.font_browser_open = false;
        self.font_filter_query.clear();
        self.font_filter_input
            .update(cx, |inp, cx| inp.set_value("", window, cx));
        self.apply_theme_and_font(cx);
        window.set_rem_size(px(16.0 * self.state.ui_scale));
        self.persist_config();
        self.emit_dock_action(
            DockUiCommand::SyncWindowBehaviorFromConfig {
                always_on_top: def.always_on_top,
                surface_with_host_app: def.surface_with_host_app,
                auto_pair_on_first_join: def.auto_pair_on_first_join,
            },
            cx,
        );
        self.sync_tray(cx);
        cx.notify();
    }

    pub fn cycle_theme(&mut self, cx: &mut Context<Self>) {
        let next = match self.state.theme {
            ThemeId::SwitchboardObsidian => ThemeId::DraftingVellum,
            ThemeId::DraftingVellum => ThemeId::AmberConstellation,
            ThemeId::AmberConstellation => ThemeId::DaylightTelemetry,
            ThemeId::DaylightTelemetry => ThemeId::SwitchboardObsidian,
        };
        self.set_theme(next, cx);
    }

    pub fn request_gap_resync(&self) {
        if let Some(ref h) = self.stream_handle {
            h.request_gap_resync();
        }
    }

    pub fn request_reconnect(&self) {
        if let Some(ref h) = self.stream_handle {
            h.request_reconnect();
        }
    }

    /// Handles clicking a member target across the Switchboard canvas, chips, and Roster:
    /// - Plain click: select only this member
    /// - `⌘-click`: toggle this individual member in/out of multi-selection
    /// - `Shift-click`: inclusive range select from anchor in visible Roster order
    /// - `⌘+Shift-click`: add inclusive range to existing selection
    fn handle_member_target_click(
        &mut self,
        member: &callyard_protocol::MemberSummary,
        mods: gpui_kit::Modifiers,
        cx: &mut Context<Self>,
    ) {
        if !self.state.can_change_target_selection() {
            return;
        }
        if mods.shift {
            self.state.range_select_member_target(member, mods.platform);
        } else if mods.platform {
            self.state.toggle_member_target(member);
        } else {
            self.state.select_member_target(member);
        }
        self.refresh_recipient_preview(cx);
        cx.notify();
    }

    /// Handles clicking a group target across the Switchboard canvas and Roster with the same
    /// macOS-native modifier semantics (`⌘-click` toggle, `Shift-click` inclusive range).
    fn handle_group_target_click(
        &mut self,
        group: &callyard_protocol::GroupSummary,
        mods: gpui_kit::Modifiers,
        cx: &mut Context<Self>,
    ) {
        if !self.state.can_change_target_selection() {
            return;
        }
        if mods.shift {
            self.state.range_select_group_target(group, mods.platform);
        } else if mods.platform {
            self.state.toggle_group_target(group);
        } else {
            self.state.select_group_target(group);
        }
        self.refresh_recipient_preview(cx);
        cx.notify();
    }

    /// Refreshes authoritative `PreviewRecipients` asynchronously from the daemon (`I6`/`I7`/`L8`),
    /// validating direct roster member selection against `(conversation_id, membership_epoch)` (`H4`)!
    pub fn refresh_recipient_preview(&mut self, cx: &mut Context<Self>) {
        let targets = self.state.target_tokens.clone();
        let expected_binding = self.state.selected_member_binding.clone();
        let expected_bindings = self.state.selected_member_bindings.clone();
        if !self.state.composer_sending
            && self.state.uncertain_op_id.is_none()
            && self.state.submitted_op.is_none()
        {
            self.state.pending_send_op_id = None;
        }
        self.state.recipient_preview = None;
        self.state.preview_failed = false;
        cx.notify();
        if targets.is_empty() {
            return;
        }
        let expected_targets = targets.clone();
        let client = self.client.clone();
        cx.spawn(async move |weak, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { client.preview_recipients(targets) })
                .await;
            let _ = weak.update(cx, |this, cx| {
                if !matches!(this.state.composer_mode, ComposerMode::NewMessage { .. })
                    || this.state.target_tokens != expected_targets
                    || this.state.selected_member_binding != expected_binding
                    || this.state.selected_member_bindings != expected_bindings
                {
                    return;
                }
                match res {
                    Ok(preview) => match this.state.validate_recipient_preview(&preview) {
                        Ok(()) => {
                            this.state.recipient_preview = Some(preview);
                            this.state.preview_failed = false;
                            this.state.composer_error = None;
                        }
                        Err(mismatch_msg) => {
                            this.state.recipient_preview = None;
                            this.state.preview_failed = true;
                            this.state.composer_error = Some(mismatch_msg);
                        }
                    },
                    Err(err) => {
                        this.state.recipient_preview = None;
                        this.state.preview_failed = true;
                        this.state.composer_error = Some(err.display_message());
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// Enters `ComposerMode::ReplyTo` and fetches broker-authoritative `PreviewReply` recipients
    /// and canonical `(conv_id, epoch)` digest before enabling Reply submit (`H2`).
    pub fn prime_reply_with_preview(
        &mut self,
        short_id: String,
        parent_sender: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.state
            .prime_reply_mode(short_id.clone(), parent_sender, Vec::new());
        self.composer_input
            .update(cx, |inp, cx| inp.focus(window, cx));
        cx.notify();
        self.refresh_reply_preview(short_id, cx);
    }

    /// Refreshes authoritative `PreviewReply` for the active `ComposerMode::ReplyTo` target (`H2`).
    pub fn refresh_reply_preview(&mut self, target_short_id: String, cx: &mut Context<Self>) {
        self.state.recipient_preview = None;
        self.state.preview_failed = false;
        cx.notify();
        let expected_sid = target_short_id.clone();
        let client = self.client.clone();
        cx.spawn(async move |weak, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { client.preview_reply(target_short_id, Vec::new()) })
                .await;
            let _ = weak.update(cx, |this, cx| {
                let matches_reply = matches!(
                    this.state.composer_mode,
                    ComposerMode::ReplyTo { ref short_id, .. } if short_id == &expected_sid
                );
                if !matches_reply {
                    return;
                }
                match res {
                    Ok(preview) => {
                        if let ComposerMode::ReplyTo {
                            ref mut effective_recipients,
                            ..
                        } = this.state.composer_mode
                        {
                            *effective_recipients =
                                preview.recipients.iter().map(|r| format!("@{r}")).collect();
                        }
                        this.state.recipient_preview = Some(preview);
                        this.state.preview_failed = false;
                        this.state.composer_error = None;
                    }
                    Err(err) => {
                        this.state.recipient_preview = None;
                        this.state.preview_failed = true;
                        this.state.composer_error = Some(err.display_message());
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// Returns `true` while any modal, palette, settings, docking, or inline group overlay
    /// should block background Composer/Roster shortcuts (`R2-Low2`, `Astra M3`).
    const fn has_blocking_overlay(&self) -> bool {
        self.state.active_confirmation_detail.is_some()
            || self.state.palette_open
            || self.state.settings_open
            || self.state.dock_modal_open
            || self.state.group_dialog.is_some()
    }

    /// Promotes any completed leading `@member ` / `@group ` / `@all ` tokens in `draft_text`
    /// into Composer targets and refreshes authoritative broker preview (`Astra H1`).
    fn promote_leading_mentions_if_any(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let mut promoted = false;
        for _ in 0..16 {
            let Some((cand, remainder)) = self.state.extract_completed_leading_mention() else {
                break;
            };
            self.state.apply_mention_candidate(&cand);
            self.state.draft_text = remainder;
            promoted = true;
        }
        if promoted {
            let updated = self.state.draft_text.clone();
            self.composer_input.update(cx, |inp, cx| {
                inp.set_value(&updated, window, cx);
            });
            self.refresh_recipient_preview(cx);
        }
    }

    /// Promotes a selected `@` mention candidate into Composer targets, updates the input
    /// draft cleanly, keeps keyboard focus in the Composer, and refreshes authoritative preview.
    fn accept_mention_candidate(
        &mut self,
        cand: &ComposerMentionCandidate,
        remainder: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.state.apply_mention_candidate(cand);
        self.state.draft_text = remainder.clone();
        self.mention_scroll_handle.scroll_to_item(0);
        self.composer_input.update(cx, |inp, cx| {
            inp.set_value(&remainder, window, cx);
        });
        let focus = self.composer_input.read(cx).focus_handle(cx);
        window.focus(&focus, cx);
        self.refresh_recipient_preview(cx);
        cx.notify();
    }

    /// Submits Operator Mail (New Message via `SendValidated` or Reply via `Reply`) with strict
    /// draft preservation and same-`op_id` idempotent retries after uncertain timeouts (`I7`, `M4`).
    #[allow(clippy::too_many_lines)]
    pub fn submit_composer(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !self.state.can_submit_composer() {
            return;
        }
        let draft = self.state.draft_text.trim().to_string();
        if draft.is_empty() {
            return;
        }
        let mode = self.state.composer_mode.clone();
        let targets = self.state.target_tokens.clone();
        let expected_digest = self
            .state
            .recipient_preview
            .as_ref()
            .map(|p| p.recipient_digest.clone());

        // Astra H1 + R6 H1: NEVER reuse a prior `op_id` or overwrite `submitted_op` with modified
        // draft, mode, target tokens, or recipient digest, AND tag every async send attempt with
        // `(req_op_id, req_submit_gen)` so stale completions after disconnect/New-op cannot race!
        let (op_id, req_submit_gen) = if let Some(ref sub) = self.state.submitted_op {
            if !sub.retry_payload_matches(&draft, &mode, &targets, expected_digest.as_deref()) {
                self.state.composer_error = Some(
                    "Draft or recipients changed since pending op — revert to retry the same op_id, or click 'New op' to send your edit."
                        .to_string(),
                );
                cx.notify();
                return;
            }
            let sub_op_id = sub.op_id.clone();
            let submit_gen = self.state.begin_composer_retry();
            (sub_op_id, submit_gen)
        } else {
            let fresh_id = self
                .state
                .pending_send_op_id
                .clone()
                .unwrap_or_else(|| format!("cmp-{}", Uuid::now_v7().simple()));
            let submit_gen = self.state.begin_composer_submit(
                fresh_id.clone(),
                draft.clone(),
                expected_digest.clone(),
            );
            (fresh_id, submit_gen)
        };
        cx.notify();

        let client = self.client.clone();
        let stream_h = self.stream_handle.clone();
        let composer_input = self.composer_input.clone();

        let submitted_draft = draft.clone();
        let req_op_id = op_id.clone();
        let mode_for_err = mode.clone();
        let expected_targets_for_err = targets.clone();
        let expected_binding_for_err = self.state.selected_member_binding.clone();
        let expected_bindings_for_err = self.state.selected_member_bindings.clone();
        let expected_mode_for_err = mode.clone();
        cx.spawn_in(window, async move |weak, cx| {
            let send_res = cx
                .background_executor()
                .spawn({
                    let client = client.clone();
                    let targets = targets.clone();
                    let op_id = op_id.clone();
                    async move {
                        match mode {
                            ComposerMode::NewMessage { msg_type } => client.send_validated(
                                op_id,
                                msg_type,
                                targets,
                                draft,
                                expected_digest,
                            ),
                            ComposerMode::ReplyTo { short_id, .. } => {
                                client.reply(op_id, short_id, draft, expected_digest)
                            }
                        }
                    }
                })
                .await;

            match send_res {
                Ok(RpcResult::MessageSent {
                    short_id,
                    recipients,
                    ..
                }) => {
                    let _ = weak.update_in(cx, |this, window, cx| {
                        if this.state.op_submit_gen != req_submit_gen
                            || this
                                .state
                                .submitted_op
                                .as_ref()
                                .map(|o| o.op_id.as_str())
                                != Some(req_op_id.as_str())
                        {
                            if let Some(ref h) = stream_h {
                                h.request_refresh();
                            }
                            return;
                        }
                        this.state.clear_composer_op_tracking();
                        // Reset per-draft mention dismissal/selection (`Astra H3`) and mark
                        // retained targets as carried over so a new leading `@bob` replaces
                        // instead of silently accumulating (`Astra M1`).
                        this.state.mention_dismissed_query = None;
                        this.state.mention_selected_token = None;
                        this.state.mention_selected_idx = 0;
                        this.state.composer_targets_from_prior_send =
                            !this.state.target_tokens.is_empty();
                        // Clear draft ONLY if the user did not edit it while the send was in flight (`M7`, `R4-Low1`).
                        if this.state.draft_text.trim() == submitted_draft.trim() {
                            this.state.draft_text.clear();
                            composer_input.update(cx, |inp, cx| inp.set_value("", window, cx));
                        }
                        this.state.notice = Some(ActionNotice {
                            level: NoticeLevel::Info,
                            message: format!(
                                "Sent #{short_id} to {}",
                                recipients
                                    .iter()
                                    .map(|r| format!("@{r}"))
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            ),
                            copyable_cmd: Some(CompanionState::copyable_show_command(&short_id)),
                        });
                        if let Some(ref h) = stream_h {
                            h.request_refresh();
                        }
                        cx.notify();
                    });
                }
                Ok(RpcResult::Replied {
                    short_id,
                    reply_to_short_id,
                    ..
                }) => {
                    let _ = weak.update_in(cx, |this, window, cx| {
                        if this.state.op_submit_gen != req_submit_gen
                            || this
                                .state
                                .submitted_op
                                .as_ref()
                                .map(|o| o.op_id.as_str())
                                != Some(req_op_id.as_str())
                        {
                            if let Some(ref h) = stream_h {
                                h.request_refresh();
                            }
                            return;
                        }
                        this.state.clear_composer_op_tracking();
                        if this.state.draft_text.trim() == submitted_draft.trim() {
                            this.state.draft_text.clear();
                            composer_input.update(cx, |inp, cx| inp.set_value("", window, cx));
                        }
                        this.state.composer_mode = ComposerMode::default();
                        this.state.recipient_preview = None;
                        this.state.notice = Some(ActionNotice {
                            level: NoticeLevel::Info,
                            message: format!("Replied #{short_id} to #{reply_to_short_id}"),
                            copyable_cmd: Some(CompanionState::copyable_show_command(&short_id)),
                        });
                        // Re-resolve any previously chosen NewMessage targets so Composer never
                        // stalls at "(resolving…)" after replying (`Opus Low-4`)!
                        if !this.state.target_tokens.is_empty() {
                            this.refresh_recipient_preview(cx);
                        }
                        if let Some(ref h) = stream_h {
                            h.request_refresh();
                        }
                        cx.notify();
                    });
                }
                Ok(_) => {
                    let _ = weak.update(cx, |this, cx| {
                        if this.state.op_submit_gen != req_submit_gen
                            || this
                                .state
                                .submitted_op
                                .as_ref()
                                .map(|o| o.op_id.as_str())
                                != Some(req_op_id.as_str())
                        {
                            return;
                        }
                        this.state.clear_composer_op_tracking();
                        cx.notify();
                    });
                }
                Err(ClientError::Rpc(ref rpc_err))
                    if rpc_err
                        .message
                        .contains("recipient set changed since preview") =>
                {
                    // Refresh preview automatically while preserving the user's draft verbatim!
                    let refreshed = cx
                        .background_executor()
                        .spawn(async move {
                            match mode_for_err {
                                ComposerMode::NewMessage { .. } => {
                                    client.preview_recipients(targets).ok()
                                }
                                ComposerMode::ReplyTo { short_id, .. } => {
                                    client.preview_reply(short_id, Vec::new()).ok()
                                }
                            }
                        })
                        .await;
                    let _ = weak.update(cx, |this, cx| {
                        if this.state.op_submit_gen != req_submit_gen
                            || this
                                .state
                                .submitted_op
                                .as_ref()
                                .map(|o| o.op_id.as_str())
                                != Some(req_op_id.as_str())
                        {
                            return;
                        }
                        this.state.clear_composer_op_tracking();
                        // Guard against target/mode changes while the send & refresh were in flight (`Opus Low-5`).
                        if this.state.composer_mode != expected_mode_for_err
                            || this.state.target_tokens != expected_targets_for_err
                            || this.state.selected_member_binding != expected_binding_for_err
                            || this.state.selected_member_bindings != expected_bindings_for_err
                        {
                            this.state.composer_error = Some(
                                "Prior target preview changed before send completed; current selection preserved."
                                    .to_string(),
                            );
                            cx.notify();
                            return;
                        }
                        let validated = match refreshed {
                            Some(p) => match this.state.validate_recipient_preview(&p) {
                                Ok(()) => Some(p),
                                Err(msg) => {
                                    this.state.composer_error = Some(msg);
                                    None
                                }
                            },
                            None => None,
                        };
                        this.state.preview_failed = validated.is_none();
                        if let (
                            Some(prev),
                            ComposerMode::ReplyTo {
                                effective_recipients,
                                ..
                            },
                        ) = (&validated, &mut this.state.composer_mode)
                        {
                            *effective_recipients =
                                prev.recipients.iter().map(|r| format!("@{r}")).collect();
                        }
                        this.state
                            .mark_preview_changed_and_preserve_draft(validated);
                        cx.notify();
                    });
                }
                Err(ClientError::TimeoutOrUncertain { op_id: oid, reason }) => {
                    let _ = weak.update(cx, |this, cx| {
                        if this.state.op_submit_gen != req_submit_gen
                            || this
                                .state
                                .submitted_op
                                .as_ref()
                                .map(|o| o.op_id.as_str())
                                != Some(req_op_id.as_str())
                        {
                            return;
                        }
                        this.state.mark_send_uncertain(oid.unwrap_or(op_id), reason);
                        cx.notify();
                    });
                }
                Err(err) => {
                    let _ = weak.update(cx, |this, cx| {
                        if this.state.op_submit_gen != req_submit_gen
                            || this
                                .state
                                .submitted_op
                                .as_ref()
                                .map(|o| o.op_id.as_str())
                                != Some(req_op_id.as_str())
                        {
                            return;
                        }
                        // Preserve `submitted_op` & retry `op_id` on offline/conflict errors so a
                        // late-committing prior send can never be duplicated silently (`R7 Low 3`).
                        let keep_retry_id = matches!(
                            err,
                            ClientError::Offline(_)
                                | ClientError::UntrustedOrRevoked(_)
                                | ClientError::Rpc(callyard_protocol::RpcError {
                                    code: ErrorCode::IdempotencyConflict,
                                    ..
                                })
                        );
                        if keep_retry_id {
                            this.state.composer_sending = false;
                            this.state.pending_send_op_id = Some(op_id);
                        } else {
                            this.state.clear_composer_op_tracking();
                        }
                        this.state.composer_error = Some(err.display_message());
                        cx.notify();
                    });
                }
            }
        })
        .detach();
    }

    /// Checks the durable outcome of an uncertain `op_id` via `OpLookup` without double-sending,
    /// serialized by both `(op_check_gen, op_submit_gen, op_id)` so overlapping lookups or stale
    /// completions can never race, clear a newer op, or restore an obsolete `op_id` (`M4`, `M7`, `Astra R6 H1`).
    pub fn check_uncertain_op(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.state.op_check_in_flight {
            return;
        }
        let Some(op_id) = self.state.uncertain_op_id.clone() else {
            return;
        };
        self.state.op_check_in_flight = true;
        self.state.op_check_gen = self.state.op_check_gen.wrapping_add(1);
        let req_gen = self.state.op_check_gen;
        let req_submit_gen = self.state.op_submit_gen;
        cx.notify();

        let lookup_op_id = op_id.clone();
        let expected_op_id = op_id.clone();
        let client = self.client.clone();
        let composer_input = self.composer_input.clone();
        cx.spawn_in(window, async move |weak, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { client.op_lookup(lookup_op_id) })
                .await;
            let _ = weak.update_in(cx, |this, window, cx| {
                if this.state.op_check_gen != req_gen
                    || this.state.op_submit_gen != req_submit_gen
                    || this
                        .state
                        .submitted_op
                        .as_ref()
                        .map(|o| o.op_id.as_str())
                        != Some(expected_op_id.as_str())
                {
                    return;
                }
                this.state.op_check_in_flight = false;
                match res {
                    Ok(RpcResult::OpResult { found: true, .. }) => {
                        let sent_draft = this
                            .state
                            .submitted_op
                            .take()
                            .map(|op| op.draft)
                            .or_else(|| this.state.pending_send_draft.take());
                        this.state.clear_composer_op_tracking();
                        this.state.composer_error = None;
                        // Strictly compare against recorded `submitted_draft` (NEVER `is_none_or`, `M7`)!
                        let unchanged = sent_draft
                            .as_deref()
                            .is_some_and(|s| this.state.draft_text.trim() == s.trim());
                        if unchanged {
                            this.state.draft_text.clear();
                            composer_input.update(cx, |inp, cx| inp.set_value("", window, cx));
                        }
                        this.state.notice = Some(ActionNotice {
                            level: NoticeLevel::Info,
                            message: if unchanged {
                                "Confirmed: prior send succeeded in broker.".to_string()
                            } else {
                                "Confirmed: prior send succeeded in broker (your newly edited draft was preserved).".to_string()
                            },
                            copyable_cmd: None,
                        });
                    }
                    Ok(RpcResult::OpResult { found: false, .. }) => {
                        // Clear only `uncertain_op_id` so Send re-enables with the EXACT SAME
                        // `op_id`, while keeping `submitted_op` & `pending_send_op_id` protected
                        // against preview refreshes, hide/reopen, or accidental type clicks until
                        // the retry settles or the operator explicitly clears it (`Astra R4`).
                        this.state.uncertain_op_id = None;
                        this.state.pending_send_op_id = Some(op_id);
                        this.state.composer_error = Some(
                            "No committed record yet; draft preserved — retrying will reuse the same idempotent op_id."
                                .to_string(),
                        );
                    }
                    Ok(_) => {}
                    Err(err) => {
                        this.state.composer_error = Some(err.display_message());
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// Opens the full untruncated `GetConfirmationDetail` review modal (`ADR-0012` §5, `B4`, `M1`).
    pub fn open_confirmation_detail(&mut self, confirmation_id: String, cx: &mut Context<Self>) {
        let client = self.client.clone();
        self.state.confirmation_detail_error = None;
        cx.spawn(async move |weak, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { client.get_confirmation_detail(confirmation_id) })
                .await;
            let _ = weak.update(cx, |this, cx| {
                match res {
                    Ok(detail) => {
                        // Dismiss any covering Preferences or Command Palette overlay BEFORE
                        // starting the 400ms disarm clock so the timer runs strictly while visible (`M8`).
                        this.state.settings_open = false;
                        this.font_browser_open = false;
                        this.state.palette_open = false;
                        this.state.dock_modal_open = false;
                        this.state.active_confirmation_detail = Some(detail);
                        this.state.modal_opened_at_ms = now_ms();
                        this.state.modal_obsolete = false;
                        this.state.confirmation_detail_error = None;
                        this.ensure_burst_ticker(cx);
                    }
                    Err(err) => {
                        let msg = err.display_message();
                        this.state.confirmation_detail_error = Some(msg.clone());
                        // Also surface via top-level banner if modal isn't open (`R2-Low3`).
                        if this.state.active_confirmation_detail.is_none() {
                            this.state.notice = Some(ActionNotice {
                                level: NoticeLevel::Error,
                                message: format!("Could not load confirmation detail: {msg}"),
                                copyable_cmd: None,
                            });
                        }
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub fn submit_confirmation_decision(
        &mut self,
        confirmation_id: String,
        binding_sha256: String,
        decision: ConfirmationDecisionKind,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let client = self.client.clone();
        let stream_h = self.stream_handle.clone();
        cx.spawn_in(window, async move |weak, cx| {
            let res = cx
                .background_executor()
                .spawn(async move {
                    client.confirm_decision(confirmation_id, binding_sha256, decision)
                })
                .await;
            let _ = weak.update_in(cx, |this, window, cx| {
                match res {
                    Ok(RpcResult::ConfirmationDecided {
                        confirmation_id: cid,
                        status,
                        ..
                    }) => {
                        let matches_active = this
                            .state
                            .active_confirmation_detail
                            .as_ref()
                            .is_some_and(|d| d.confirmation_id == cid);
                        if matches_active {
                            if status == "denied" {
                                // Close strictly the matching confirmation AND restore focus (`Astra R8 M2.1`).
                                this.close_confirmation_modal(window, cx);
                            } else if let Some(ref mut d) = this.state.active_confirmation_detail {
                                d.status.clone_from(&status);
                            }
                        }
                        this.state.notice = Some(ActionNotice {
                            level: NoticeLevel::Info,
                            message: if status == "confirmed" {
                                format!(
                                    "Approved {cid} — waiting for initiator (you can still Revoke until consumed)."
                                )
                            } else {
                                format!("Confirmation {cid}: {status}")
                            },
                            copyable_cmd: None,
                        });
                        if let Some(ref h) = stream_h {
                            h.request_refresh();
                        }
                    }
                    Ok(_) => {}
                    Err(err) => {
                        let msg = err.display_message();
                        this.state.confirmation_detail_error = Some(msg.clone());
                        // Also surface via top-level banner if modal isn't open (`R2-Low3`).
                        if this.state.active_confirmation_detail.is_none() {
                            this.state.notice = Some(ActionNotice {
                                level: NoticeLevel::Error,
                                message: format!("Could not load confirmation detail: {msg}"),
                                copyable_cmd: None,
                            });
                        }
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub fn revoke_confirmation(
        &mut self,
        confirmation_id: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let revoked_cid = confirmation_id.clone();
        let client = self.client.clone();
        let stream_h = self.stream_handle.clone();
        cx.spawn_in(window, async move |weak, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { client.revoke_confirmation(confirmation_id) })
                .await;
            let _ = weak.update_in(cx, |this, window, cx| {
                match res {
                    Ok(_) => {
                        // Dismiss strictly if this same confirmation is still displayed AND restore
                        // focus cleanly via `close_confirmation_modal` (`Astra R8 M2.1`).
                        if this
                            .state
                            .active_confirmation_detail
                            .as_ref()
                            .is_some_and(|d| d.confirmation_id == revoked_cid)
                        {
                            this.close_confirmation_modal(window, cx);
                        }
                        this.state.notice = Some(ActionNotice {
                            level: NoticeLevel::Info,
                            message: "Confirmation grant revoked.".to_string(),
                            copyable_cmd: None,
                        });
                        if let Some(ref h) = stream_h {
                            h.request_refresh();
                        }
                    }
                    Err(err) => {
                        let msg = err.display_message();
                        this.state.confirmation_detail_error = Some(msg.clone());
                        // Also surface via top-level banner if modal isn't open (`R2-Low3`).
                        if this.state.active_confirmation_detail.is_none() {
                            this.state.notice = Some(ActionNotice {
                                level: NoticeLevel::Error,
                                message: format!("Could not load confirmation detail: {msg}"),
                                copyable_cmd: None,
                            });
                        }
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub fn focus_member(&mut self, member: &MemberSummary, cx: &mut Context<Self>) {
        let client = self.client.clone();
        let name = member.name.clone();
        let conv_id = member.conversation_id.clone();
        let epoch = member.membership_epoch;
        let att_gen = member.attachment_gen;
        cx.spawn(async move |weak, cx| {
            let res = cx
                .background_executor()
                .spawn(async move {
                    #[cfg(feature = "driver")]
                    if let Ok(path) = std::env::var("CALLYARD_DRIVER_FOCUS_RESULT_JSON")
                        && !path.trim().is_empty()
                        && let Ok(raw) = std::fs::read_to_string(&path)
                        && let Ok(parsed) = serde_json::from_str::<RpcResult>(&raw)
                    {
                        return Ok(parsed);
                    }
                    client.focus_member(name, conv_id, epoch, att_gen)
                })
                .await;
            let _ = weak.update(cx, |this, cx| {
                match res {
                    Ok(RpcResult::MemberFocused {
                        member_name,
                        outcome,
                        detail,
                        resume_cmd,
                        os_window_hint,
                        ..
                    }) => {
                        let allow_os_raise = matches!(
                            outcome.as_str(),
                            "focused" | "selected_window_not_raised" | "unsupported_with_hint"
                        );
                        if allow_os_raise && this.on_dock_action.is_some() {
                            this.emit_dock_action(
                                DockUiCommand::RaiseFocusedWindow {
                                    member_name,
                                    outcome,
                                    detail,
                                    resume_cmd,
                                    hint: os_window_hint,
                                },
                                cx,
                            );
                        } else {
                            let (level, msg) = match outcome.as_str() {
                                "focused" => (NoticeLevel::Info, format!("Focused @{member_name}")),
                                "selected_window_not_raised" => (
                                    NoticeLevel::Warning,
                                    format!(
                                        "Selected @{member_name} — raise terminal window to view ({detail})"
                                    ),
                                ),
                                _ => (
                                    NoticeLevel::Warning,
                                    format!("Could not focus @{member_name} ({outcome}): {detail}"),
                                ),
                            };
                            this.state.notice = Some(ActionNotice {
                                level,
                                message: msg,
                                copyable_cmd: if outcome == "focused" {
                                    None
                                } else {
                                    resume_cmd
                                },
                            });
                        }
                    }
                    Ok(_) => {}
                    Err(err) => {
                        this.state.notice = Some(ActionNotice {
                            level: NoticeLevel::Error,
                            message: err.display_message(),
                            copyable_cmd: None,
                        });
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub fn inspect_message(&mut self, short_id: &str, cx: &mut Context<Self>) {
        let bare = short_id.trim().trim_start_matches('#').to_string();
        let expected_sid = bare.clone();
        // Reveal the Stream/Inspector pane in narrow/compact single-column widths (`M11`).
        self.state.active_tab = ActiveTab::Stream;
        self.state.inspected = Some(InspectedDetail::Message {
            short_id: bare.clone(),
            loaded: None,
            error: None,
        });
        cx.notify();
        let client = self.client.clone();
        cx.spawn(async move |weak, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { client.show_message(bare) })
                .await;
            let _ = weak.update(cx, |this, cx| {
                // Guard against out-of-order late responses overwriting a newer selection (`L9`).
                if let Some(InspectedDetail::Message {
                    ref short_id,
                    ref mut loaded,
                    ref mut error,
                }) = this.state.inspected
                    && short_id == &expected_sid
                {
                    match res {
                        Ok(RpcResult::ShownMessage {
                            short_id,
                            sender_name,
                            msg_type,
                            body,
                            deliveries,
                            ..
                        }) => {
                            *loaded = Some(LoadedMessageDetail {
                                short_id,
                                sender_name,
                                msg_type,
                                body,
                                deliveries: deliveries.unwrap_or_default(),
                            });
                        }
                        Ok(_) => *error = Some("Unexpected broker response".to_string()),
                        Err(err) => *error = Some(err.display_message()),
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub fn toggle_pause(&mut self, cx: &mut Context<Self>) {
        let next = !self.state.snapshot.as_ref().is_some_and(|s| s.paused);
        let client = self.client.clone();
        let stream_h = self.stream_handle.clone();
        cx.spawn(async move |weak, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { client.set_paused(next) })
                .await;
            let _ = weak.update(cx, |this, cx| {
                match res {
                    Ok(_) => {
                        if let Some(ref h) = stream_h {
                            h.request_refresh();
                        }
                    }
                    Err(err) => {
                        this.state.notice = Some(ActionNotice {
                            level: NoticeLevel::Error,
                            message: err.display_message(),
                            copyable_cmd: None,
                        });
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub fn toggle_mute(&mut self, cx: &mut Context<Self>) {
        let next = !self.state.snapshot.as_ref().is_some_and(|s| s.alerts_muted);
        let client = self.client.clone();
        let stream_h = self.stream_handle.clone();
        cx.spawn(async move |weak, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { client.set_mute(next) })
                .await;
            let _ = weak.update(cx, |this, cx| {
                match res {
                    Ok(_) => {
                        if let Some(ref h) = stream_h {
                            h.request_refresh();
                        }
                    }
                    Err(err) => {
                        this.state.notice = Some(ActionNotice {
                            level: NoticeLevel::Error,
                            message: err.display_message(),
                            copyable_cmd: None,
                        });
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn toggle_member_dnd(&mut self, name: String, currently_dnd: bool, cx: &mut Context<Self>) {
        let client = self.client.clone();
        let stream_h = self.stream_handle.clone();
        cx.spawn(async move |weak, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { client.set_member_dnd(name, !currently_dnd) })
                .await;
            let _ = weak.update(cx, |this, cx| {
                match res {
                    Ok(_) => {
                        if let Some(ref h) = stream_h {
                            h.request_refresh();
                        }
                    }
                    Err(err) => {
                        this.state.notice = Some(ActionNotice {
                            level: NoticeLevel::Error,
                            message: err.display_message(),
                            copyable_cmd: None,
                        });
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn reorder_member(&mut self, conv_id: &str, delta: i64, cx: &mut Context<Self>) {
        let Some(ref snap) = self.state.snapshot else {
            return;
        };
        let Some(cur) = snap.members.iter().find(|m| m.conversation_id == conv_id) else {
            return;
        };
        let owner_gid = cur.group_id.clone();
        // Sort siblings within the same group (or ungrouped) and swap with adjacent neighbor so
        // tied `display_order` values always move cleanly by 1 slot (`R2-Low4`), passing
        // `expected_group_revisions` when grouped (`R2-Low12`).
        let mut siblings: Vec<&MemberSummary> = snap
            .members
            .iter()
            .filter(|m| m.group_id == owner_gid)
            .collect();
        siblings.sort_by(|a, b| {
            a.display_order
                .cmp(&b.display_order)
                .then_with(|| a.name.cmp(&b.name))
        });
        let Some(pos) = siblings.iter().position(|m| m.conversation_id == conv_id) else {
            return;
        };
        let target_pos = if delta < 0 {
            if pos == 0 {
                return;
            }
            pos - 1
        } else {
            if pos + 1 >= siblings.len() {
                return;
            }
            pos + 1
        };
        siblings.swap(pos, target_pos);
        let member_orders: Vec<(String, i64)> = siblings
            .iter()
            .enumerate()
            .map(|(idx, m)| (m.conversation_id.clone(), i64::try_from(idx).unwrap_or(0)))
            .collect();
        let expected_revs: Vec<(String, i64)> = owner_gid
            .as_deref()
            .and_then(|gid| snap.groups.iter().find(|g| g.group_id == gid))
            .map(|g| vec![(g.group_id.clone(), g.revision)])
            .unwrap_or_default();
        let client = self.client.clone();
        let stream_h = self.stream_handle.clone();
        cx.spawn(async move |weak, cx| {
            let res = cx
                .background_executor()
                .spawn(
                    async move { client.reorder_groups(Vec::new(), member_orders, expected_revs) },
                )
                .await;
            let _ = weak.update(cx, |this, cx| {
                if let Err(err) = res {
                    this.state.notice = Some(ActionNotice {
                        level: NoticeLevel::Error,
                        message: err.display_message(),
                        copyable_cmd: None,
                    });
                } else if let Some(ref h) = stream_h {
                    h.request_refresh();
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn reparent_group(
        &mut self,
        group_id: String,
        parent_group_id: Option<String>,
        expected_revision: i64,
        cx: &mut Context<Self>,
    ) {
        let client = self.client.clone();
        let stream_h = self.stream_handle.clone();
        self.state.group_dialog = None;
        cx.spawn(async move |weak, cx| {
            let res = cx
                .background_executor()
                .spawn(async move {
                    client.update_group_parent(group_id, parent_group_id, expected_revision)
                })
                .await;
            let _ = weak.update(cx, |this, cx| {
                if let Err(err) = res {
                    this.state.notice = Some(ActionNotice {
                        level: NoticeLevel::Error,
                        message: err.display_message(),
                        copyable_cmd: None,
                    });
                } else if let Some(ref h) = stream_h {
                    h.request_refresh();
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn cancel_brb(&mut self, run_id: String, cx: &mut Context<Self>) {
        let client = self.client.clone();
        let stream_h = self.stream_handle.clone();
        cx.spawn(async move |weak, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { client.cancel_brb(Some(run_id)) })
                .await;
            let _ = weak.update(cx, |this, cx| {
                match res {
                    Ok(_) => {
                        this.state.notice = Some(ActionNotice {
                            level: NoticeLevel::Info,
                            message: "Planned BRB run cancelled.".to_string(),
                            copyable_cmd: None,
                        });
                        if let Some(ref h) = stream_h {
                            h.request_refresh();
                        }
                    }
                    Err(err) => {
                        this.state.notice = Some(ActionNotice {
                            level: NoticeLevel::Error,
                            message: err.display_message(),
                            copyable_cmd: None,
                        });
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn submit_group_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(dialog) = self.state.group_dialog.clone() else {
            return;
        };
        let entered = self.group_name_input.read(cx).value().trim().to_string();
        if entered.is_empty() {
            return;
        }
        let client = self.client.clone();
        let stream_h = self.stream_handle.clone();
        let group_input = self.group_name_input.clone();
        cx.spawn_in(window, async move |weak, cx| {
            let res =
                cx.background_executor()
                    .spawn(async move {
                        match dialog {
                            GroupDialogMode::Create {
                                parent_group_id, ..
                            } => client.create_group(entered, parent_group_id, String::new()),
                            GroupDialogMode::Rename {
                                group_id,
                                expected_revision,
                                ..
                            } => client.rename_group(group_id, entered, expected_revision),
                            GroupDialogMode::MoveMember { .. }
                            | GroupDialogMode::MoveGroup { .. } => Ok(RpcResult::GroupsReordered {
                                updated_groups: 0,
                                updated_members: 0,
                            }),
                        }
                    })
                    .await;
            let _ = weak.update_in(cx, |this, window, cx| {
                match res {
                    Ok(_) => {
                        this.state.group_dialog = None;
                        group_input.update(cx, |inp, cx| inp.set_value("", window, cx));
                        if let Some(ref h) = stream_h {
                            h.request_refresh();
                        }
                    }
                    Err(err) => {
                        this.state.notice = Some(ActionNotice {
                            level: NoticeLevel::Error,
                            message: err.display_message(),
                            copyable_cmd: None,
                        });
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn assign_member_to_group(
        &mut self,
        conversation_id: String,
        target_group_id: Option<String>,
        cx: &mut Context<Self>,
    ) {
        let Some(ref snap) = self.state.snapshot else {
            return;
        };
        let client = self.client.clone();
        let stream_h = self.stream_handle.clone();
        let groups_copy = snap.groups.clone();
        let members_copy = snap.members.clone();
        self.state.group_dialog = None;
        cx.spawn(async move |weak, cx| {
            let res = cx
                .background_executor()
                .spawn(async move {
                    let build_guards = |target_gid: &str, next_ids: &[String]| {
                        let mut expected_members = Vec::new();
                        let mut seen_src = std::collections::BTreeSet::new();
                        let mut expected_src_revs = Vec::new();
                        for cid in next_ids {
                            if let Some(m) = members_copy.iter().find(|m| &m.conversation_id == cid)
                            {
                                expected_members.push(callyard_protocol::ExpectedMemberMove {
                                    conversation_id: m.conversation_id.clone(),
                                    expected_epoch: m.membership_epoch,
                                    expected_source_group_id: m.group_id.clone(),
                                });
                                if let Some(ref src_gid) = m.group_id
                                    && src_gid != target_gid
                                    && seen_src.insert(src_gid.clone())
                                    && let Some(sg) =
                                        groups_copy.iter().find(|g| &g.group_id == src_gid)
                                {
                                    expected_src_revs.push((sg.group_id.clone(), sg.revision));
                                }
                            }
                        }
                        (expected_members, expected_src_revs)
                    };
                    if let Some(gid) = target_group_id {
                        let Some(g) = groups_copy.iter().find(|g| g.group_id == gid) else {
                            return Err(ClientError::Offline("group not found".to_string()));
                        };
                        let mut next_ids = g.member_conv_ids.clone();
                        if !next_ids.iter().any(|c| c == &conversation_id) {
                            next_ids.push(conversation_id);
                        }
                        let (exp_members, exp_src_revs) = build_guards(&g.group_id, &next_ids);
                        client.set_group_members(
                            g.group_id.clone(),
                            next_ids,
                            g.revision,
                            exp_members,
                            exp_src_revs,
                        )
                    } else {
                        // Ungroup by removing from current group.
                        if let Some(cur_g) = groups_copy
                            .iter()
                            .find(|g| g.member_conv_ids.iter().any(|c| c == &conversation_id))
                        {
                            let next_ids: Vec<String> = cur_g
                                .member_conv_ids
                                .iter()
                                .filter(|c| *c != &conversation_id)
                                .cloned()
                                .collect();
                            let (exp_members, exp_src_revs) =
                                build_guards(&cur_g.group_id, &next_ids);
                            client.set_group_members(
                                cur_g.group_id.clone(),
                                next_ids,
                                cur_g.revision,
                                exp_members,
                                exp_src_revs,
                            )
                        } else {
                            Ok(RpcResult::GroupsReordered {
                                updated_groups: 0,
                                updated_members: 0,
                            })
                        }
                    }
                })
                .await;
            let _ = weak.update(cx, |this, cx| {
                if let Err(err) = res {
                    this.state.notice = Some(ActionNotice {
                        level: NoticeLevel::Error,
                        message: err.display_message(),
                        copyable_cmd: None,
                    });
                } else if let Some(ref h) = stream_h {
                    h.request_refresh();
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn delete_group(&mut self, group_id: String, expected_revision: i64, cx: &mut Context<Self>) {
        let client = self.client.clone();
        let stream_h = self.stream_handle.clone();
        cx.spawn(async move |weak, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { client.delete_group(group_id, expected_revision) })
                .await;
            let _ = weak.update(cx, |this, cx| {
                if let Err(err) = res {
                    this.state.notice = Some(ActionNotice {
                        level: NoticeLevel::Error,
                        message: err.display_message(),
                        copyable_cmd: None,
                    });
                } else if let Some(ref h) = stream_h {
                    h.request_refresh();
                }
                cx.notify();
            });
        })
        .detach();
    }

    // -----------------------------------------------------------------------
    // Modular Section Renderers
    // -----------------------------------------------------------------------

    #[allow(clippy::too_many_lines)]
    fn render_header(
        &self,
        tier: WidthTier,
        p: ThemePalette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let attn = self.state.attention_total_count();
        let snap = self.state.snapshot.as_ref();
        let paused = snap.is_some_and(|s| s.paused);
        let muted = snap.is_some_and(|s| s.alerts_muted);
        let gmode = snap.map_or(GuardrailMode::Standard, |s| s.guardrails_mode);
        let non_std_guardrails = gmode != GuardrailMode::Standard;

        let conn_label = match &self.state.connection {
            ConnectionState::Connecting => ("SYNCING", p.muted),
            ConnectionState::Connected => ("LIVE", p.accent_text),
            ConnectionState::UntrustedOrRevoked { .. } => ("UNTRUSTED", p.urgent_text),
            ConnectionState::DaemonOffline { .. } => ("OFFLINE", p.urgent_text),
        };

        let active_badges =
            usize::from(paused) + usize::from(muted) + usize::from(non_std_guardrails);
        let collapse_badges = tier == WidthTier::CompactNarrow
            || (tier == WidthTier::DockedRail && active_badges >= 2);

        let compact = tier == WidthTier::CompactNarrow;
        let hdr_h = (30.0 * self.state.ui_scale).clamp(24.0, 38.0);
        let mut bar = div()
            .id("companion-header")
            .h(px(hdr_h))
            .w_full()
            .px(if compact { px(6.0) } else { px(8.0) })
            .bg(rgb(p.surface))
            .border_b_1()
            .border_color(rgb(p.border))
            .flex()
            .items_center()
            .justify_between()
            .gap(if compact { px(3.0) } else { px(6.0) })
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(if compact { px(4.0) } else { px(6.0) })
                    .min_w_0()
                    .child(
                        div()
                            .w(px(6.0))
                            .h(px(6.0))
                            .flex_shrink_0()
                            .rounded_full()
                            .bg(rgb(conn_label.1)),
                    )
                    .child(
                        div()
                            .text_sm()
                            .font_weight(gpui_kit::FontWeight::SEMIBOLD)
                            .text_color(rgb(p.text))
                            .child("Callyard"),
                    )
                    .child(
                        div()
                            .px_1()
                            .rounded_sm()
                            .bg(rgb(p.surface_elevated))
                            .border_1()
                            .border_color(rgb(p.border))
                            .text_xs()
                            .text_color(rgb(conn_label.1))
                            .child(conn_label.0),
                    )
                    .when(attn > 0, |el| {
                        el.child(
                            div()
                                .id("header-attention-pill")
                                .px_1()
                                .rounded_sm()
                                .bg(ThemePalette::hsla(p.attention, 0.18))
                                .border_1()
                                .border_color(rgb(p.attention))
                                .text_xs()
                                .font_weight(gpui_kit::FontWeight::SEMIBOLD)
                                .text_color(rgb(p.attention_text))
                                .child(if compact {
                                    format!("Attn {attn}")
                                } else {
                                    format!("Attention {attn}")
                                }),
                        )
                    }),
            );

        let mut right = div().flex().items_center().flex_shrink_0().gap_0p5();
        if collapse_badges && active_badges > 0 {
            right = right.child(
                Button::new("btn-header-overflow")
                    .accessibility_id("btn-header-overflow")
                    .accessibility_label("Show status badges")
                    .outline()
                    .xsmall()
                    .compact()
                    .label(format!("+{active_badges}"))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.state.header_overflow_open = !this.state.header_overflow_open;
                        cx.notify();
                    })),
            );
        } else {
            if non_std_guardrails {
                right = right.child(
                    div()
                        .px_1()
                        .rounded_sm()
                        .bg(ThemePalette::hsla(p.urgent, 0.18))
                        .border_1()
                        .border_color(rgb(p.urgent))
                        .text_xs()
                        .font_weight(gpui_kit::FontWeight::SEMIBOLD)
                        .text_color(rgb(p.urgent_text))
                        .child(gmode.as_str().to_uppercase()),
                );
            }
            if paused {
                right = right.child(
                    div()
                        .px_1()
                        .rounded_sm()
                        .bg(ThemePalette::hsla(p.attention, 0.18))
                        .border_1()
                        .border_color(rgb(p.attention))
                        .text_xs()
                        .text_color(rgb(p.attention_text))
                        .child("PAUSED"),
                );
            }
            if muted {
                right = right.child(
                    div()
                        .px_1()
                        .rounded_sm()
                        .bg(rgb(p.surface_elevated))
                        .border_1()
                        .border_color(rgb(p.border))
                        .text_xs()
                        .text_color(rgb(p.muted))
                        .child("MUTED"),
                );
            }
        }

        let theme_btn_label = match (compact, p.is_dark) {
            (true, true) => "☀",
            (true, false) => "☾",
            (false, true) => "Light",
            (false, false) => "Dark",
        };
        let dock_btn_label = match (
            self.state.dock_status.mode,
            self.state.dock_status.suspended,
        ) {
            (DockMode::Floating, _) => {
                if compact {
                    "⊞"
                } else {
                    "Dock"
                }
            }
            (_, Some(DockSuspendReason::HostFullScreen)) => "FS",
            (_, Some(DockSuspendReason::HostHiddenOrStageManaged)) => "Park",
            (DockMode::DockedLeft, None) => {
                if compact {
                    "◀"
                } else {
                    "◀ Dock"
                }
            }
            (DockMode::DockedRight, None) => {
                if compact {
                    "▶"
                } else {
                    "Dock ▶"
                }
            }
        };
        if self.state.dock_status.mode.is_docked() {
            let sliver_icon = if self.state.dock_status.mode == DockMode::DockedLeft {
                "⇤"
            } else {
                "⇥"
            };
            right = right.child(
                Button::new("btn-collapse-sliver")
                    .accessibility_id("btn-collapse-sliver")
                    .accessibility_label("Collapse docked sidebar to edge sliver")
                    .ghost()
                    .xsmall()
                    .compact()
                    .tooltip("Collapse to 14px edge sliver")
                    .label(sliver_icon)
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.emit_dock_action(DockUiCommand::ToggleCollapseToSliver, cx);
                    })),
            );
        }
        right = right
            .child(
                Button::new("btn-dock-menu")
                    .accessibility_id("btn-dock-menu")
                    .accessibility_label("Magnetic Docking & Layouts")
                    .ghost()
                    .xsmall()
                    .compact()
                    .tooltip("Magnetic Docking, Layouts & Hotkey")
                    .label(dock_btn_label)
                    .on_click(cx.listener(|this, _, window, cx| {
                        if this.state.dock_modal_open {
                            this.close_dock_modal(window, cx);
                        } else {
                            this.open_dock_modal(window, cx);
                        }
                    })),
            )
            .child(
                Button::new("btn-open-settings")
                    .accessibility_id("btn-open-settings")
                    .accessibility_label("Companion Preferences")
                    .ghost()
                    .xsmall()
                    .compact()
                    .tooltip("Preferences (⌘,)")
                    .label("⚙")
                    .on_click(cx.listener(|this, _, window, cx| {
                        if this.state.settings_open {
                            this.close_settings(window, cx);
                        } else {
                            this.open_settings(window, cx);
                        }
                    })),
            )
            .child(
                Button::new("btn-cycle-theme")
                    .accessibility_id("btn-cycle-theme")
                    .accessibility_label("Switch visual theme")
                    .ghost()
                    .xsmall()
                    .compact()
                    .label(theme_btn_label)
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.cycle_theme(cx);
                    })),
            )
            .child(
                Button::new("btn-open-palette")
                    .accessibility_id("btn-open-palette")
                    .accessibility_label("Open command palette")
                    .ghost()
                    .xsmall()
                    .compact()
                    .label("⌘K")
                    .on_click(cx.listener(|this, _, window, cx| {
                        if this.state.palette_open {
                            this.close_palette(window, cx);
                        } else {
                            this.open_palette(window, cx);
                        }
                    })),
            );

        bar = bar.child(right);
        bar
    }

    #[allow(clippy::too_many_lines)]
    fn render_banners(&self, p: ThemePalette, cx: &mut Context<Self>) -> impl IntoElement {
        let mut stack = div().w_full().flex().flex_col().gap_1p5();

        if let Some((ref reason, ref rec)) = self.state.pending_recovery {
            let app_label = rec.app_id.clone();
            stack = stack.child(
                div()
                    .id("banner-dock-recovery")
                    .mx_2()
                    .mt_1()
                    .p_2()
                    .rounded_md()
                    .bg(ThemePalette::hsla(p.attention, 0.14))
                    .border_1()
                    .border_color(rgb(p.attention))
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(
                        div()
                            .text_xs()
                            .font_weight(gpui_kit::FontWeight::SEMIBOLD)
                            .text_color(rgb(p.attention_text))
                            .child(format!("Window frame recovery available ({app_label})")),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(p.text))
                            .child(sanitize_inline_text(reason)),
                    )
                    .child(
                        div()
                            .flex()
                            .gap_1p5()
                            .child(
                                Button::new("btn-restore-recovery")
                                    .accessibility_id("btn-restore-recovery")
                                    .primary()
                                    .xsmall()
                                    .compact()
                                    .label("Restore Original Frame")
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.emit_dock_action(
                                            DockUiCommand::RestorePendingRecovery,
                                            cx,
                                        );
                                    })),
                            )
                            .child(
                                Button::new("btn-dismiss-recovery")
                                    .accessibility_id("btn-dismiss-recovery")
                                    .ghost()
                                    .xsmall()
                                    .compact()
                                    .label("Keep Current")
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.emit_dock_action(
                                            DockUiCommand::DismissPendingRecovery,
                                            cx,
                                        );
                                    })),
                            ),
                    ),
            );
        }

        if self.state.header_overflow_open
            && let Some(ref snap) = self.state.snapshot
        {
            stack = stack.child(
                div()
                    .mx_2()
                    .mt_1()
                    .p_2()
                    .rounded_md()
                    .bg(rgb(p.surface_elevated))
                    .border_1()
                    .border_color(rgb(p.border))
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap_2()
                    .child(
                        Label::new(format!(
                            "Guardrails: {} | Paused: {} | Muted: {}",
                            snap.guardrails_mode.as_str().to_uppercase(),
                            if snap.paused { "YES" } else { "NO" },
                            if snap.alerts_muted { "YES" } else { "NO" }
                        ))
                        .text_xs(),
                    )
                    .child(
                        Button::new("btn-overflow-toggle-pause")
                            .compact()
                            .label(if snap.paused { "Resume" } else { "Pause" })
                            .on_click(cx.listener(|this, _, _, cx| this.toggle_pause(cx))),
                    ),
            );
        }

        match &self.state.connection {
            ConnectionState::UntrustedOrRevoked { reason } => {
                stack = stack.child(
                    div()
                        .id("banner-untrusted")
                        .mx_2()
                        .mt_1()
                        .p_2p5()
                        .rounded_md()
                        .bg(ThemePalette::hsla(p.urgent, 0.14))
                        .border_1()
                        .border_color(rgb(p.urgent))
                        .flex()
                        .flex_col()
                        .gap_1p5()
                        .child(
                            div()
                                .text_sm()
                                .font_weight(gpui_kit::FontWeight::SEMIBOLD)
                                .text_color(rgb(p.urgent_text))
                                .child("Companion enrollment required or revoked"),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(rgb(p.text))
                                .child(format!(
                                    "Run `callyard companion trust` from an outside operator terminal. ({})",
                                    sanitize_inline_text(reason)
                                )),
                        )
                        .child(
                            div()
                                .flex()
                                .gap_2()
                                .child(
                                    Button::new("btn-copy-trust")
                                        .accessibility_id("btn-copy-trust")
                                        .primary()
                                        .small()
                                        .compact()
                                        .label("Copy trust command")
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            copy_to_clipboard("callyard companion trust");
                                            this.state.notice = Some(ActionNotice {
                                                level: NoticeLevel::Info,
                                                message: "Copied `callyard companion trust` to clipboard."
                                                    .to_string(),
                                                copyable_cmd: None,
                                            });
                                            cx.notify();
                                        })),
                                )
                                .child(
                                    Button::new("btn-retry-trust")
                                        .accessibility_id("btn-retry-trust")
                                        .outline()
                                        .small()
                                        .compact()
                                        .label("Retry Connection")
                                        .on_click(cx.listener(|this, _, _, _| {
                                            this.request_reconnect();
                                        })),
                                ),
                        ),
                );
            }
            ConnectionState::DaemonOffline {
                reason,
                last_snapshot_at,
            } => {
                stack = stack.child(self.render_offline_banner(reason, *last_snapshot_at, p, cx));
            }
            ConnectionState::Connecting | ConnectionState::Connected => {}
        }

        if let Some(ref gap) = self.state.gap_notice {
            stack = stack.child(
                div()
                    .id("banner-gap")
                    .mx_2()
                    .mt_1()
                    .px_2p5()
                    .py_1p5()
                    .rounded_md()
                    .bg(ThemePalette::hsla(p.attention, 0.16))
                    .border_1()
                    .border_color(rgb(p.attention))
                    .flex()
                    .items_start()
                    .justify_between()
                    .gap_2()
                    .overflow_hidden()
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_xs()
                            .text_color(rgb(p.attention_text))
                            .child(format!(
                                "Sync gap detected ({} events missed: {}..{})",
                                gap.dropped_count, gap.first_missed_seq, gap.last_missed_seq
                            )),
                    )
                    .child(
                        div().flex_shrink_0().child(
                            Button::new("btn-resync-gap")
                                .accessibility_id("btn-resync-gap")
                                .compact()
                                .label("Resync Now")
                                .on_click(cx.listener(|this, _, _, _| {
                                    this.request_gap_resync();
                                })),
                        ),
                    ),
            );
        }

        if let Some(ref snap) = self.state.snapshot
            && (snap.members_truncated
                || snap.open_owed_truncated
                || snap.groups_truncated
                || snap.pending_confirmations_truncated
                || snap.operator_mailbox_truncated
                || snap.alerts_truncated)
        {
            let mut parts: Vec<String> = Vec::new();
            if snap.members_truncated {
                parts.push(format!(
                    "members {}/{}",
                    snap.members.len(),
                    snap.total_members
                ));
            }
            if snap.groups_truncated {
                parts.push(format!(
                    "groups {}/{}",
                    snap.groups.len(),
                    snap.total_groups
                ));
            }
            if snap.open_owed_truncated {
                parts.push(format!(
                    "owed {}/{}",
                    snap.open_owed.len(),
                    snap.total_open_owed
                ));
            }
            if snap.pending_confirmations_truncated {
                parts.push(format!(
                    "confirmations {}/{}",
                    snap.pending_confirmations.len(),
                    snap.total_pending_confirmations
                ));
            }
            if snap.operator_mailbox_truncated {
                parts.push(format!(
                    "operator mailbox ({} unread)",
                    snap.unread_operator_replies
                ));
            }
            if snap.alerts_truncated {
                parts.push(format!("alerts ({} shown)", snap.recent_alerts.len()));
            }
            stack = stack.child(
                div()
                    .mx_2()
                    .px_2p5()
                    .py_1()
                    .rounded_sm()
                    .bg(rgb(p.surface_elevated))
                    .border_1()
                    .border_color(rgb(p.border))
                    .text_xs()
                    .text_color(rgb(p.muted))
                    .child(format!(
                        "Partial snapshot: {} (attention_total_count={} exact; use CLI for full pages)",
                        parts.join(", "),
                        snap.attention_total_count
                    )),
            );
        }

        if let Some(ref notice) = self.state.notice {
            let (border_hex, text_hex) = match notice.level {
                NoticeLevel::Info => (p.accent, p.accent_text),
                NoticeLevel::Warning => (p.attention, p.attention_text),
                NoticeLevel::Error => (p.urgent, p.urgent_text),
            };
            let copy_cmd = notice.copyable_cmd.clone();
            stack = stack.child(
                div()
                    .id("banner-action-notice")
                    .mx_2()
                    .mt_1()
                    .px_2p5()
                    .py_1p5()
                    .rounded_md()
                    .bg(rgb(p.surface_elevated))
                    .border_1()
                    .border_color(rgb(border_hex))
                    .flex()
                    .items_start()
                    .justify_between()
                    .gap_2()
                    .overflow_hidden()
                    .child(
                        div()
                            .id("banner-action-notice-text")
                            .flex_1()
                            .min_w_0()
                            .max_h(px(96.0))
                            .overflow_y_scroll()
                            .text_xs()
                            .text_color(rgb(text_hex))
                            .child(sanitize_inline_text(&notice.message)),
                    )
                    .child(
                        div()
                            .flex_shrink_0()
                            .flex()
                            .items_center()
                            .gap_1()
                            .when_some(copy_cmd, |el, cmd| {
                                el.child(
                                    Button::new("btn-copy-notice-cmd")
                                        .outline()
                                        .compact()
                                        .label("Copy cmd")
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            copy_to_clipboard(&cmd);
                                            this.state.notice = None;
                                            this.sync_tray(cx);
                                            cx.notify();
                                        })),
                                )
                            })
                            .child(
                                Button::new("btn-dismiss-notice")
                                    .accessibility_label("Dismiss notice")
                                    .ghost()
                                    .compact()
                                    .label("×")
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.state.notice = None;
                                        this.sync_tray(cx);
                                        cx.notify();
                                    })),
                            ),
                    ),
            );
        }

        stack
    }

    #[inline(never)]
    fn render_offline_banner(
        &self,
        reason: &str,
        last_snapshot_at: Option<i64>,
        p: ThemePalette,
        cx: &mut Context<Self>,
    ) -> gpui_kit::AnyElement {
        let stale_note = last_snapshot_at.map_or_else(
            || "No snapshot loaded yet.".to_string(),
            |ts| {
                let secs_in_day = ts.rem_euclid(86_400);
                let hh = secs_in_day / 3600;
                let mm = (secs_in_day % 3600) / 60;
                format!("Last connected snapshot at {hh:02}:{mm:02} UTC.")
            },
        );
        let busy = self.state.daemon_lifecycle_busy.clone();
        let not_installed = matches!(
            self.state.daemon_launchd_state,
            DaemonLaunchdState::NotInstalled
        );
        let launchd_running = self.state.daemon_launchd_state.is_launchd_running();
        let headline = if let Some(ref b) = busy {
            b.clone()
        } else if not_installed {
            "Daemon not installed".to_string()
        } else if matches!(self.state.daemon_launchd_state, DaemonLaunchdState::Stopped) {
            "Daemon stopped".to_string()
        } else {
            "Daemon offline".to_string()
        };
        let subtitle = if not_installed {
            format!(
                "LaunchAgent is not installed yet. Run `callyard install` in a terminal to enable one-click daemon start & harness hooks. ({})",
                sanitize_inline_text(reason)
            )
        } else {
            format!("{stale_note} ({})", sanitize_inline_text(reason))
        };
        let mut actions_row = div().flex().flex_wrap().gap_1p5();
        if not_installed {
            actions_row = actions_row
                .child(
                    Button::new("btn-copy-install-cmd")
                        .accessibility_id("btn-copy-install-cmd")
                        .primary()
                        .small()
                        .compact()
                        .label("Copy install command")
                        .on_click(cx.listener(|this, _, _, cx| {
                            copy_to_clipboard("callyard install");
                            this.state.notice = Some(ActionNotice {
                                level: NoticeLevel::Info,
                                message: "Copied `callyard install` to clipboard.".to_string(),
                                copyable_cmd: None,
                            });
                            cx.notify();
                        })),
                )
                .child(
                    Button::new("btn-reconnect")
                        .accessibility_id("btn-reconnect")
                        .outline()
                        .small()
                        .compact()
                        .disabled(busy.is_some())
                        .label("Reconnect")
                        .on_click(cx.listener(|this, _, _, _| {
                            this.request_reconnect();
                        })),
                );
        } else {
            actions_row = actions_row
                .child(
                    Button::new("btn-start-daemon")
                        .accessibility_id("btn-start-daemon")
                        .primary()
                        .small()
                        .compact()
                        .disabled(busy.is_some())
                        .label(if busy.is_some() {
                            "Working…"
                        } else {
                            "Start Daemon"
                        })
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.emit_dock_action(DockUiCommand::StartDaemon, cx);
                        })),
                )
                .child(
                    Button::new("btn-reconnect")
                        .accessibility_id("btn-reconnect")
                        .outline()
                        .small()
                        .compact()
                        .disabled(busy.is_some())
                        .label("Reconnect")
                        .on_click(cx.listener(|this, _, _, _| {
                            this.request_reconnect();
                        })),
                )
                .when(launchd_running, |el| {
                    el.child(
                        Button::new("btn-restart-daemon")
                            .accessibility_id("btn-restart-daemon")
                            .outline()
                            .small()
                            .compact()
                            .disabled(busy.is_some())
                            .label("Restart")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.emit_dock_action(DockUiCommand::RestartDaemon, cx);
                            })),
                    )
                });
        }
        div()
            .id("banner-offline")
            .mx_2()
            .mt_1()
            .p_2p5()
            .rounded_md()
            .bg(ThemePalette::hsla(p.urgent, 0.14))
            .border_1()
            .border_color(rgb(p.urgent))
            .flex()
            .flex_col()
            .gap_1p5()
            .child(
                div()
                    .text_sm()
                    .font_weight(gpui_kit::FontWeight::SEMIBOLD)
                    .text_color(rgb(p.urgent_text))
                    .child(headline),
            )
            .child(
                div()
                    .w_full()
                    .min_w_0()
                    .text_xs()
                    .text_color(rgb(p.text))
                    .child(subtitle),
            )
            .child(actions_row)
            .into_any_element()
    }

    #[allow(clippy::too_many_lines)]
    fn render_attention_strip(
        &self,
        max_list_h: f32,
        p: ThemePalette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let connected = matches!(self.state.connection, ConnectionState::Connected)
            && self.state.snapshot.is_some();
        let total = self.state.attention_total_count();
        let now = now_ms();
        let frozen = self.state.attention_frozen;
        let row_count = self.state.attention_rows.len();
        let estimated_list_h: f32 = self
            .state
            .attention_rows
            .iter()
            .map(|r| {
                let sub_chars = r.subtitle.chars().count();
                let wrapped_lines = sub_chars.div_ceil(42).max(1) as f32;
                24.0 + wrapped_lines * 16.0
            })
            .sum();
        let has_scroll_overflow = connected
            && (total > row_count
                || estimated_list_h > max_list_h
                || (row_count > 3 && max_list_h <= 130.0)
                || row_count > 4);

        let mut container = div()
            .id("attention-strip")
            .track_focus(&self.attention_focus_handle)
            .flex_shrink_0()
            .mx_1p5()
            .mt_1()
            .rounded_sm()
            .bg(rgb(p.surface))
            .border_1()
            .border_color(rgb(if total > 0 { p.attention } else { p.border }))
            .flex()
            .flex_col()
            .on_hover(cx.listener(|this, hovered: &bool, _, cx| {
                this.state.set_attention_hovered(*hovered, now_ms());
                cx.notify();
            }))
            .child(
                div()
                    .px_2()
                    .py_0p5()
                    .border_b_1()
                    .border_color(rgb(p.border))
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_1p5()
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(gpui_kit::FontWeight::SEMIBOLD)
                                    .text_color(rgb(if total > 0 {
                                        p.attention_text
                                    } else {
                                        p.muted
                                    }))
                                    .child(if connected {
                                        format!("Attention ({total})")
                                    } else {
                                        "Attention (Unavailable)".to_string()
                                    }),
                            )
                            .when(
                                has_scroll_overflow && !self.state.attention_collapsed,
                                |el| {
                                    el.child(
                                        div()
                                            .id("attention-overflow-cue")
                                            .text_xs()
                                            .text_color(rgb(p.attention_text))
                                            .child(if total > row_count {
                                                format!("{row_count}/{total} · scroll ↕")
                                            } else {
                                                format!("scroll ↕ ({row_count})")
                                            }),
                                    )
                                },
                            )
                            .when(frozen, |el| {
                                el.child(
                                    div()
                                        .text_xs()
                                        .text_color(rgb(p.muted))
                                        .child("Order frozen"),
                                )
                            }),
                    )
                    .child(
                        Button::new("btn-toggle-attention")
                            .accessibility_id("btn-toggle-attention")
                            .ghost()
                            .xsmall()
                            .compact()
                            .label(if self.state.attention_collapsed {
                                "Expand"
                            } else {
                                "Hide"
                            })
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.state.attention_collapsed = !this.state.attention_collapsed;
                                this.persist_config();
                                cx.notify();
                            })),
                    ),
            );

        if self.state.attention_collapsed {
            return container;
        }

        if !connected {
            return container.child(
                div()
                    .id("attention-unavailable-notice")
                    .px_2()
                    .py_1()
                    .child(
                        Label::new(
                            "Attention unavailable while Companion is disconnected or untrusted.",
                        )
                        .text_xs()
                        .text_color(rgb(p.muted)),
                    ),
            );
        }

        if self.state.attention_rows.is_empty() {
            let empty_msg = if total > 0 {
                format!(
                    "Attention items truncated in snapshot ({total} pending) — inspect via CLI or resync."
                )
            } else {
                "All clear — no pending confirmations, unread replies, or urgent alerts."
                    .to_string()
            };
            return container.child(
                div().id("attention-all-clear-notice").px_2().py_1().child(
                    Label::new(empty_msg)
                        .text_xs()
                        .text_color(rgb(if total > 0 { p.attention_text } else { p.muted })),
                ),
            );
        }

        let mut list = div()
            .id("attention-list")
            .max_h(px(max_list_h))
            .overflow_y_scroll()
            .flex()
            .flex_col();

        for (idx, row) in self.state.attention_rows.iter().enumerate() {
            let disarmed = row.is_disarmed(now);
            let disabled_row = row.obsolete;
            let badge_color = if row.obsolete {
                p.muted
            } else if row.is_urgent {
                p.urgent_text
            } else {
                p.attention_text
            };

            let mut actions = div().flex().items_center().flex_shrink_0().gap_0p5();
            match &row.kind {
                AttentionKind::Confirmation(cfm) => {
                    let cid = cfm.confirmation_id.clone();
                    let status = cfm.status.clone();
                    actions = actions.child(
                        Button::new(SharedString::from(format!("btn-attn-review-{idx}")))
                            .accessibility_id(SharedString::from(format!(
                                "btn-review-{}",
                                cfm.confirmation_id
                            )))
                            .primary()
                            .xsmall()
                            .compact()
                            .disabled(disabled_row || disarmed)
                            .label(if status == "confirmed" {
                                "Details"
                            } else {
                                "Review"
                            })
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.open_confirmation_detail(cid.clone(), cx);
                            })),
                    );
                    if status == "confirmed" {
                        let cid_rev = cfm.confirmation_id.clone();
                        actions = actions.child(
                            Button::new(SharedString::from(format!("btn-attn-revoke-{idx}")))
                                .danger()
                                .xsmall()
                                .compact()
                                .disabled(disabled_row || disarmed)
                                .label("Revoke")
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    this.revoke_confirmation(cid_rev.clone(), window, cx);
                                })),
                        );
                    }
                }
                AttentionKind::OperatorReply(rep) => {
                    let short_id = rep.short_id.clone();
                    let sender = rep.sender_name.clone();
                    let msg_id = rep.msg_id.clone();
                    let rep_inspect = rep.clone();
                    actions = actions
                        .child(
                            Button::new(SharedString::from(format!("btn-attn-reply-{idx}")))
                                .primary()
                                .xsmall()
                                .compact()
                                .disabled(disabled_row)
                                .label("Reply")
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    this.prime_reply_with_preview(
                                        short_id.clone(),
                                        sender.clone(),
                                        window,
                                        cx,
                                    );
                                })),
                        )
                        .child(
                            Button::new(SharedString::from(format!("btn-attn-inspect-rep-{idx}")))
                                .accessibility_id(SharedString::from(format!(
                                    "btn-attn-inspect-rep-{idx}"
                                )))
                                .accessibility_label(SharedString::from(format!(
                                    "Inspect reply #{} from @{}",
                                    rep.short_id, rep.sender_name
                                )))
                                .outline()
                                .xsmall()
                                .compact()
                                .disabled(disabled_row)
                                .label("Inspect")
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.state.active_tab = ActiveTab::Stream;
                                    this.state.inspected =
                                        Some(InspectedDetail::OperatorReply(rep_inspect.clone()));
                                    cx.notify();
                                })),
                        )
                        .child(
                            Button::new(SharedString::from(format!("btn-attn-read-{idx}")))
                                .ghost()
                                .xsmall()
                                .compact()
                                .disabled(disabled_row)
                                .label("Read")
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    let client = this.client.clone();
                                    let stream_h = this.stream_handle.clone();
                                    let mid = msg_id.clone();
                                    cx.spawn(async move |weak, cx| {
                                        let _ = cx
                                            .background_executor()
                                            .spawn(async move {
                                                client.mark_operator_reply_read(mid, false)
                                            })
                                            .await;
                                        let _ = weak.update(cx, |_, _| {
                                            if let Some(ref h) = stream_h {
                                                h.request_refresh();
                                            }
                                        });
                                    })
                                    .detach();
                                })),
                        );
                }
                AttentionKind::Alert(alert) => {
                    let aid_f = alert.alert_id.clone();
                    let aid_d = alert.alert_id.clone();
                    actions = actions
                        .child(
                            Button::new(SharedString::from(format!("btn-attn-focus-al-{idx}")))
                                .outline()
                                .xsmall()
                                .compact()
                                .disabled(disabled_row)
                                .label("Focus")
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    let client = this.client.clone();
                                    let aid = aid_f.clone();
                                    cx.spawn(async move |weak, cx| {
                                        let res = cx
                                            .background_executor()
                                            .spawn(async move { client.focus_alert(aid) })
                                            .await;
                                        let _ = weak.update(cx, |this, cx| {
                                            if let Ok(RpcResult::AlertFocused {
                                                member_name,
                                                outcome,
                                                detail,
                                                resume_cmd,
                                                os_window_hint,
                                                ..
                                            }) = res
                                            {
                                                let allow_os_raise = matches!(
                                                    outcome.as_str(),
                                                    "focused"
                                                        | "selected_window_not_raised"
                                                        | "unsupported_with_hint"
                                                );
                                                if allow_os_raise && this.on_dock_action.is_some() {
                                                    this.emit_dock_action(
                                                        DockUiCommand::RaiseFocusedWindow {
                                                            member_name,
                                                            outcome,
                                                            detail,
                                                            resume_cmd,
                                                            hint: os_window_hint,
                                                        },
                                                        cx,
                                                    );
                                                } else {
                                                    this.state.notice = Some(ActionNotice {
                                                        level: if outcome == "focused" {
                                                            NoticeLevel::Info
                                                        } else {
                                                            NoticeLevel::Warning
                                                        },
                                                        message: format!(
                                                            "Alert @{member_name} ({outcome}): {detail}"
                                                        ),
                                                        copyable_cmd: resume_cmd,
                                                    });
                                                }
                                                cx.notify();
                                            }
                                        });
                                    })
                                    .detach();
                                })),
                        )
                        .child(
                            Button::new(SharedString::from(format!("btn-attn-dismiss-al-{idx}")))
                                .ghost()
                                .xsmall()
                                .compact()
                                .disabled(disabled_row)
                                .label("Dismiss")
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    let client = this.client.clone();
                                    let stream_h = this.stream_handle.clone();
                                    let aid = aid_d.clone();
                                    cx.spawn(async move |weak, cx| {
                                        let _ = cx
                                            .background_executor()
                                            .spawn(async move { client.dismiss_alert(aid) })
                                            .await;
                                        let _ = weak.update(cx, |_, _| {
                                            if let Some(ref h) = stream_h {
                                                h.request_refresh();
                                            }
                                        });
                                    })
                                    .detach();
                                })),
                        );
                }
                AttentionKind::WaitingApproval(m) => {
                    let m_clone = m.clone();
                    actions = actions.child(
                        Button::new(SharedString::from(format!("btn-attn-focus-m-{idx}")))
                            .primary()
                            .xsmall()
                            .compact()
                            .disabled(disabled_row)
                            .label("Focus")
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.focus_member(&m_clone, cx);
                            })),
                    );
                }
                AttentionKind::OwedRequest(owed) => {
                    let sid_nag = owed.short_id.clone();
                    let recip_nag = owed.recipient_conv_id.clone();
                    let sid_inspect = owed.short_id.clone();
                    let sid_dismiss = owed.short_id.clone();
                    let recip_dismiss = owed.recipient_conv_id.clone();
                    let recip_label = owed.recipient_name.clone();
                    let supports_owed_actions = self
                        .state
                        .capabilities
                        .iter()
                        .any(|c| c == "owed_actions_v1");
                    let action_key = (owed.short_id.clone(), owed.recipient_conv_id.clone());
                    let action_busy = self.state.owed_actions_in_flight.contains(&action_key);
                    let can_nag = owed.delivery_status == callyard_protocol::DeliveryStatus::Accepted;
                    if supports_owed_actions {
                        let busy_key = action_key.clone();
                        actions = actions.child(
                            Button::new(SharedString::from(format!("btn-attn-nag-owed-{idx}")))
                                .accessibility_id(SharedString::from(format!(
                                    "btn-attn-nag-owed-{idx}"
                                )))
                                .accessibility_label(SharedString::from(format!(
                                    "Nag @{} for request #{}",
                                    recip_label, owed.short_id
                                )))
                                .primary()
                                .xsmall()
                                .compact()
                                .disabled(disabled_row || action_busy || !can_nag)
                                .label("Nag")
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    if !this.state.owed_actions_in_flight.insert(busy_key.clone()) {
                                        return;
                                    }
                                    cx.notify();
                                    let client = this.client.clone();
                                    let stream_h = this.stream_handle.clone();
                                    let sid = sid_nag.clone();
                                    let recip = recip_nag.clone();
                                    let done_key = busy_key.clone();
                                    cx.spawn(async move |weak, cx| {
                                        let res = cx
                                            .background_executor()
                                            .spawn(async move {
                                                client.nag_owed(sid.clone(), Some(recip))
                                            })
                                            .await;
                                        let _ = weak.update(cx, |this, cx| {
                                            this.state.owed_actions_in_flight.remove(&done_key);
                                            match res {
                                                Ok(RpcResult::OwedNagged {
                                                    parent_short_id,
                                                    reminder_short_id,
                                                    recipient_name,
                                                    held,
                                                    ..
                                                }) => {
                                                    this.state.notice = Some(ActionNotice {
                                                        level: if held {
                                                            NoticeLevel::Warning
                                                        } else {
                                                            NoticeLevel::Info
                                                        },
                                                        message: if held {
                                                            format!(
                                                                "Nagged @{recipient_name} for #{parent_short_id} (#{reminder_short_id}, held by pause/DND)"
                                                            )
                                                        } else {
                                                            format!(
                                                                "Nagged @{recipient_name} for #{parent_short_id} (#{reminder_short_id})"
                                                            )
                                                        },
                                                        copyable_cmd: None,
                                                    });
                                                }
                                                Ok(_) => {}
                                                Err(err) => {
                                                    this.state.notice = Some(ActionNotice {
                                                        level: NoticeLevel::Warning,
                                                        message: format!(
                                                            "Nag failed: {}",
                                                            err.display_message()
                                                        ),
                                                        copyable_cmd: None,
                                                    });
                                                }
                                            }
                                            if let Some(ref h) = stream_h {
                                                h.request_refresh();
                                            }
                                            cx.notify();
                                        });
                                    })
                                    .detach();
                                })),
                        );
                    }
                    actions = actions.child(
                        Button::new(SharedString::from(format!("btn-attn-inspect-owed-{idx}")))
                            .accessibility_id(SharedString::from(format!(
                                "btn-attn-inspect-owed-{idx}"
                            )))
                            .accessibility_label(SharedString::from(format!(
                                "Inspect owed request #{} for @{}",
                                owed.short_id, recip_label
                            )))
                            .outline()
                            .xsmall()
                            .compact()
                            .disabled(disabled_row)
                            .label("Inspect")
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.inspect_message(&sid_inspect, cx);
                            })),
                    );
                    if supports_owed_actions {
                        let busy_key = action_key;
                        actions = actions.child(
                            Button::new(SharedString::from(format!("btn-attn-dismiss-owed-{idx}")))
                                .accessibility_id(SharedString::from(format!(
                                    "btn-attn-dismiss-owed-{idx}"
                                )))
                                .accessibility_label(SharedString::from(format!(
                                    "Dismiss owed request #{} for @{}",
                                    owed.short_id, recip_label
                                )))
                                .ghost()
                                .xsmall()
                                .compact()
                                .disabled(disabled_row || action_busy)
                                .label("×")
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    if !this.state.owed_actions_in_flight.insert(busy_key.clone()) {
                                        return;
                                    }
                                    cx.notify();
                                    let client = this.client.clone();
                                    let stream_h = this.stream_handle.clone();
                                    let sid = sid_dismiss.clone();
                                    let recip = recip_dismiss.clone();
                                    let done_key = busy_key.clone();
                                    cx.spawn(async move |weak, cx| {
                                        let res = cx
                                            .background_executor()
                                            .spawn(async move {
                                                client.dismiss_owed(sid.clone(), Some(recip))
                                            })
                                            .await;
                                        let _ = weak.update(cx, |this, cx| {
                                            this.state.owed_actions_in_flight.remove(&done_key);
                                            match res {
                                                Ok(RpcResult::OwedDismissed {
                                                    short_id,
                                                    dismissed_count,
                                                    in_flight_reminders,
                                                }) => {
                                                    this.state.notice = Some(ActionNotice {
                                                        level: if in_flight_reminders > 0 {
                                                            NoticeLevel::Warning
                                                        } else {
                                                            NoticeLevel::Info
                                                        },
                                                        message: if dismissed_count == 0 {
                                                            format!("Owed #{short_id} already closed")
                                                        } else if in_flight_reminders > 0 {
                                                            format!(
                                                                "Dismissed owed #{short_id} ({in_flight_reminders} reminder in flight could not be recalled)"
                                                            )
                                                        } else {
                                                            format!("Dismissed owed #{short_id}")
                                                        },
                                                        copyable_cmd: None,
                                                    });
                                                }
                                                Ok(_) => {}
                                                Err(err) => {
                                                    this.state.notice = Some(ActionNotice {
                                                        level: NoticeLevel::Error,
                                                        message: format!(
                                                            "Dismiss failed: {}",
                                                            err.display_message()
                                                        ),
                                                        copyable_cmd: None,
                                                    });
                                                }
                                            }
                                            if let Some(ref h) = stream_h {
                                                h.request_refresh();
                                            }
                                            cx.notify();
                                        });
                                    })
                                    .detach();
                                })),
                        );
                    }
                }
                AttentionKind::BrbDecision { run_id, .. } => {
                    let rid = run_id.clone();
                    actions = actions.child(
                        Button::new(SharedString::from(format!("btn-attn-cancel-brb-{idx}")))
                            .danger()
                            .xsmall()
                            .compact()
                            .disabled(disabled_row)
                            .label("Cancel BRB")
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.cancel_brb(rid.clone(), cx);
                            })),
                    );
                }
            }

            list = list.child(
                div()
                    .px_1p5()
                    .py_0p5()
                    .border_b_1()
                    .border_color(rgb(p.border))
                    .flex()
                    .flex_col()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap_1()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .min_w_0()
                                    .flex_1()
                                    .gap_1()
                                    .overflow_hidden()
                                    .child(
                                        div()
                                            .flex_shrink_0()
                                            .text_xs()
                                            .font_weight(gpui_kit::FontWeight::SEMIBOLD)
                                            .text_color(rgb(badge_color))
                                            .child(if row.obsolete {
                                                "RESOLVED".to_string()
                                            } else {
                                                row.badge.clone()
                                            }),
                                    )
                                    .child(
                                        div()
                                            .min_w_0()
                                            .overflow_hidden()
                                            .whitespace_nowrap()
                                            .text_xs()
                                            .font_weight(gpui_kit::FontWeight::MEDIUM)
                                            .text_color(rgb(p.text))
                                            .child(sanitize_inline_text(&row.title)),
                                    ),
                            )
                            .child(actions),
                    )
                    .child(
                        div()
                            .w_full()
                            .min_w_0()
                            .text_xs()
                            .text_color(rgb(p.muted))
                            .child(sanitize_inline_text(&row.subtitle)),
                    ),
            );
        }

        container = container.child(list);
        container
    }

    #[allow(clippy::too_many_lines)]
    fn render_canvas_section(
        &self,
        height_px: f32,
        p: ThemePalette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let members = self
            .state
            .snapshot
            .as_ref()
            .map_or_else(Vec::new, |s| s.members.clone());
        let groups = self
            .state
            .snapshot
            .as_ref()
            .map_or_else(Vec::new, |s| s.groups.clone());
        let pulse_count = self.state.traffic_pulses.len();

        let mut sec = div()
            .id("switchboard-canvas-section")
            .flex_shrink_0()
            .mx_1p5()
            .mt_1()
            .rounded_sm()
            .bg(rgb(p.surface))
            .border_1()
            .border_color(rgb(p.border))
            .flex()
            .flex_col()
            .child(
                div()
                    .px_2()
                    .py_0p5()
                    .border_b_1()
                    .border_color(rgb(p.border))
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_1p5()
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(gpui_kit::FontWeight::SEMIBOLD)
                                    .text_color(rgb(p.text))
                                    .child("Switchboard"),
                            )
                            .child(div().text_xs().text_color(rgb(p.muted)).child(
                                if self.state.reduce_motion {
                                    format!("{} nodes · Reduce Motion", members.len())
                                } else if pulse_count > 0 {
                                    format!(
                                        "{} nodes · {}Hz · {pulse_count} active",
                                        members.len(),
                                        self.state.canvas_fps
                                    )
                                } else {
                                    format!(
                                        "{} nodes · {}Hz · idle",
                                        members.len(),
                                        self.state.canvas_fps
                                    )
                                },
                            )),
                    )
                    .child(
                        Button::new("btn-toggle-canvas")
                            .accessibility_id("btn-toggle-canvas")
                            .ghost()
                            .xsmall()
                            .compact()
                            .label(if self.state.canvas_collapsed {
                                "Show"
                            } else {
                                "Fold"
                            })
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.state.canvas_collapsed = !this.state.canvas_collapsed;
                                this.persist_config();
                                cx.notify();
                            })),
                    ),
            );

        if self.state.canvas_collapsed {
            return sec;
        }

        let view_weak = cx.weak_entity();
        let in_new_msg = matches!(self.state.composer_mode, ComposerMode::NewMessage { .. });
        let canvas_sel_members = if in_new_msg {
            self.state.selected_member_conv_ids.clone()
        } else {
            std::collections::HashSet::new()
        };
        let canvas_sel_groups = if in_new_msg {
            self.state.selected_group_ids.clone()
        } else {
            std::collections::HashSet::new()
        };
        sec = sec.child(div().p_1().child(render_switchboard_canvas(
            p,
            members.clone(),
            groups,
            self.state.traffic_pulses.clone(),
            canvas_sel_members,
            canvas_sel_groups,
            self.state.reduce_motion,
            self.state.ui_scale,
            now_ms(),
            height_px,
            move |hit, mods, _window, cx| {
                let _ = view_weak.update(cx, |this, cx| {
                    match hit {
                        CanvasHit::Member(cid) => {
                            if let Some(m) = this
                                .state
                                .snapshot
                                .as_ref()
                                .and_then(|s| s.members.iter().find(|m| m.conversation_id == cid))
                                .cloned()
                            {
                                this.handle_member_target_click(&m, mods, cx);
                                return;
                            }
                        }
                        CanvasHit::Group(gid) => {
                            if let Some(g) = this
                                .state
                                .snapshot
                                .as_ref()
                                .and_then(|s| s.groups.iter().find(|g| g.group_id == gid))
                                .cloned()
                            {
                                this.handle_group_target_click(&g, mods, cx);
                                return;
                            }
                        }
                        CanvasHit::PulseMessage(sid) => {
                            this.inspect_message(&sid, cx);
                        }
                        CanvasHit::PulseAlert(aid) => {
                            if let Some(alert) = this
                                .state
                                .snapshot
                                .as_ref()
                                .and_then(|s| s.recent_alerts.iter().find(|a| a.alert_id == aid))
                                .cloned()
                            {
                                this.state.active_tab = ActiveTab::Stream;
                                this.state.inspected = Some(InspectedDetail::Alert(alert));
                            }
                        }
                    }
                    cx.notify();
                });
            },
        )));

        // Optional external chip bar (hidden by default when inline Retina canvas labels are enabled).
        if !self.state.compact_canvas_legend && !members.is_empty() {
            let mut chips = div().px_1p5().pb_1().flex().flex_wrap().gap_1();
            for m in members.iter().take(10) {
                let m_sel = m.clone();
                let is_sel = self.state.is_member_selected(&m.conversation_id);
                let mut chip_btn = Button::new(SharedString::from(format!(
                    "canvas-node-{}",
                    m.conversation_id
                )))
                .accessibility_id(SharedString::from(format!("canvas-node-{}", m.name)))
                .xsmall()
                .compact()
                .disabled(!self.state.can_change_target_selection())
                .label(format!("@{}", m.name))
                .tooltip("Click to select · ⌘-click to toggle · Shift-click for range")
                .on_click(cx.listener(move |this, ev: &gpui_kit::ClickEvent, _, cx| {
                    this.handle_member_target_click(&m_sel, ev.modifiers(), cx);
                }));
                chip_btn = if is_sel {
                    chip_btn.primary()
                } else {
                    chip_btn.outline()
                };
                chips = chips.child(chip_btn);
            }
            sec = sec.child(chips);
        }

        sec
    }

    #[allow(clippy::too_many_lines)]
    fn render_roster_pane(&self, p: ThemePalette, cx: &mut Context<Self>) -> impl IntoElement {
        let tree = self.state.build_roster_tree();
        let member_count = self.state.snapshot.as_ref().map_or(0, |s| s.members.len());

        let mut pane = div()
            .id("roster-pane")
            .flex_1()
            .min_h_0()
            .flex()
            .flex_col()
            .overflow_hidden()
            .child(
                div()
                    .px_2()
                    .py_0p5()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_xs()
                            .font_weight(gpui_kit::FontWeight::SEMIBOLD)
                            .text_color(rgb(p.muted))
                            .child(format!("GROUPS & ROSTER ({member_count})")),
                    )
                    .child({
                        let mut all_btn = Button::new("btn-target-all")
                            .accessibility_id("btn-target-all")
                            .xsmall()
                            .compact()
                            .disabled(
                                self.state.composer_sending
                                    || self.state.uncertain_op_id.is_some()
                                    || self.state.submitted_op.is_some(),
                            )
                            .label("@all")
                            .on_click(cx.listener(|this, _, _, cx| {
                                if this.state.composer_sending
                                    || this.state.uncertain_op_id.is_some()
                                    || this.state.submitted_op.is_some()
                                {
                                    return;
                                }
                                this.state.select_all_target();
                                this.refresh_recipient_preview(cx);
                                cx.notify();
                            }));
                        all_btn = if self.state.is_all_selected() {
                            all_btn.primary()
                        } else {
                            all_btn.ghost()
                        };
                        div()
                            .flex()
                            .gap_0p5()
                            .child(all_btn)
                            .child(
                                Button::new("btn-new-group")
                                    .accessibility_id("btn-new-group")
                                    .outline()
                                    .xsmall()
                                    .compact()
                                    .label("+ Group")
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.state.group_dialog = Some(GroupDialogMode::Create {
                                            parent_group_id: None,
                                            parent_name: None,
                                        });
                                        this.group_name_input
                                            .update(cx, |inp, cx| inp.set_value("", window, cx));
                                        this.group_name_input
                                            .update(cx, |inp, cx| inp.focus(window, cx));
                                        cx.notify();
                                    })),
                            )
                    }),
            );

        // Inline Group Create / Rename / Move dialog.
        if let Some(ref dialog) = self.state.group_dialog {
            pane = pane.child(self.render_group_dialog(dialog, p, cx));
        }

        // Distinguish unavailable roster (disconnected/untrusted) from true empty yard (`L2` / `Low-6`).
        let connected = matches!(self.state.connection, ConnectionState::Connected)
            && self.state.snapshot.is_some();
        if !connected {
            return pane.child(
                div()
                    .id("roster-unavailable-state")
                    .m_2()
                    .p_3()
                    .rounded_md()
                    .bg(rgb(p.surface))
                    .border_1()
                    .border_color(rgb(p.border))
                    .flex()
                    .flex_col()
                    .gap_1p5()
                    .child(
                        Label::new(
                            "Roster unavailable while Companion is disconnected or untrusted.",
                        )
                        .text_xs()
                        .text_color(rgb(p.muted)),
                    ),
            );
        }

        // Distinct "No Records" empty state when connected with 0 active sessions (`SIDEBAR_DESIGN_SPEC.md` §5).
        if member_count == 0 && tree.is_empty() {
            return pane.child(
                div()
                    .id("roster-empty-state")
                    .m_2()
                    .p_3()
                    .rounded_md()
                    .bg(rgb(p.surface))
                    .border_1()
                    .border_color(rgb(p.border))
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(
                        div()
                            .text_sm()
                            .font_weight(gpui_kit::FontWeight::MEDIUM)
                            .text_color(rgb(p.text))
                            .child("No sessions in the yard yet"),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(p.muted))
                            .child("Join an active Claude Code or Codex session with `callyard joinas <name>`."),
                    )
                    .child(
                        Button::new("btn-copy-join")
                            .accessibility_id("btn-copy-join")
                            .outline()
                            .small()
                            .compact()
                            .label("Copy join command")
                            .on_click(cx.listener(|this, _, _, cx| {
                                copy_to_clipboard("callyard joinas agent-1");
                                this.state.notice = Some(ActionNotice {
                                    level: NoticeLevel::Info,
                                    message: "Copied `callyard joinas agent-1` to clipboard."
                                        .to_string(),
                                    copyable_cmd: None,
                                });
                                cx.notify();
                            })),
                    ),
            );
        }

        let mut list = div()
            .id("roster-tree-scroll")
            .flex_1()
            .overflow_y_scroll()
            .px_1p5()
            .pb_1p5()
            .flex()
            .flex_col()
            .gap_0p5();

        for node in tree {
            match node {
                RosterTreeNode::Group {
                    group,
                    depth,
                    active_count,
                    offline_count,
                    collapsed,
                } => {
                    #[allow(clippy::cast_precision_loss)]
                    let indent = px((depth.min(4) as f32) * 8.0);
                    let is_sel = self.state.is_group_selected(&group.group_id);
                    let gid_toggle = group.group_id.clone();
                    let grp_sel = group.clone();
                    let grp_sub_id = group.group_id.clone();
                    let grp_sub_name = group.name.clone();
                    let grp_ren_id = group.group_id.clone();
                    let grp_ren_name = group.name.clone();
                    let grp_ren_rev = group.revision;
                    let grp_mov_id = group.group_id.clone();
                    let grp_mov_name = group.name.clone();
                    let grp_mov_rev = group.revision;
                    let grp_del_id = group.group_id.clone();
                    let grp_del_rev = group.revision;

                    list =
                        list.child(
                            div()
                                .id(SharedString::from(format!("group-row-{}", group.group_id)))
                                .ml(indent)
                                .px_1p5()
                                .py_0p5()
                                .rounded_sm()
                                .bg(rgb(if is_sel {
                                    p.surface_elevated
                                } else {
                                    p.surface
                                }))
                                .border_1()
                                .border_color(rgb(if is_sel { p.accent } else { p.border }))
                                .flex()
                                .items_center()
                                .justify_between()
                                .gap_1()
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .min_w_0()
                                        .flex_1()
                                        .gap_0p5()
                                        .overflow_hidden()
                                        .child(
                                            Button::new(SharedString::from(format!(
                                                "btn-grp-fold-{}",
                                                group.group_id
                                            )))
                                            .ghost()
                                            .xsmall()
                                            .compact()
                                            .label(if collapsed { "▸" } else { "▾" })
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                if !this.state.collapsed_groups.remove(&gid_toggle)
                                                {
                                                    this.state
                                                        .collapsed_groups
                                                        .insert(gid_toggle.clone());
                                                }
                                                cx.notify();
                                            })),
                                        )
                                        .child(
                                            Button::new(SharedString::from(format!(
                                                "btn-grp-select-{}",
                                                group.group_id
                                            )))
                                            .accessibility_id(SharedString::from(format!(
                                                "group-target-{}",
                                                group.name
                                            )))
                                            .ghost()
                                            .xsmall()
                                            .compact()
                                            .disabled(!self.state.can_change_target_selection())
                                            .label(format!("@{}", group.name))
                                            .tooltip("Click to select · ⌘-click to toggle · Shift-click for range")
                                            .on_click(cx.listener(move |this, ev: &gpui_kit::ClickEvent, _, cx| {
                                                this.handle_group_target_click(&grp_sel, ev.modifiers(), cx);
                                            })),
                                        )
                                        .child(
                                            div()
                                                .flex_shrink_0()
                                                .text_xs()
                                                .text_color(rgb(p.muted))
                                                .child(format!("{active_count}/{offline_count}")),
                                        ),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .flex_shrink_0()
                                        .gap_0p5()
                                        .child(
                                            Button::new(SharedString::from(format!(
                                                "btn-grp-sub-{}",
                                                group.group_id
                                            )))
                                            .ghost()
                                            .xsmall()
                                            .compact()
                                            .label("+")
                                            .tooltip("New sub-group")
                                            .on_click(cx.listener(move |this, _, window, cx| {
                                                this.state.group_dialog =
                                                    Some(GroupDialogMode::Create {
                                                        parent_group_id: Some(grp_sub_id.clone()),
                                                        parent_name: Some(grp_sub_name.clone()),
                                                    });
                                                this.group_name_input.update(cx, |inp, cx| {
                                                    inp.set_value("", window, cx);
                                                    inp.focus(window, cx);
                                                });
                                                cx.notify();
                                            })),
                                        )
                                        .child(
                                            Button::new(SharedString::from(format!(
                                                "btn-grp-ren-{}",
                                                group.group_id
                                            )))
                                            .ghost()
                                            .xsmall()
                                            .compact()
                                            .label("Ren")
                                            .on_click(cx.listener(move |this, _, window, cx| {
                                                this.state.group_dialog =
                                                    Some(GroupDialogMode::Rename {
                                                        group_id: grp_ren_id.clone(),
                                                        current_name: grp_ren_name.clone(),
                                                        expected_revision: grp_ren_rev,
                                                    });
                                                this.group_name_input.update(cx, |inp, cx| {
                                                    inp.set_value(&grp_ren_name, window, cx);
                                                    inp.focus(window, cx);
                                                });
                                                cx.notify();
                                            })),
                                        )
                                        .child(
                                            Button::new(SharedString::from(format!(
                                                "btn-grp-mov-{}",
                                                group.group_id
                                            )))
                                            .ghost()
                                            .xsmall()
                                            .compact()
                                            .label("Mv")
                                            .tooltip("Reparent group")
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.state.group_dialog =
                                                    Some(GroupDialogMode::MoveGroup {
                                                        group_id: grp_mov_id.clone(),
                                                        group_name: grp_mov_name.clone(),
                                                        expected_revision: grp_mov_rev,
                                                    });
                                                cx.notify();
                                            })),
                                        )
                                        .child(
                                            Button::new(SharedString::from(format!(
                                                "btn-grp-del-{}",
                                                group.group_id
                                            )))
                                            .ghost()
                                            .xsmall()
                                            .compact()
                                            .label("×")
                                            .tooltip("Delete group (reparents children)")
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.delete_group(
                                                    grp_del_id.clone(),
                                                    grp_del_rev,
                                                    cx,
                                                );
                                            })),
                                        ),
                                ),
                        );
                }
                RosterTreeNode::Member { member, depth } => {
                    #[allow(clippy::cast_precision_loss)]
                    let indent = px((depth.min(4) as f32) * 8.0);
                    let is_sel = self.state.is_member_selected(&member.conversation_id);
                    let status_badge = if member.status != "active" {
                        ("OFF", p.muted)
                    } else if member
                        .attachment_state
                        .eq_ignore_ascii_case("waiting_approval")
                    {
                        ("APPR", p.urgent_text)
                    } else if member.dnd_until.is_some() {
                        ("DND", p.attention_text)
                    } else if member.attachment_state.eq_ignore_ascii_case("working") {
                        ("BUSY", p.reply_text)
                    } else {
                        ("IDLE", p.accent_text)
                    };

                    // Live 8-bar telemetry sparkline histogram computed from real session events.
                    let spark_bins = self.state.member_activity_buckets(&member.conversation_id);
                    let mut sparkline = div()
                        .flex()
                        .items_end()
                        .flex_shrink_0()
                        .h(px(10.0))
                        .gap(px(1.0));
                    for lvl in spark_bins {
                        let bh = match lvl {
                            0 => 2.0,
                            1 => 4.0,
                            2 => 6.0,
                            3 => 8.0,
                            _ => 10.0,
                        };
                        let bc = if lvl == 0 {
                            ThemePalette::hsla(p.border, 0.75)
                        } else {
                            ThemePalette::hsla(status_badge.1, 0.85)
                        };
                        sparkline = sparkline.child(div().w(px(2.0)).h(px(bh)).rounded_sm().bg(bc));
                    }

                    let m_sel = member.clone();
                    let m_focus = member.clone();
                    let m_dnd_name = member.name.clone();
                    let m_dnd_on = member.dnd_until.is_some();
                    let m_move_cid = member.conversation_id.clone();
                    let m_move_name = member.name.clone();
                    let m_up_cid = member.conversation_id.clone();
                    let m_dn_cid = member.conversation_id.clone();

                    list = list.child(
                        div()
                            .id(SharedString::from(format!(
                                "member-row-{}",
                                member.conversation_id
                            )))
                            .ml(indent)
                            .px_1p5()
                            .py_0p5()
                            .rounded_sm()
                            .bg(rgb(if is_sel {
                                p.surface_elevated
                            } else {
                                p.surface
                            }))
                            .border_1()
                            .border_color(rgb(if is_sel { p.accent } else { p.border }))
                            .flex()
                            .flex_col()
                            .gap_0p5()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .justify_between()
                                    .gap_1()
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .min_w_0()
                                            .flex_1()
                                            .gap_1()
                                            .overflow_hidden()
                                            .child(
                                                Button::new(SharedString::from(format!(
                                                    "btn-mem-select-{}",
                                                    member.conversation_id
                                                )))
                                                .accessibility_id(SharedString::from(format!(
                                                    "member-target-{}",
                                                    member.name
                                                )))
                                                .ghost()
                                                .xsmall()
                                                .compact()
                                                .disabled(!self.state.can_change_target_selection())
                                                .label(format!("@{}", member.name))
                                                .tooltip("Click to select · ⌘-click to toggle · Shift-click for range")
                                                .on_click(cx.listener(move |this, ev: &gpui_kit::ClickEvent, _, cx| {
                                                    this.handle_member_target_click(&m_sel, ev.modifiers(), cx);
                                                })),
                                            )
                                            .child(
                                                div()
                                                    .flex_shrink_0()
                                                    .px_1()
                                                    .rounded_sm()
                                                    .bg(rgb(p.bg))
                                                    .border_1()
                                                    .border_color(rgb(p.border))
                                                    .text_xs()
                                                    .text_color(rgb(status_badge.1))
                                                    .child(status_badge.0),
                                            )
                                            .child(
                                                div()
                                                    .flex_shrink_0()
                                                    .text_xs()
                                                    .text_color(rgb(p.muted))
                                                    .child(member.harness.clone()),
                                            )
                                            .child(sparkline),
                                    )
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .flex_shrink_0()
                                            .gap_0p5()
                                            .child(
                                                Button::new(SharedString::from(format!(
                                                    "btn-mem-focus-{}",
                                                    member.conversation_id
                                                )))
                                                .accessibility_id(SharedString::from(format!(
                                                    "btn-focus-{}",
                                                    member.name
                                                )))
                                                .accessibility_label(SharedString::from(format!(
                                                    "Focus @{}",
                                                    member.name
                                                )))
                                                .outline()
                                                .xsmall()
                                                .compact()
                                                .label("Focus")
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    this.focus_member(&m_focus, cx);
                                                })),
                                            )
                                            .child(
                                                Button::new(SharedString::from(format!(
                                                    "btn-mem-dnd-{}",
                                                    member.conversation_id
                                                )))
                                                .accessibility_label(SharedString::from(format!(
                                                    "{} DND for @{}",
                                                    if m_dnd_on { "Disable" } else { "Enable" },
                                                    member.name
                                                )))
                                                .ghost()
                                                .xsmall()
                                                .compact()
                                                .label(if m_dnd_on { "DND✓" } else { "DND" })
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    this.toggle_member_dnd(
                                                        m_dnd_name.clone(),
                                                        m_dnd_on,
                                                        cx,
                                                    );
                                                })),
                                            )
                                            .child(
                                                Button::new(SharedString::from(format!(
                                                    "btn-mem-move-{}",
                                                    member.conversation_id
                                                )))
                                                .accessibility_label(SharedString::from(format!(
                                                    "Move @{} to group",
                                                    member.name
                                                )))
                                                .ghost()
                                                .xsmall()
                                                .compact()
                                                .label("Grp")
                                                .tooltip("Move to group")
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    this.state.group_dialog =
                                                        Some(GroupDialogMode::MoveMember {
                                                            conversation_id: m_move_cid.clone(),
                                                            member_name: m_move_name.clone(),
                                                        });
                                                    cx.notify();
                                                })),
                                            )
                                            .child(
                                                Button::new(SharedString::from(format!(
                                                    "btn-mem-up-{}",
                                                    member.conversation_id
                                                )))
                                                .accessibility_label(SharedString::from(format!(
                                                    "Move @{} up",
                                                    member.name
                                                )))
                                                .ghost()
                                                .xsmall()
                                                .compact()
                                                .label("↑")
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    this.reorder_member(&m_up_cid, -1, cx);
                                                })),
                                            )
                                            .child(
                                                Button::new(SharedString::from(format!(
                                                    "btn-mem-dn-{}",
                                                    member.conversation_id
                                                )))
                                                .accessibility_label(SharedString::from(format!(
                                                    "Move @{} down",
                                                    member.name
                                                )))
                                                .ghost()
                                                .xsmall()
                                                .compact()
                                                .label("↓")
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    this.reorder_member(&m_dn_cid, 1, cx);
                                                })),
                                            ),
                                    ),
                            )
                            .when(!member.description.trim().is_empty(), |el| {
                                el.child(
                                    div()
                                        .w_full()
                                        .min_w_0()
                                        .pl_1()
                                        .text_xs()
                                        .text_color(rgb(p.muted))
                                        .child(sanitize_inline_text(&member.description)),
                                )
                            }),
                    );
                }
            }
        }

        pane = pane.child(list);
        pane
    }

    #[allow(clippy::too_many_lines)]
    fn render_group_dialog(
        &self,
        dialog: &GroupDialogMode,
        p: ThemePalette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        match dialog {
            GroupDialogMode::Create { parent_name, .. } => {
                let heading = match parent_name {
                    Some(pn) => format!("New sub-group inside @{pn}"),
                    None => "New top-level group".to_string(),
                };
                div()
                    .mx_2()
                    .mb_1p5()
                    .p_2()
                    .rounded_md()
                    .bg(rgb(p.surface_elevated))
                    .border_1()
                    .border_color(rgb(p.accent))
                    .flex()
                    .flex_col()
                    .gap_1p5()
                    .child(div().text_xs().text_color(rgb(p.text)).child(heading))
                    .child(Input::new(&self.group_name_input).small())
                    .child(
                        div()
                            .flex()
                            .gap_1p5()
                            .child(
                                Button::new("btn-group-dialog-save")
                                    .primary()
                                    .compact()
                                    .label("Create")
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.submit_group_dialog(window, cx);
                                    })),
                            )
                            .child(
                                Button::new("btn-group-dialog-cancel")
                                    .ghost()
                                    .compact()
                                    .label("Cancel")
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.state.group_dialog = None;
                                        cx.notify();
                                    })),
                            ),
                    )
            }
            GroupDialogMode::Rename { current_name, .. } => div()
                .mx_2()
                .mb_1p5()
                .p_2()
                .rounded_md()
                .bg(rgb(p.surface_elevated))
                .border_1()
                .border_color(rgb(p.accent))
                .flex()
                .flex_col()
                .gap_1p5()
                .child(
                    div()
                        .text_xs()
                        .text_color(rgb(p.text))
                        .child(format!("Rename group @{current_name}")),
                )
                .child(Input::new(&self.group_name_input).small())
                .child(
                    div()
                        .flex()
                        .gap_1p5()
                        .child(
                            Button::new("btn-group-dialog-rename")
                                .primary()
                                .compact()
                                .label("Rename")
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.submit_group_dialog(window, cx);
                                })),
                        )
                        .child(
                            Button::new("btn-group-dialog-cancel")
                                .ghost()
                                .compact()
                                .label("Cancel")
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.state.group_dialog = None;
                                    cx.notify();
                                })),
                        ),
                ),
            GroupDialogMode::MoveMember {
                conversation_id,
                member_name,
            } => {
                let groups = self
                    .state
                    .snapshot
                    .as_ref()
                    .map_or_else(Vec::new, |s| s.groups.clone());
                let cid_none = conversation_id.clone();
                let mut box_el = div()
                    .mx_2()
                    .mb_1p5()
                    .p_2()
                    .rounded_md()
                    .bg(rgb(p.surface_elevated))
                    .border_1()
                    .border_color(rgb(p.accent))
                    .flex()
                    .flex_col()
                    .gap_1p5()
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(p.text))
                            .child(format!("Move @{member_name} to group:")),
                    );
                let mut row = div().flex().flex_wrap().gap_1();
                row = row.child(
                    Button::new("btn-move-ungrouped")
                        .outline()
                        .compact()
                        .label("Ungrouped")
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.assign_member_to_group(cid_none.clone(), None, cx);
                        })),
                );
                for g in groups {
                    let cid_g = conversation_id.clone();
                    let gid = g.group_id.clone();
                    row = row.child(
                        Button::new(SharedString::from(format!("btn-move-to-{}", g.group_id)))
                            .outline()
                            .compact()
                            .label(format!("@{}", g.name))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.assign_member_to_group(cid_g.clone(), Some(gid.clone()), cx);
                            })),
                    );
                }
                row = row.child(
                    Button::new("btn-move-cancel")
                        .ghost()
                        .compact()
                        .label("Cancel")
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.state.group_dialog = None;
                            cx.notify();
                        })),
                );
                box_el = box_el.child(row);
                box_el
            }
            GroupDialogMode::MoveGroup {
                group_id,
                group_name,
                expected_revision,
            } => {
                let groups = self
                    .state
                    .snapshot
                    .as_ref()
                    .map_or_else(Vec::new, |s| s.groups.clone());
                let gid_root = group_id.clone();
                let rev_root = *expected_revision;
                let mut box_el = div()
                    .mx_2()
                    .mb_1p5()
                    .p_2()
                    .rounded_md()
                    .bg(rgb(p.surface_elevated))
                    .border_1()
                    .border_color(rgb(p.accent))
                    .flex()
                    .flex_col()
                    .gap_1p5()
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(p.text))
                            .child(format!("Move group @{group_name} under:")),
                    );
                let mut row = div().flex().flex_wrap().gap_1();
                row = row.child(
                    Button::new("btn-movegroup-root")
                        .outline()
                        .compact()
                        .label("Root (Top-level)")
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.reparent_group(gid_root.clone(), None, rev_root, cx);
                        })),
                );
                for g in groups {
                    if g.group_id == *group_id {
                        continue;
                    }
                    let gid_src = group_id.clone();
                    let target_pid = g.group_id.clone();
                    let rev_g = *expected_revision;
                    row = row.child(
                        Button::new(SharedString::from(format!(
                            "btn-movegroup-to-{}",
                            g.group_id
                        )))
                        .outline()
                        .compact()
                        .label(format!("@{}", g.name))
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.reparent_group(
                                gid_src.clone(),
                                Some(target_pid.clone()),
                                rev_g,
                                cx,
                            );
                        })),
                    );
                }
                row = row.child(
                    Button::new("btn-movegroup-cancel")
                        .ghost()
                        .compact()
                        .label("Cancel")
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.state.group_dialog = None;
                            cx.notify();
                        })),
                );
                box_el = box_el.child(row);
                box_el
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    fn render_composer(&self, p: ThemePalette, cx: &mut Context<Self>) -> impl IntoElement {
        let can_send = self.state.can_submit_composer();
        let connected = matches!(self.state.connection, ConnectionState::Connected);

        let mention_query_active = self.state.active_mention_query().is_some();
        let mention_cands = self.state.mention_candidates();
        let mention_sel = self.state.selected_mention_index(&mention_cands);

        // Intercept `Input`'s own bound actions (`MoveUp`, `MoveDown`, `IndentInline` [Tab],
        // `Escape`) in GPUI's capture phase before `Input` or `Root` handles them (`Astra M1`,
        // matching `gpui-component`'s own `list_popup.rs` pattern).
        let mut box_el = div()
            .id("operator-composer")
            .capture_action(cx.listener(|this, _: &InputMoveUp, _, cx| {
                let cands = this.state.mention_candidates();
                if !cands.is_empty() {
                    let len = cands.len();
                    let cur = this.state.selected_mention_index(&cands).unwrap_or(0);
                    let next = (cur + len - 1) % len;
                    this.state.mention_selected_idx = next;
                    this.state.mention_selected_token = Some(cands[next].token.clone());
                    this.mention_scroll_handle.scroll_to_item(next);
                    cx.stop_propagation();
                    cx.notify();
                }
            }))
            .capture_action(cx.listener(|this, _: &InputMoveDown, _, cx| {
                let cands = this.state.mention_candidates();
                if !cands.is_empty() {
                    let len = cands.len();
                    let cur = this.state.selected_mention_index(&cands);
                    let next = cur.map_or(0, |i| (i + 1) % len);
                    this.state.mention_selected_idx = next;
                    this.state.mention_selected_token = Some(cands[next].token.clone());
                    this.mention_scroll_handle.scroll_to_item(next);
                    cx.stop_propagation();
                    cx.notify();
                }
            }))
            .capture_action(cx.listener(|this, _: &InputIndentInline, window, cx| {
                let cands = this.state.mention_candidates();
                if !cands.is_empty() {
                    cx.stop_propagation();
                    if let Some(idx) = this.state.selected_mention_index(&cands) {
                        let picked = cands[idx].clone();
                        this.accept_mention_candidate(&picked, String::new(), window, cx);
                    } else {
                        this.state.composer_error = Some(
                            "Highlighted recipient changed — press ↑/↓ to re-select or Esc to dismiss."
                                .to_string(),
                        );
                        cx.notify();
                    }
                }
            }))
            .capture_action(cx.listener(|this, _: &InputEscape, _, cx| {
                if let Some(name) = this
                    .state
                    .active_or_unresolved_mention_name()
                    .map(str::to_string)
                {
                    this.state.mention_dismissed_query = Some(name);
                    this.state.mention_selected_token = None;
                    this.state.composer_error = None;
                    cx.stop_propagation();
                    cx.notify();
                }
            }))
            .flex_shrink_0()
            .w_full()
            .px_2()
            .py_1p5()
            .bg(rgb(p.surface))
            .border_t_1()
            .border_color(rgb(p.border))
            .flex()
            .flex_col()
            .gap_1();

        if mention_query_active {
            let mut popup = div()
                .id("composer-mention-popup")
                .track_scroll(&self.mention_scroll_handle)
                .w_full()
                .max_h(px(148.0))
                .overflow_y_scroll()
                .rounded_sm()
                .bg(rgb(p.surface_elevated))
                .border_1()
                .border_color(rgb(p.accent))
                .p_1()
                .flex()
                .flex_col()
                .gap_0p5();
            if mention_cands.is_empty() {
                popup = popup.child(
                    div()
                        .px_1p5()
                        .py_1()
                        .text_xs()
                        .text_color(rgb(p.muted))
                        .child("No matching @member or @group (Esc to dismiss)"),
                );
            } else {
                for (idx, cand) in mention_cands.iter().enumerate() {
                    let is_sel = mention_sel == Some(idx);
                    let cand_click = cand.clone();
                    let dot_hex = match &cand.kind {
                        MentionKind::Member { active: true, .. } => p.accent,
                        MentionKind::Member { active: false, .. } => p.muted,
                        MentionKind::Group { .. } => p.reply,
                        MentionKind::All { .. } => p.attention,
                    };
                    let tok_clean = sanitize_inline_text(&cand.token);
                    let det_clean = sanitize_inline_text(&cand.detail);
                    let a11y_label = if is_sel {
                        format!("{tok_clean}, {det_clean} (selected)")
                    } else {
                        format!("{tok_clean}, {det_clean}")
                    };
                    popup = popup.child(
                        Button::new(SharedString::from(format!("mention-cand-{idx}")))
                            .accessibility_id(SharedString::from(format!("mention-cand-{idx}")))
                            .accessibility_label(SharedString::from(a11y_label))
                            .tooltip(tok_clean.clone())
                            .ghost()
                            .xsmall()
                            .compact()
                            .selected(is_sel)
                            .w_full()
                            .on_click(cx.listener(move |this, _, window, cx| {
                                this.accept_mention_candidate(
                                    &cand_click,
                                    String::new(),
                                    window,
                                    cx,
                                );
                            }))
                            .child(
                                div()
                                    .w_full()
                                    .flex()
                                    .items_start()
                                    .justify_between()
                                    .gap_2()
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap_1p5()
                                            .min_w_0()
                                            .flex_1()
                                            .child(
                                                div()
                                                    .flex_shrink_0()
                                                    .w(px(6.0))
                                                    .h(px(6.0))
                                                    .rounded_full()
                                                    .bg(rgb(dot_hex)),
                                            )
                                            .child(
                                                div()
                                                    .min_w_0()
                                                    .flex_1()
                                                    .text_xs()
                                                    .font_weight(if is_sel {
                                                        gpui_kit::FontWeight::SEMIBOLD
                                                    } else {
                                                        gpui_kit::FontWeight::MEDIUM
                                                    })
                                                    .text_color(rgb(if is_sel {
                                                        p.accent_text
                                                    } else {
                                                        p.text
                                                    }))
                                                    .child(tok_clean),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .flex_shrink_0()
                                            .text_xs()
                                            .text_color(rgb(p.muted))
                                            .child(det_clean),
                                    ),
                            ),
                    );
                }
                popup = popup.child(
                    div()
                        .px_1p5()
                        .pt_0p5()
                        .border_t_1()
                        .border_color(rgb(p.border))
                        .text_xs()
                        .text_color(rgb(p.muted))
                        .child("↑↓ navigate · ⇥/↵ select · Esc dismiss"),
                );
            }
            box_el = box_el.child(popup);
        }

        // Explicit Mode Bar: `New Message` (Info 1 | Request 2) vs `Reply to #short_id`.
        match &self.state.composer_mode {
            ComposerMode::NewMessage { msg_type } => {
                let target_summary = if let Some(ref prev) = self.state.recipient_preview {
                    format!(
                        "→ {} ({} active, {} offline)",
                        self.state.target_tokens.join(" "),
                        prev.active_count,
                        prev.offline_count
                    )
                } else if self.state.target_tokens.is_empty() {
                    "Pick @member, @group, or @all".to_string()
                } else if self.state.preview_failed {
                    format!("→ {} (preview failed)", self.state.target_tokens.join(" "))
                } else {
                    format!("→ {} (resolving…)", self.state.target_tokens.join(" "))
                };
                let is_bcast = self
                    .state
                    .recipient_preview
                    .as_ref()
                    .is_some_and(|pr| pr.is_broadcast);

                let op_locked = self.state.composer_sending
                    || self.state.uncertain_op_id.is_some()
                    || self.state.submitted_op.is_some();
                let has_targets = !self.state.target_tokens.is_empty();

                box_el = box_el.child(
                    div()
                        .w_full()
                        .flex()
                        .items_start()
                        .justify_between()
                        .gap_1()
                        .overflow_hidden()
                        .child(
                            div()
                                .flex()
                                .items_start()
                                .min_w_0()
                                .flex_1()
                                .gap_1()
                                .child(
                                    div()
                                        .id("composer-target-summary-text")
                                        .flex_1()
                                        .min_w_0()
                                        .max_h(px(48.0))
                                        .overflow_y_scroll()
                                        .text_xs()
                                        .text_color(rgb(p.accent_text))
                                        .child(sanitize_inline_text(&target_summary)),
                                )
                                .when(is_bcast, |el| {
                                    el.child(
                                        div()
                                            .flex_shrink_0()
                                            .px_1()
                                            .rounded_sm()
                                            .bg(ThemePalette::hsla(p.attention, 0.2))
                                            .text_xs()
                                            .text_color(rgb(p.attention_text))
                                            .child("Broadcast"),
                                    )
                                })
                                .when(has_targets && !op_locked, |el| {
                                    el.child(
                                        Button::new("btn-clear-targets")
                                            .accessibility_id("btn-clear-targets")
                                            .accessibility_label("Clear recipients")
                                            .tooltip("Clear recipients")
                                            .ghost()
                                            .xsmall()
                                            .compact()
                                            .label("×")
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.state.clear_composer_targets();
                                                cx.notify();
                                            })),
                                    )
                                }),
                        )
                        .child({
                            let mut info_btn = Button::new("btn-type-info")
                                .accessibility_id("btn-type-info")
                                .xsmall()
                                .compact()
                                .disabled(op_locked)
                                .label("Info")
                                .on_click(cx.listener(|this, _, _, cx| {
                                    if this.state.composer_sending
                                        || this.state.uncertain_op_id.is_some()
                                        || this.state.submitted_op.is_some()
                                    {
                                        return;
                                    }
                                    this.state.composer_mode = ComposerMode::NewMessage {
                                        msg_type: MessageType::Fyi,
                                    };
                                    this.state.pending_send_op_id = None;
                                    cx.notify();
                                }));
                            info_btn = if *msg_type == MessageType::Fyi {
                                info_btn.primary()
                            } else {
                                info_btn.outline()
                            };
                            let mut req_btn = Button::new("btn-type-request")
                                .accessibility_id("btn-type-request")
                                .xsmall()
                                .compact()
                                .disabled(op_locked)
                                .label("Request")
                                .on_click(cx.listener(|this, _, _, cx| {
                                    if this.state.composer_sending
                                        || this.state.uncertain_op_id.is_some()
                                        || this.state.submitted_op.is_some()
                                    {
                                        return;
                                    }
                                    this.state.composer_mode = ComposerMode::NewMessage {
                                        msg_type: MessageType::Request,
                                    };
                                    this.state.pending_send_op_id = None;
                                    cx.notify();
                                }));
                            req_btn = if *msg_type == MessageType::Request {
                                req_btn.primary()
                            } else {
                                req_btn.outline()
                            };
                            div()
                                .flex()
                                .flex_shrink_0()
                                .gap_0p5()
                                .child(info_btn)
                                .child(req_btn)
                        }),
                );
            }
            ComposerMode::ReplyTo {
                short_id,
                parent_sender,
                effective_recipients,
            } => {
                let recip_label = if let Some(ref prev) = self.state.recipient_preview {
                    let bcast = if prev.is_broadcast {
                        " [BROADCAST]"
                    } else {
                        ""
                    };
                    format!(
                        "{} ({} active, {} offline){bcast}",
                        effective_recipients.join(", "),
                        prev.active_count,
                        prev.offline_count
                    )
                } else if self.state.preview_failed {
                    "failed to resolve recipients".to_string()
                } else {
                    "resolving reply recipients…".to_string()
                };
                let reply_banner_text = sanitize_inline_text(&format!(
                    "Reply to #{short_id} (from {parent_sender} → {recip_label})"
                ));
                box_el = box_el.child(
                    div()
                        .w_full()
                        .px_2()
                        .py_1()
                        .rounded_sm()
                        .bg(ThemePalette::hsla(p.reply, 0.14))
                        .border_1()
                        .border_color(rgb(p.reply))
                        .flex()
                        .items_start()
                        .justify_between()
                        .gap_1()
                        .overflow_hidden()
                        .child(
                            div()
                                .id(SharedString::from(format!(
                                    "composer-reply-banner-{short_id}"
                                )))
                                .flex_1()
                                .min_w_0()
                                .max_h(px(64.0))
                                .overflow_y_scroll()
                                .text_xs()
                                .text_color(rgb(p.reply_text))
                                .child(reply_banner_text),
                        )
                        .child(
                            div().flex_shrink_0().child(
                                Button::new("btn-cancel-reply-mode")
                                    .ghost()
                                    .compact()
                                    .disabled(
                                        self.state.composer_sending
                                            || self.state.uncertain_op_id.is_some()
                                            || self.state.submitted_op.is_some(),
                                    )
                                    .label("Cancel")
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        if this.state.composer_sending
                                            || this.state.uncertain_op_id.is_some()
                                            || this.state.submitted_op.is_some()
                                        {
                                            return;
                                        }
                                        this.state.composer_mode = ComposerMode::default();
                                        this.state.recipient_preview = None;
                                        this.state.preview_failed = false;
                                        this.state.pending_send_op_id = None;
                                        this.refresh_recipient_preview(cx);
                                        cx.notify();
                                    })),
                            ),
                        ),
                );
            }
        }

        if let Some(ref stale) = self.state.preview_stale_notice {
            box_el = box_el.child(
                div()
                    .id("composer-stale-notice")
                    .w_full()
                    .min_w_0()
                    .max_h(px(72.0))
                    .overflow_y_scroll()
                    .text_xs()
                    .text_color(rgb(p.attention_text))
                    .child(sanitize_inline_text(stale)),
            );
        }

        // Always render the uncertain-op status bar whenever `uncertain_op_id` is set, even if
        // `composer_error` was cleared by editing the draft or refreshing preview (`R2-High2`)!
        if let Some(ref oid) = self.state.uncertain_op_id {
            let msg = self
                .state
                .composer_error
                .clone()
                .unwrap_or_else(|| format!("Send ({oid}) outcome uncertain — check status."));
            box_el = box_el.child(
                div()
                    .w_full()
                    .flex()
                    .items_start()
                    .justify_between()
                    .gap_1p5()
                    .child(
                        div()
                            .id("composer-uncertain-notice")
                            .flex_1()
                            .min_w_0()
                            .max_h(px(72.0))
                            .overflow_y_scroll()
                            .text_xs()
                            .text_color(rgb(p.urgent_text))
                            .child(sanitize_inline_text(&msg)),
                    )
                    .child(
                        div().flex_shrink_0().child(
                            Button::new("btn-check-op-status")
                                .accessibility_id("btn-check-op-status")
                                .outline()
                                .compact()
                                .disabled(self.state.op_check_in_flight)
                                .label(if self.state.op_check_in_flight {
                                    "Checking…"
                                } else {
                                    "Check op"
                                })
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.check_uncertain_op(window, cx);
                                })),
                        ),
                    ),
            );
        } else if !self.state.composer_sending && self.state.submitted_op.is_some() {
            // Always render the explicit "New op" release button whenever a retry `op_id` is
            // retained — even if `composer_error` was cleared by a draft edit or target click (`R7 M-1`)!
            let op_label = self
                .state
                .submitted_op
                .as_ref()
                .map_or("pending", |op| op.op_id.as_str());
            let msg = self.state.composer_error.clone().unwrap_or_else(|| {
                if self.state.retry_payload_diverged() {
                    format!(
                        "Draft/recipients changed since op {op_label} — revert to retry or click New op to send edit."
                    )
                } else {
                    format!(
                        "Retry op {op_label} active to prevent duplicates — Send to retry or click New op."
                    )
                }
            });
            box_el = box_el.child(
                div()
                    .w_full()
                    .flex()
                    .items_start()
                    .justify_between()
                    .gap_1()
                    .child(
                        div()
                            .id("composer-retry-notice")
                            .flex_1()
                            .min_w_0()
                            .max_h(px(72.0))
                            .overflow_y_scroll()
                            .text_xs()
                            .text_color(rgb(p.attention_text))
                            .child(sanitize_inline_text(&msg)),
                    )
                    .child(
                        div().flex_shrink_0().child(
                            Button::new("btn-discard-retry-op")
                                .accessibility_id("btn-discard-retry-op")
                                .outline()
                                .xsmall()
                                .compact()
                                .label("New op")
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.state.clear_composer_op_tracking();
                                    this.state.composer_error = None;
                                    this.promote_leading_mentions_if_any(window, cx);
                                    cx.notify();
                                })),
                        ),
                    ),
            );
        } else if let Some(ref err) = self.state.composer_error {
            box_el = box_el.child(
                div()
                    .id("composer-error-notice")
                    .w_full()
                    .min_w_0()
                    .max_h(px(72.0))
                    .overflow_y_scroll()
                    .text_xs()
                    .text_color(rgb(p.urgent_text))
                    .child(sanitize_inline_text(err)),
            );
        }

        box_el = box_el.child(
            div()
                .flex()
                .items_center()
                .gap_1()
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .child(Input::new(&self.composer_input).xsmall()),
                )
                .child(
                    Button::new("btn-send-mail")
                        .accessibility_id("btn-send-mail")
                        .accessibility_label("Send Operator Mail")
                        .primary()
                        .small()
                        .compact()
                        .disabled(!can_send || !connected)
                        .label(if self.state.composer_sending {
                            "Sending…"
                        } else {
                            "Send"
                        })
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.submit_composer(window, cx);
                        })),
                ),
        );

        box_el
    }

    #[allow(clippy::too_many_lines)]
    fn render_stream_and_inspector(
        &self,
        p: ThemePalette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let filtered = self.state.filtered_events();
        let has_filters = self.state.stream_filter != StreamFilter::All
            || !self.state.stream_search.trim().is_empty();

        let mut pane = div()
            .id("stream-pane")
            .flex_1()
            .min_h_0()
            .flex()
            .flex_col()
            .overflow_hidden();

        // Filter chips + search input.
        let mut chip_row = div()
            .px_1p5()
            .pt_1()
            .pb_0p5()
            .flex()
            .flex_wrap()
            .items_center()
            .gap_0p5();
        for f in StreamFilter::ALL {
            let mut chip_btn = Button::new(SharedString::from(format!("btn-filter-{}", f.label())))
                .accessibility_id(SharedString::from(format!("filter-{}", f.label())))
                .xsmall()
                .compact()
                .label(f.label())
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.state.stream_filter = f;
                    cx.notify();
                }));
            chip_btn = if self.state.stream_filter == f {
                chip_btn.primary()
            } else {
                chip_btn.outline()
            };
            chip_row = chip_row.child(chip_btn);
        }
        pane = pane.child(chip_row).child(
            div()
                .px_1p5()
                .pb_1()
                .child(Input::new(&self.search_input).xsmall()),
        );

        // Detail Inspector Drawer (if open) — tracked by ID, `Esc` restores filter & scroll!
        if let Some(ref detail) = self.state.inspected {
            pane = pane.child(Self::render_inspector_drawer(detail, p, cx));
        }

        if filtered.is_empty() {
            return pane.child(
                div()
                    .id("stream-empty-state")
                    .m_2()
                    .p_3()
                    .rounded_md()
                    .bg(rgb(p.surface))
                    .border_1()
                    .border_color(rgb(p.border))
                    .flex()
                    .flex_col()
                    .gap_1p5()
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(p.muted))
                            .child(if has_filters {
                                "No matching events for current filters."
                            } else {
                                "No events recorded yet."
                            }),
                    )
                    .when(has_filters, |el| {
                        el.child(
                            Button::new("btn-clear-stream-filters")
                                .accessibility_id("btn-clear-stream-filters")
                                .outline()
                                .compact()
                                .label("Clear filters")
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.state.stream_filter = StreamFilter::All;
                                    this.state.stream_search.clear();
                                    this.search_input
                                        .update(cx, |inp, cx| inp.set_value("", window, cx));
                                    cx.notify();
                                })),
                        )
                    }),
            );
        }

        let mut list = div()
            .id("stream-scroll")
            .flex_1()
            .overflow_y_scroll()
            .px_2()
            .pb_2()
            .flex()
            .flex_col()
            .gap_1();

        for ev in filtered.into_iter().take(120) {
            let short_id_opt = ev
                .payload
                .get("short_id")
                .and_then(|v| v.as_str())
                .map(ToString::to_string);
            let sender = ev
                .payload
                .get("sender")
                .or_else(|| ev.payload.get("sender_name"))
                .and_then(|v| v.as_str())
                .unwrap_or("broker");
            let preview = ev
                .payload
                .get("body_preview")
                .or_else(|| ev.payload.get("preview"))
                .or_else(|| ev.payload.get("name"))
                .and_then(|v| v.as_str())
                .unwrap_or("");

            let kind_color = match ev.event_kind.as_str() {
                "alert_sent" | "delivery_unknown" => p.urgent_text,
                "obligation_owed" | "confirmation_created" => p.attention_text,
                "message_replied" | "operator_reply_received" => p.reply_text,
                _ => p.accent_text,
            };

            let inspect_sid = short_id_opt.clone();
            list =
                list.child(
                    div()
                        .id(SharedString::from(format!("stream-ev-{}", ev.seq)))
                        .px_2()
                        .py_1()
                        .rounded_sm()
                        .bg(rgb(p.surface))
                        .border_1()
                        .border_color(rgb(p.border))
                        .flex()
                        .items_start()
                        .justify_between()
                        .gap_2()
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .flex_1()
                                .min_w_0()
                                .gap_0p5()
                                .child(
                                    div()
                                        .flex()
                                        .flex_wrap()
                                        .items_center()
                                        .gap_1p5()
                                        .child(
                                            div()
                                                .text_xs()
                                                .text_color(rgb(p.muted))
                                                .child(format!("#{}", ev.seq)),
                                        )
                                        .child(
                                            div()
                                                .text_xs()
                                                .font_weight(gpui_kit::FontWeight::MEDIUM)
                                                .text_color(rgb(kind_color))
                                                .child(ev.event_kind.clone()),
                                        )
                                        .child(
                                            div()
                                                .text_xs()
                                                .text_color(rgb(p.text))
                                                .child(sanitize_inline_text(sender)),
                                        )
                                        .when_some(short_id_opt, |el, sid| {
                                            el.child(
                                                div()
                                                    .text_xs()
                                                    .text_color(rgb(p.reply_text))
                                                    .child(format!("#{sid}")),
                                            )
                                        }),
                                )
                                .when(!preview.is_empty(), |el| {
                                    el.child(
                                        div()
                                            .w_full()
                                            .min_w_0()
                                            .text_xs()
                                            .text_color(rgb(p.muted))
                                            .child(sanitize_inline_text(preview)),
                                    )
                                }),
                        )
                        .when_some(inspect_sid, |el, sid| {
                            el.child(
                                div().flex_shrink_0().child(
                                    Button::new(SharedString::from(format!(
                                        "btn-inspect-ev-{}",
                                        ev.seq
                                    )))
                                    .accessibility_label(SharedString::from(format!(
                                        "Inspect message #{sid}"
                                    )))
                                    .ghost()
                                    .xsmall()
                                    .compact()
                                    .label("Show")
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.inspect_message(&sid, cx);
                                    })),
                                ),
                            )
                        }),
                );
        }

        pane = pane.child(list);
        pane
    }

    #[allow(clippy::too_many_lines)]
    fn render_inspector_drawer(
        detail: &InspectedDetail,
        p: ThemePalette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        match detail {
            InspectedDetail::Message {
                short_id,
                loaded,
                error,
            } => {
                let bare_id = short_id.clone();
                let mut box_el = div()
                    .id("inspector-drawer")
                    .mx_2()
                    .mb_1p5()
                    .p_2p5()
                    .rounded_md()
                    .bg(rgb(p.surface_elevated))
                    .border_1()
                    .border_color(rgb(p.accent))
                    .flex()
                    .flex_col()
                    .gap_1p5()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(gpui_kit::FontWeight::SEMIBOLD)
                                    .text_color(rgb(p.text))
                                    .child(format!("Message #{short_id}")),
                            )
                            .child(
                                div()
                                    .flex()
                                    .gap_1()
                                    .child(
                                        Button::new("btn-inspector-copy-id")
                                            .accessibility_id("btn-inspector-copy-id")
                                            .outline()
                                            .compact()
                                            .label("Copy ID")
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                // Always copy BARE short ID per ADR-0003!
                                                copy_to_clipboard(&bare_id);
                                                this.state.notice = Some(ActionNotice {
                                                    level: NoticeLevel::Info,
                                                    message: format!("Copied bare ID `{bare_id}`."),
                                                    copyable_cmd: None,
                                                });
                                                cx.notify();
                                            })),
                                    )
                                    .child(
                                        Button::new("btn-inspector-close")
                                            .accessibility_id("btn-inspector-close")
                                            .ghost()
                                            .compact()
                                            .label("Esc")
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.state.inspected = None;
                                                cx.notify();
                                            })),
                                    ),
                            ),
                    );

                if let Some(err) = error {
                    box_el = box_el.child(
                        div()
                            .text_xs()
                            .text_color(rgb(p.urgent_text))
                            .child(sanitize_inline_text(err)),
                    );
                } else if let Some(shown) = loaded {
                    let reply_sid = shown.short_id.clone();
                    let reply_sender = shown.sender_name.clone();
                    box_el = box_el
                        .child(div().text_xs().text_color(rgb(p.muted)).child(format!(
                            "From {} · type {}",
                            shown.sender_name,
                            shown.msg_type.as_u8()
                        )))
                        .child(
                            div()
                                .id(SharedString::from(format!(
                                    "inspector-msg-body-{}",
                                    shown.short_id
                                )))
                                .w_full()
                                .min_w_0()
                                .max_h(px(180.0))
                                .overflow_y_scroll()
                                .p_2()
                                .rounded_sm()
                                .bg(rgb(p.bg))
                                .text_xs()
                                .text_color(rgb(p.text))
                                .child(shown.body.as_deref().map_or_else(
                                    || "[body purged]".to_string(),
                                    sanitize_inline_text,
                                )),
                        );
                    if !shown.deliveries.is_empty() {
                        let mut dlv_box = div()
                            .id(SharedString::from(format!(
                                "inspector-msg-deliveries-{}",
                                shown.short_id
                            )))
                            .w_full()
                            .min_w_0()
                            .max_h(px(96.0))
                            .overflow_y_scroll()
                            .flex()
                            .flex_col()
                            .gap_0p5();
                        for d in &shown.deliveries {
                            dlv_box = dlv_box.child(
                                div().text_xs().text_color(rgb(p.muted)).child(format!(
                                    "→ @{}: {:?} (paused={}, dnd={})",
                                    d.recipient_name, d.status, d.holds.paused, d.holds.dnd
                                )),
                            );
                        }
                        box_el = box_el.child(dlv_box);
                    }
                    box_el = box_el.child(
                        div().flex().gap_1p5().child(
                            Button::new("btn-inspector-reply")
                                .primary()
                                .compact()
                                .label("Reply")
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    this.prime_reply_with_preview(
                                        reply_sid.clone(),
                                        reply_sender.clone(),
                                        window,
                                        cx,
                                    );
                                })),
                        ),
                    );
                } else {
                    box_el = box_el.child(
                        div()
                            .text_xs()
                            .text_color(rgb(p.muted))
                            .child("Loading full message…"),
                    );
                }
                box_el
            }
            InspectedDetail::Alert(a) => div()
                .id("inspector-drawer")
                .mx_2()
                .mb_1p5()
                .p_2p5()
                .rounded_md()
                .bg(rgb(p.surface_elevated))
                .border_1()
                .border_color(rgb(p.urgent))
                .flex()
                .items_start()
                .justify_between()
                .gap_2()
                .child(
                    div()
                        .id(SharedString::from(format!(
                            "inspector-alert-body-{}",
                            a.alert_id
                        )))
                        .flex_1()
                        .min_w_0()
                        .max_h(px(140.0))
                        .overflow_y_scroll()
                        .text_xs()
                        .text_color(rgb(p.text))
                        .child(format!(
                            "Alert {} ({}) from @{}: {}",
                            a.alert_id,
                            a.urgency,
                            sanitize_inline_text(&a.sender_name),
                            sanitize_inline_text(&a.message)
                        )),
                )
                .child(
                    div().flex_shrink_0().child(
                        Button::new("btn-close-inspector-alert")
                            .accessibility_label("Close alert inspector")
                            .ghost()
                            .xsmall()
                            .compact()
                            .label("×")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.state.inspected = None;
                                cx.notify();
                            })),
                    ),
                ),
            InspectedDetail::OperatorReply(r) => {
                let reply_sid = r.short_id.clone();
                let reply_sender = r.sender_name.clone();
                div()
                    .id("inspector-drawer")
                    .mx_2()
                    .mb_1p5()
                    .p_2p5()
                    .rounded_md()
                    .bg(rgb(p.surface_elevated))
                    .border_1()
                    .border_color(rgb(p.reply))
                    .flex()
                    .flex_col()
                    .gap_1p5()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap_2()
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .text_xs()
                                    .font_weight(gpui_kit::FontWeight::SEMIBOLD)
                                    .text_color(rgb(p.reply_text))
                                    .child(format!(
                                        "Reply #{} from @{}",
                                        sanitize_inline_text(&r.short_id),
                                        sanitize_inline_text(&r.sender_name)
                                    )),
                            )
                            .child(
                                div().flex_shrink_0().child(
                                    Button::new("btn-close-inspector-reply")
                                        .accessibility_label("Close reply inspector")
                                        .ghost()
                                        .xsmall()
                                        .compact()
                                        .label("×")
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.state.inspected = None;
                                            cx.notify();
                                        })),
                                ),
                            ),
                    )
                    .child(
                        div()
                            .id(SharedString::from(format!(
                                "inspector-reply-body-{}",
                                r.short_id
                            )))
                            .w_full()
                            .min_w_0()
                            .max_h(px(120.0))
                            .overflow_y_scroll()
                            .p_2()
                            .rounded_sm()
                            .bg(rgb(p.bg))
                            .text_xs()
                            .text_color(rgb(p.text))
                            .child(sanitize_inline_text(&r.body_preview)),
                    )
                    .child(
                        div().flex().gap_1p5().child(
                            Button::new("btn-inspector-reply-op")
                                .accessibility_label("Reply to operator reply")
                                .primary()
                                .compact()
                                .label("Reply")
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    this.prime_reply_with_preview(
                                        reply_sid.clone(),
                                        reply_sender.clone(),
                                        window,
                                        cx,
                                    );
                                })),
                        ),
                    )
            }
        }
    }

    #[inline(never)]
    #[allow(clippy::too_many_lines)]
    fn render_confirmation_modal(
        &self,
        win_h: f32,
        p: ThemePalette,
        cx: &mut Context<Self>,
    ) -> Option<gpui_kit::AnyElement> {
        let detail = self.state.active_confirmation_detail.as_ref()?;
        let cid_app = detail.confirmation_id.clone();
        let bind_app = detail.binding_sha256.clone();
        let cid_deny = detail.confirmation_id.clone();
        let bind_deny = detail.binding_sha256.clone();
        let cid_rev = detail.confirmation_id.clone();

        let pretty_payload = detail.display_json.as_ref().map_or_else(
            || "[missing structured payload — inline approval refused]".to_string(),
            |v| escape_visible_controls(&serde_json::to_string_pretty(v).unwrap_or_default()),
        );
        let now = now_ms();
        let modal_disarmed = self.state.is_modal_disarmed(now);
        let modal_expired = self.state.is_modal_expired(wall_epoch_secs());
        let is_connected = matches!(self.state.connection, ConnectionState::Connected);
        let modal_obsolete =
            self.state.modal_obsolete || detail.status == "obsolete" || modal_expired;
        // Fail closed if `complete` is missing OR false (`R2-Low9`).
        let payload_complete = detail
            .display_json
            .as_ref()
            .is_some_and(|v| v.get("complete").and_then(serde_json::Value::as_bool) == Some(true));
        let can_approve = detail.status == "pending"
            && is_connected
            && !modal_obsolete
            && !modal_disarmed
            && detail.initiator_surface != "companion"
            && payload_complete;
        let can_deny =
            detail.status == "pending" && is_connected && !modal_obsolete && !modal_disarmed;
        let can_revoke =
            detail.status == "confirmed" && is_connected && !modal_obsolete && !modal_disarmed;

        Some(
            div()
                // Astra M1: pin security confirmation controls & summary to guaranteed-legible
                // System UI regardless of any decorative or symbol UI font configured by the user.
                .font_family(SharedString::from(crate::config::SYSTEM_UI_FONT_FAMILY))
                .occlude()
                .absolute()
                .inset_0()
                .bg(ThemePalette::hsla(p.bg, 0.88))
                .flex()
                .items_center()
                .justify_center()
                .p_4()
                .child(
                    div()
                        .w_full()
                        .max_w(px(520.0))
                        .max_h(px((win_h - 16.0).max(200.0)))
                        .overflow_hidden()
                        .p_4()
                        .rounded_lg()
                        .bg(rgb(p.surface))
                        .border_1()
                        .border_color(rgb(p.attention))
                        .flex()
                        .flex_col()
                        .gap_2p5()
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .justify_between()
                                .child(
                                    div()
                                        .min_w_0()
                                        .flex_1()
                                        .overflow_hidden()
                                        .text_size(px(14.0))
                                        .font_weight(gpui_kit::FontWeight::SEMIBOLD)
                                        .text_color(rgb(p.attention_text))
                                        .child(format!(
                                            "Confirm {} ({})",
                                            detail.action_kind, detail.confirmation_id
                                        )),
                                )
                                .child(
                                    div().flex_shrink_0().child(
                                        Button::new("btn-close-cfm-modal")
                                            .accessibility_id("btn-close-cfm-modal")
                                            .ghost()
                                            .compact()
                                            .label("Close")
                                            .on_click(cx.listener(|this, _, window, cx| {
                                                this.close_confirmation_modal(window, cx);
                                            })),
                                    ),
                                ),
                        )
                        .child(
                            div()
                                .text_size(px(12.0))
                                .text_color(rgb(p.muted))
                                .child(format!(
                                    "Status: {} · Initiator: {} · Binding: {}..",
                                    detail.status,
                                    detail.initiator_surface,
                                    &detail.binding_sha256[..detail.binding_sha256.len().min(16)]
                                )),
                        )
                        .child(
                            div()
                                .text_size(px(13.0))
                                .text_color(rgb(p.text))
                                .child(escape_visible_controls(&detail.display_summary)),
                        )
                        .child(
                            div()
                                .id(SharedString::from(format!(
                                    "cfm-payload-scroll-{}",
                                    detail.confirmation_id
                                )))
                                .max_h(px(220.0))
                                .overflow_y_scroll()
                                .p_2()
                                .rounded_sm()
                                .bg(rgb(p.bg))
                                .border_1()
                                .border_color(rgb(p.border))
                                .font_family(
                                    gpui_kit::component::Theme::global(cx)
                                        .mono_font_family
                                        .clone(),
                                )
                                .text_size(px(12.0))
                                .text_color(rgb(p.text))
                                .child(pretty_payload),
                        )
                        .when(modal_obsolete, |el| {
                            el.child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(p.urgent_text))
                                    .child("Confirmation expired or resolved — actions disabled."),
                            )
                        })
                        .when(!modal_obsolete && modal_disarmed, |el| {
                            el.child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(p.muted))
                                    .child("Anti-misclick safety pause (400ms)…"),
                            )
                        })
                        .when_some(self.state.confirmation_detail_error.clone(), |el, err| {
                            el.child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(p.urgent_text))
                                    .child(sanitize_inline_text(&err)),
                            )
                        })
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap_2()
                                .when(detail.status == "pending" || modal_obsolete, |el| {
                                    el.child(
                                        Button::new("btn-modal-approve")
                                            .accessibility_id("btn-modal-approve")
                                            .primary()
                                            .disabled(!can_approve)
                                            .label("Approve")
                                            .on_click(cx.listener(move |this, _, window, cx| {
                                                this.submit_confirmation_decision(
                                                    cid_app.clone(),
                                                    bind_app.clone(),
                                                    ConfirmationDecisionKind::Approve,
                                                    window,
                                                    cx,
                                                );
                                            })),
                                    )
                                    .child(
                                        Button::new("btn-modal-deny")
                                            .accessibility_id("btn-modal-deny")
                                            .danger()
                                            .disabled(!can_deny)
                                            .label("Deny")
                                            .on_click(cx.listener(move |this, _, window, cx| {
                                                this.submit_confirmation_decision(
                                                    cid_deny.clone(),
                                                    bind_deny.clone(),
                                                    ConfirmationDecisionKind::Deny,
                                                    window,
                                                    cx,
                                                );
                                            })),
                                    )
                                })
                                .when(!modal_obsolete && detail.status == "confirmed", |el| {
                                    el.child(
                                        div()
                                            .text_xs()
                                            .text_color(rgb(p.accent_text))
                                            .child("Approved — waiting for initiator"),
                                    )
                                    .child(
                                        Button::new("btn-modal-revoke")
                                            .accessibility_id("btn-modal-revoke")
                                            .danger()
                                            .disabled(!can_revoke)
                                            .label("Revoke Grant")
                                            .on_click(cx.listener(move |this, _, window, cx| {
                                                this.revoke_confirmation(
                                                    cid_rev.clone(),
                                                    window,
                                                    cx,
                                                );
                                            })),
                                    )
                                }),
                        ),
                )
                .focus_trap("confirmation-detail-modal", &self.confirmation_focus_handle)
                .into_any_element(),
        )
    }

    #[inline(never)]
    fn render_settings_font_section(
        &self,
        p: ThemePalette,
        cx: &mut Context<Self>,
    ) -> gpui_kit::AnyElement {
        const MAX_SHOWN_FONTS: usize = 60;
        let (_, font_missing_fallback) = self.active_ui_font();
        let active_font_label = self.state.ui_font_family.as_deref().unwrap_or("System UI");
        let installed_fonts: &[String] = self.available_fonts.as_deref().unwrap_or(&[]);
        let curated_fonts = curated_installed_ui_fonts(installed_fonts);
        let mut font_presets = div().flex().flex_wrap().items_center().gap_1();
        {
            let sys_active = self.state.ui_font_family.is_none();
            let mut sb = Button::new("btn-font-system")
                .accessibility_id("btn-font-system")
                .xsmall()
                .compact()
                .label("System")
                .on_click(cx.listener(|this, _, _, cx| {
                    this.set_ui_font_family(None, cx);
                }));
            sb = if sys_active {
                sb.primary()
            } else {
                sb.outline()
            };
            font_presets = font_presets.child(
                div()
                    .font_family(SharedString::from(crate::config::SYSTEM_UI_FONT_FAMILY))
                    .child(sb),
            );
        }
        for (idx, fam) in curated_fonts.iter().enumerate() {
            let fam_c = fam.clone();
            let active = self.state.ui_font_family.as_deref() == Some(fam.as_str());
            let mut fb = Button::new(SharedString::from(format!("btn-font-preset-{idx}")))
                .accessibility_id(SharedString::from(format!("btn-font-preset-{idx}")))
                .xsmall()
                .compact()
                .label(fam.clone())
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.set_ui_font_family(Some(fam_c.as_str()), cx);
                }));
            fb = if active { fb.primary() } else { fb.outline() };
            font_presets =
                font_presets.child(div().font_family(SharedString::from(fam.clone())).child(fb));
        }
        if let Some(ref selected_fam) = self.state.ui_font_family
            && !font_missing_fallback
            && !curated_fonts.iter().any(|c| c == selected_fam)
        {
            let sel_c = selected_fam.clone();
            font_presets = font_presets.child(
                div().font_family(SharedString::from(sel_c.clone())).child(
                    Button::new("btn-font-active-custom")
                        .accessibility_id("btn-font-active-custom")
                        .primary()
                        .xsmall()
                        .compact()
                        .label(sel_c),
                ),
            );
        }

        let font_browser_open = self.font_browser_open;
        let query_lower = self.font_filter_query.trim().to_ascii_lowercase();
        let filtered_fonts: Vec<&String> = installed_fonts
            .iter()
            .filter(|f| query_lower.is_empty() || f.to_ascii_lowercase().contains(&query_lower))
            .collect();
        let total_filtered_fonts = filtered_fonts.len();
        let mut font_list_rows = div().flex().flex_col().gap_0p5();
        for (idx, fam) in filtered_fonts.iter().take(MAX_SHOWN_FONTS).enumerate() {
            let fam_c = (*fam).clone();
            let active = self.state.ui_font_family.as_deref() == Some(fam.as_str());
            let row_text = if active {
                format!("✓ {fam}")
            } else {
                (*fam).clone()
            };
            let mut row_btn = Button::new(SharedString::from(format!("btn-font-item-{idx}")))
                .accessibility_id(SharedString::from(format!("btn-font-item-{idx}")))
                .accessibility_label((*fam).clone())
                .w_full()
                .xsmall()
                .compact()
                .child(
                    div()
                        .w_full()
                        .min_w_0()
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .text_left()
                        .child(row_text),
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.set_ui_font_family(Some(fam_c.as_str()), cx);
                }));
            row_btn = if active {
                row_btn.primary()
            } else {
                row_btn.ghost()
            };
            font_list_rows = font_list_rows.child(
                div()
                    .w_full()
                    .min_w_0()
                    .overflow_hidden()
                    .font_family(SharedString::from((*fam).clone()))
                    .child(row_btn),
            );
        }
        if total_filtered_fonts == 0 {
            font_list_rows = font_list_rows.child(
                div()
                    .px_1()
                    .py_1()
                    .text_xs()
                    .text_color(rgb(p.muted))
                    .child(if installed_fonts.is_empty() {
                        "No additional system fonts reported by platform."
                    } else {
                        "No installed font matches filter."
                    }),
            );
        } else if total_filtered_fonts > MAX_SHOWN_FONTS {
            font_list_rows = font_list_rows.child(
                div()
                    .px_1()
                    .py_0p5()
                    .text_xs()
                    .text_color(rgb(p.muted))
                    .child(format!(
                        "Showing {MAX_SHOWN_FONTS} of {total_filtered_fonts} fonts — type above to filter"
                    )),
            );
        }

        div()
            .flex()
            .flex_col()
            .gap_1()
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_1()
                    .child(
                        div()
                            .min_w_0()
                            .flex_1()
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_xs()
                            .font_weight(gpui_kit::FontWeight::SEMIBOLD)
                            .text_color(rgb(p.muted))
                            .child(Label::new(format!(
                                "UI FONT · {}",
                                sanitize_inline_text(active_font_label)
                            ))),
                    )
                    .child(
                        div().flex_shrink_0().child(
                            Button::new("btn-toggle-font-browser")
                                .accessibility_id("btn-toggle-font-browser")
                                .outline()
                                .xsmall()
                                .compact()
                                .label(if font_browser_open {
                                    "Hide Fonts ▴".to_string()
                                } else {
                                    format!("All Fonts ({}) ▾", installed_fonts.len())
                                })
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.ensure_fonts_loaded(cx);
                                    this.font_browser_open = !this.font_browser_open;
                                    if this.font_browser_open {
                                        this.font_filter_input.update(cx, |inp, cx| {
                                            inp.focus(window, cx);
                                        });
                                    } else {
                                        window.focus(&this.settings_focus_handle, cx);
                                    }
                                    cx.notify();
                                })),
                        ),
                    ),
            )
            .when(font_missing_fallback, |el| {
                el.child(
                    div()
                        .text_xs()
                        .text_color(rgb(p.attention_text))
                        .child(format!(
                            "Saved font '{}' not installed — using System UI",
                            sanitize_inline_text(active_font_label)
                        )),
                )
            })
            .child(font_presets)
            .when(font_browser_open, |el| {
                el.child(
                    div()
                        .mt_0p5()
                        .p_1p5()
                        .rounded_sm()
                        .bg(rgb(p.bg))
                        .border_1()
                        .border_color(rgb(p.border))
                        .flex()
                        .flex_col()
                        .gap_1()
                        .child(Input::new(&self.font_filter_input).xsmall())
                        .child(
                            div()
                                .id("settings-font-list")
                                .max_h(px(148.0))
                                .overflow_y_scroll()
                                .child(font_list_rows),
                        ),
                )
            })
            .into_any_element()
    }

    #[inline(never)]
    fn render_settings_visual_sections(
        &self,
        p: ThemePalette,
        cx: &mut Context<Self>,
    ) -> gpui_kit::AnyElement {
        let mut theme_grid = div().flex().flex_wrap().gap_1();
        for t in ThemeId::ALL {
            let tp = t.palette();
            let active = t == self.state.theme;
            let mut tb = Button::new(SharedString::from(format!(
                "btn-settings-theme-{}",
                t.label()
            )))
            .xsmall()
            .compact()
            .label(t.label())
            .on_click(cx.listener(move |this, _, _, cx| {
                this.set_theme(t, cx);
            }));
            tb = if active { tb.primary() } else { tb.outline() };
            theme_grid = theme_grid.child(
                div()
                    .flex()
                    .items_center()
                    .gap_1()
                    .child(
                        div()
                            .w(px(8.0))
                            .h(px(8.0))
                            .rounded_full()
                            .bg(rgb(tp.accent))
                            .border_1()
                            .border_color(rgb(tp.border)),
                    )
                    .child(tb),
            );
        }

        let mut fps_row = div().flex().flex_wrap().items_center().gap_1();
        for fps in [120u32, 60u32, 30u32] {
            let active = self.state.canvas_fps == fps;
            let mut fb = Button::new(SharedString::from(format!("btn-fps-{fps}")))
                .accessibility_id(SharedString::from(format!("btn-fps-{fps}")))
                .xsmall()
                .compact()
                .label(if fps == 120 {
                    "120 fps (ProMotion)".to_string()
                } else {
                    format!("{fps} fps")
                })
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.set_canvas_fps(fps, cx);
                }));
            fb = if active { fb.primary() } else { fb.outline() };
            fps_row = fps_row.child(fb);
        }

        let mut rm_row = div().flex().flex_wrap().items_center().gap_1();
        for (id_s, label, val) in [
            ("btn-rm-system", "System", None),
            ("btn-rm-off", "Off", Some(false)),
            ("btn-rm-on", "On", Some(true)),
        ] {
            let active = self.state.reduce_motion_override == val;
            let mut rb = Button::new(id_s)
                .xsmall()
                .compact()
                .label(label)
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.set_reduce_motion_override(val, cx);
                }));
            rb = if active { rb.primary() } else { rb.outline() };
            rm_row = rm_row.child(rb);
        }

        let compact_legend = self.state.compact_canvas_legend;
        let canvas_shown = !self.state.canvas_collapsed;

        div()
            .flex()
            .flex_col()
            .gap_2()
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(
                        div()
                            .text_xs()
                            .font_weight(gpui_kit::FontWeight::SEMIBOLD)
                            .text_color(rgb(p.muted))
                            .child("VISUAL THEME"),
                    )
                    .child(theme_grid),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(
                        div()
                            .text_xs()
                            .font_weight(gpui_kit::FontWeight::SEMIBOLD)
                            .text_color(rgb(p.muted))
                            .child("ANIMATION BURST CADENCE"),
                    )
                    .child(fps_row),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(
                        div()
                            .text_xs()
                            .font_weight(gpui_kit::FontWeight::SEMIBOLD)
                            .text_color(rgb(p.muted))
                            .child("REDUCE MOTION & CANVAS LAYOUT"),
                    )
                    .child(rm_row)
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap_1()
                            .child(
                                Button::new("btn-toggle-compact-legend")
                                    .accessibility_id("btn-toggle-compact-legend")
                                    .outline()
                                    .xsmall()
                                    .compact()
                                    .label(if compact_legend {
                                        "Canvas Labels: Inline"
                                    } else {
                                        "Canvas Labels: Inline + Chip Bar"
                                    })
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.set_compact_canvas_legend(!compact_legend, cx);
                                    })),
                            )
                            .child(
                                Button::new("btn-settings-toggle-canvas")
                                    .outline()
                                    .xsmall()
                                    .compact()
                                    .label(if canvas_shown {
                                        "Graph: Visible"
                                    } else {
                                        "Graph: Hidden"
                                    })
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.state.canvas_collapsed = !this.state.canvas_collapsed;
                                        this.persist_config();
                                        cx.notify();
                                    })),
                            ),
                    ),
            )
            .into_any_element()
    }

    #[inline(never)]
    #[allow(clippy::too_many_lines)]
    fn render_settings_modal(
        &self,
        win_h: f32,
        p: ThemePalette,
        cx: &mut Context<Self>,
    ) -> Option<gpui_kit::AnyElement> {
        if !self.state.settings_open {
            return None;
        }
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let pct = (self.state.ui_scale * 100.0).round() as u32;
        let density_tag = if pct <= 80 {
            "Precision HUD"
        } else if pct <= 95 {
            "Compact"
        } else if pct <= 105 {
            "Standard"
        } else {
            "Large"
        };

        let mut scale_presets = div().flex().flex_wrap().items_center().gap_1();
        for (preset_pct, preset_val) in [
            (70u32, 0.70_f32),
            (78u32, 0.78_f32),
            (90u32, 0.90_f32),
            (100u32, 1.00_f32),
            (115u32, 1.15_f32),
            (125u32, 1.25_f32),
        ] {
            let active = (self.state.ui_scale - preset_val).abs() < 0.02;
            let mut b = Button::new(SharedString::from(format!("btn-scale-preset-{preset_pct}")))
                .accessibility_id(SharedString::from(format!("btn-scale-preset-{preset_pct}")))
                .xsmall()
                .compact()
                .label(format!("{preset_pct}%"))
                .on_click(cx.listener(move |this, _, window, cx| {
                    this.set_ui_scale(preset_val, window, cx);
                }));
            b = if active { b.primary() } else { b.outline() };
            scale_presets = scale_presets.child(b);
        }

        let cur_scale = self.state.ui_scale;
        let scroll_body = div()
            .id("settings-modal-scroll")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .flex()
            .flex_col()
            .gap_2()
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(gpui_kit::FontWeight::SEMIBOLD)
                                    .text_color(rgb(p.muted))
                                    .child(format!("UI SCALE · {pct}% ({density_tag})")),
                            )
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_1()
                                    .child(
                                        Button::new("btn-scale-down")
                                            .accessibility_id("btn-scale-down")
                                            .outline()
                                            .xsmall()
                                            .compact()
                                            .label("−")
                                            .on_click(cx.listener(move |this, _, window, cx| {
                                                this.set_ui_scale(cur_scale - 0.05, window, cx);
                                            })),
                                    )
                                    .child(
                                        Button::new("btn-scale-up")
                                            .accessibility_id("btn-scale-up")
                                            .outline()
                                            .xsmall()
                                            .compact()
                                            .label("+")
                                            .on_click(cx.listener(move |this, _, window, cx| {
                                                this.set_ui_scale(cur_scale + 0.05, window, cx);
                                            })),
                                    ),
                            ),
                    )
                    .child(scale_presets),
            )
            .child(self.render_settings_font_section(p, cx))
            .child(self.render_settings_visual_sections(p, cx))
            .child(self.render_settings_window_behavior_section(p, cx))
            .child(self.render_settings_daemon_section(p, cx));

        Some(
            div()
                // Astra M1: pin Preferences recovery chrome (`System`, `Reset Defaults`, `Done`,
                // filter input) to System UI so a user can NEVER lose legibility of font recovery
                // controls; each font preset and browser item still previews its own typeface!
                .font_family(SharedString::from(crate::config::SYSTEM_UI_FONT_FAMILY))
                .occlude()
                .absolute()
                .inset_0()
                .bg(ThemePalette::hsla(p.bg, 0.84))
                .flex()
                .items_center()
                .justify_center()
                .p_2()
                .child(
                    div()
                        .w_full()
                        .max_w(px(390.0))
                        .max_h(px((win_h - 16.0).max(220.0)))
                        .overflow_hidden()
                        .p_2p5()
                        .rounded_md()
                        .bg(rgb(p.surface))
                        .border_1()
                        .border_color(rgb(p.accent))
                        .flex()
                        .flex_col()
                        .gap_2()
                        .child(
                            div()
                                .flex_shrink_0()
                                .flex()
                                .items_center()
                                .justify_between()
                                .gap_1()
                                .border_b_1()
                                .border_color(rgb(p.border))
                                .pb_1p5()
                                .child(
                                    div()
                                        .min_w_0()
                                        .flex_1()
                                        .overflow_hidden()
                                        .whitespace_nowrap()
                                        .text_sm()
                                        .font_weight(gpui_kit::FontWeight::SEMIBOLD)
                                        .text_color(rgb(p.text))
                                        .child("Preferences (⌘,)"),
                                )
                                .child(
                                    div().flex_shrink_0().child(
                                        Button::new("btn-close-settings")
                                            .accessibility_id("btn-close-settings")
                                            .ghost()
                                            .xsmall()
                                            .compact()
                                            .label("Done")
                                            .on_click(cx.listener(|this, _, window, cx| {
                                                this.close_settings(window, cx);
                                            })),
                                    ),
                                ),
                        )
                        .child(scroll_body)
                        .child(
                            div()
                                .flex_shrink_0()
                                .pt_1p5()
                                .border_t_1()
                                .border_color(rgb(p.border))
                                .flex()
                                .flex_wrap()
                                .items_center()
                                .justify_between()
                                .gap_1()
                                .child(
                                    div()
                                        .min_w_0()
                                        .flex_1()
                                        .text_xs()
                                        .text_color(rgb(
                                            if self.state.config_save_error.is_some() {
                                                p.urgent_text
                                            } else {
                                                p.muted
                                            },
                                        ))
                                        .child(match &self.state.config_save_error {
                                            Some(err) => {
                                                format!(
                                                    "Save failed: {}",
                                                    sanitize_inline_text(err)
                                                )
                                            }
                                            None => "⌘−/⌘=/⌘0 · Saved".to_string(),
                                        }),
                                )
                                .child(
                                    div().flex_shrink_0().child(
                                        Button::new("btn-settings-reset")
                                            .accessibility_id("btn-settings-reset")
                                            .ghost()
                                            .xsmall()
                                            .compact()
                                            .label("Reset Defaults")
                                            .on_click(cx.listener(|this, _, window, cx| {
                                                this.reset_visual_defaults(window, cx);
                                            })),
                                    ),
                                ),
                        ),
                )
                .focus_trap("settings-modal", &self.settings_focus_handle)
                .into_any_element(),
        )
    }

    #[inline(never)]
    fn render_settings_window_behavior_toggles(
        &self,
        cx: &mut Context<Self>,
    ) -> gpui_kit::AnyElement {
        let always_on_top = self.state.always_on_top;
        let surface_with_host = self.state.surface_with_host_app;
        let auto_pair = self.state.auto_pair_on_first_join;
        div()
            .flex()
            .flex_wrap()
            .items_center()
            .gap_1()
            .child(
                Button::new("btn-settings-always-on-top")
                    .accessibility_id("btn-settings-always-on-top")
                    .outline()
                    .xsmall()
                    .compact()
                    .label(if always_on_top {
                        "Always on Top: On"
                    } else {
                        "Always on Top: Off"
                    })
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.emit_dock_action(DockUiCommand::SetAlwaysOnTop(!always_on_top), cx);
                    })),
            )
            .child(
                Button::new("btn-settings-surface-host")
                    .accessibility_id("btn-settings-surface-host")
                    .outline()
                    .xsmall()
                    .compact()
                    .disabled(always_on_top)
                    .label(if surface_with_host {
                        "Surface with Host: On"
                    } else {
                        "Surface with Host: Off"
                    })
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.emit_dock_action(
                            DockUiCommand::SetSurfaceWithHostApp(!surface_with_host),
                            cx,
                        );
                    })),
            )
            .child(
                Button::new("btn-settings-auto-pair")
                    .accessibility_id("btn-settings-auto-pair")
                    .outline()
                    .xsmall()
                    .compact()
                    .label(if auto_pair {
                        "Auto-Attach First Join: On"
                    } else {
                        "Auto-Attach First Join: Off"
                    })
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.emit_dock_action(
                            DockUiCommand::SetAutoPairOnFirstJoin(!auto_pair),
                            cx,
                        );
                    })),
            )
            .into_any_element()
    }

    #[inline(never)]
    fn render_settings_window_behavior_section(
        &self,
        p: ThemePalette,
        cx: &mut Context<Self>,
    ) -> gpui_kit::AnyElement {
        let paired_label = self
            .state
            .paired_host
            .as_ref()
            .map(crate::state::PairedHostApp::display_label);
        div()
            .pt_1p5()
            .border_t_1()
            .border_color(rgb(p.border))
            .flex()
            .flex_col()
            .gap_1()
            .child(
                div()
                    .text_xs()
                    .font_weight(gpui_kit::FontWeight::SEMIBOLD)
                    .text_color(rgb(p.muted))
                    .child("WINDOW & HOST APP BEHAVIOR"),
            )
            .child(self.render_settings_window_behavior_toggles(cx))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_1()
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_xs()
                            .text_color(rgb(p.muted))
                            .child(match paired_label {
                                Some(ref lbl) => {
                                    format!("Paired host: {}", sanitize_inline_text(lbl))
                                }
                                None => "Paired host: None (auto-pairs on first join)".to_string(),
                            }),
                    )
                    .when(paired_label.is_some(), |el| {
                        el.child(
                            div().flex_shrink_0().child(
                                Button::new("btn-settings-unpair-host")
                                    .accessibility_id("btn-settings-unpair-host")
                                    .ghost()
                                    .xsmall()
                                    .compact()
                                    .label("Unpair")
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.emit_dock_action(DockUiCommand::ClearPairedHost, cx);
                                    })),
                            ),
                        )
                    }),
            )
            .into_any_element()
    }

    #[inline(never)]
    fn render_settings_daemon_section(
        &self,
        p: ThemePalette,
        cx: &mut Context<Self>,
    ) -> gpui_kit::AnyElement {
        let connected = matches!(self.state.connection, ConnectionState::Connected);
        let untrusted = matches!(
            self.state.connection,
            ConnectionState::UntrustedOrRevoked { .. }
        );
        let busy = self.state.daemon_lifecycle_busy.as_deref();
        let installed = self.state.daemon_launchd_state.is_installed();
        let launchd_running = self.state.daemon_launchd_state.is_launchd_running();
        let unmanaged_connected = connected && !launchd_running;
        // Astra L1: Only report guardrails mode when live-connected with a snapshot.
        let guardrails_str = if connected {
            self.state.snapshot.as_ref().map_or_else(
                || "unknown (loading)".to_string(),
                |s| format!("{} (terminal-only)", s.guardrails_mode.as_str()),
            )
        } else {
            "unknown (offline)".to_string()
        };
        let status_line = if let Some(b) = busy {
            format!("Status: {b}")
        } else {
            format!(
                "Status: {} · Guardrails: {guardrails_str}",
                self.state.daemon_launchd_state.summary_label(connected)
            )
        };
        let inline_feedback = self
            .state
            .notice
            .as_ref()
            .filter(|n| matches!(n.level, NoticeLevel::Error | NoticeLevel::Warning))
            .map(|n| (n.level, sanitize_inline_text(&n.message)));
        div()
            .pt_1p5()
            .border_t_1()
            .border_color(rgb(p.border))
            .flex()
            .flex_col()
            .gap_1()
            .child(
                div()
                    .text_xs()
                    .font_weight(gpui_kit::FontWeight::SEMIBOLD)
                    .text_color(rgb(p.muted))
                    .child("DAEMON & LIFECYCLE"),
            )
            .child(
                div()
                    .w_full()
                    .min_w_0()
                    .text_xs()
                    .text_color(rgb(p.text))
                    .child(status_line),
            )
            // Astra M6: Surface lifecycle errors/warnings inline while Preferences modal is open.
            .when_some(inline_feedback, |el, (lvl, msg)| {
                let col = match lvl {
                    NoticeLevel::Error => p.urgent_text,
                    NoticeLevel::Warning => p.attention_text,
                    NoticeLevel::Info => p.accent_text,
                };
                el.child(
                    div()
                        .w_full()
                        .min_w_0()
                        .text_xs()
                        .text_color(rgb(col))
                        .child(msg),
                )
            })
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap_1()
                    .child(
                        Button::new("btn-settings-start-daemon")
                            .accessibility_id("btn-settings-start-daemon")
                            .primary()
                            .xsmall()
                            .compact()
                            .disabled(busy.is_some() || untrusted || connected || !installed)
                            .label("Start")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.emit_dock_action(DockUiCommand::StartDaemon, cx);
                            })),
                    )
                    .child(
                        Button::new("btn-settings-restart-daemon")
                            .accessibility_id("btn-settings-restart-daemon")
                            .outline()
                            .xsmall()
                            .compact()
                            .disabled(
                                busy.is_some() || untrusted || !installed || unmanaged_connected,
                            )
                            .label("Restart")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.emit_dock_action(DockUiCommand::RestartDaemon, cx);
                            })),
                    )
                    .child(
                        Button::new("btn-settings-stop-daemon")
                            .accessibility_id("btn-settings-stop-daemon")
                            .danger()
                            .xsmall()
                            .compact()
                            .disabled(busy.is_some() || untrusted || !launchd_running)
                            .label("Stop Daemon")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.emit_dock_action(DockUiCommand::StopDaemon, cx);
                            })),
                    )
                    .child(
                        Button::new("btn-settings-copy-doctor")
                            .accessibility_id("btn-settings-copy-doctor")
                            .outline()
                            .xsmall()
                            .compact()
                            .label("Copy cyrd doctor")
                            .on_click(cx.listener(|this, _, _, cx| {
                                copy_to_clipboard("cyrd doctor");
                                this.state.notice = Some(ActionNotice {
                                    level: NoticeLevel::Info,
                                    message: "Copied `cyrd doctor` to clipboard.".to_string(),
                                    copyable_cmd: None,
                                });
                                cx.notify();
                            })),
                    ),
            )
            .when(untrusted, |el| {
                el.child(
                    div()
                        .text_xs()
                        .text_color(rgb(p.attention_text))
                        .child("Enroll Companion via `callyard companion trust` before controlling daemon lifecycle."),
                )
            })
            .when(
                matches!(
                    self.state.daemon_launchd_state,
                    DaemonLaunchdState::NotInstalled
                ),
                |el| {
                    el.child(
                        div().text_xs().text_color(rgb(p.muted)).child(
                            "Run `callyard install` in a terminal to install the LaunchAgent.",
                        ),
                    )
                },
            )
            .into_any_element()
    }

    #[inline(never)]
    #[allow(clippy::too_many_lines)]
    fn render_dock_modal(
        &self,
        win_h: f32,
        p: ThemePalette,
        cx: &mut Context<Self>,
    ) -> Option<gpui_kit::AnyElement> {
        if !self.state.dock_modal_open {
            return None;
        }
        let trusted = self.state.dock_status.trust.is_trusted();
        let (trust_badge, trust_color) = match &self.state.dock_status.trust {
            AccessibilityTrust::Trusted => ("TRUSTED", p.accent_text),
            AccessibilityTrust::StaleGrant { .. } => ("STALE GRANT", p.urgent_text),
            AccessibilityTrust::Denied => ("PERMISSION NEEDED", p.attention_text),
            AccessibilityTrust::UnsupportedPlatform => ("FLOATING ONLY", p.muted),
        };
        let guidance = self.state.dock_status.trust.guidance_message();
        let max_modal_h = (win_h - 40.0).max(240.0);

        let mut win_list = div()
            .id("dock-win-list")
            .max_h(px(164.0))
            .overflow_y_scroll()
            .flex()
            .flex_col()
            .gap_1();
        if self.state.attachable_windows.is_empty() {
            win_list = win_list.child(div().text_xs().text_color(rgb(p.muted)).child(
                "No visible host windows detected. Click Refresh or open a terminal window.",
            ));
        } else {
            let side = self.state.preferred_dock_side;
            for win in self.state.attachable_windows.iter().take(20) {
                let wid = win.window_id;
                let is_attached = self.state.dock_status.attached_window_id == Some(wid);
                let kind_tag = if win.is_terminal_host { "TERM" } else { "APP" };
                let label = sanitize_inline_text(&win.display_label());
                let mut attach_btn =
                    Button::new(SharedString::from(format!("btn-attach-win-{wid}")))
                        .accessibility_id(SharedString::from(format!("btn-attach-win-{wid}")))
                        .xsmall()
                        .compact()
                        .label(if is_attached {
                            "Attached"
                        } else if win.is_fullscreen {
                            "Full Screen"
                        } else {
                            "Attach"
                        });
                attach_btn = if is_attached {
                    attach_btn.primary()
                } else {
                    attach_btn.outline()
                };
                if !trusted || win.is_fullscreen {
                    attach_btn = attach_btn.disabled(true);
                } else {
                    attach_btn = attach_btn.on_click(cx.listener(move |this, _, window, cx| {
                        this.emit_dock_action(
                            DockUiCommand::Attach {
                                window_id: wid,
                                side,
                                desired_width: None,
                            },
                            cx,
                        );
                        this.close_dock_modal(window, cx);
                    }));
                }

                win_list = win_list.child(
                    div()
                        .w_full()
                        .px_2()
                        .py_1()
                        .rounded_sm()
                        .bg(rgb(p.surface_elevated))
                        .border_1()
                        .border_color(rgb(if is_attached { p.accent } else { p.border }))
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap_1p5()
                        .child(
                            div()
                                .min_w_0()
                                .flex_1()
                                .flex()
                                .items_center()
                                .gap_1()
                                .child(
                                    div()
                                        .px_1()
                                        .rounded_sm()
                                        .bg(rgb(p.surface))
                                        .text_xs()
                                        .text_color(rgb(if win.is_terminal_host {
                                            p.accent_text
                                        } else {
                                            p.muted
                                        }))
                                        .child(kind_tag),
                                )
                                .child(
                                    div()
                                        .min_w_0()
                                        .truncate()
                                        .text_xs()
                                        .text_color(rgb(p.text))
                                        .child(label),
                                ),
                        )
                        .child(attach_btn),
                );
            }
        }

        // Vorssaint-plus saved multi-window layouts list (`M4.5b-04`).
        let mut layouts_list = div().flex().flex_col().gap_1();
        if self.state.saved_layouts.is_empty() {
            layouts_list = layouts_list.child(
                div()
                    .text_xs()
                    .text_color(rgb(p.muted))
                    .child("No saved layouts yet. Arrange windows and save a named layout below."),
            );
        } else {
            let group_names: std::collections::HashMap<&str, &str> = self
                .state
                .snapshot
                .as_ref()
                .map(|s| {
                    s.groups
                        .iter()
                        .map(|g| (g.group_id.as_str(), g.name.as_str()))
                        .collect()
                })
                .unwrap_or_default();
            for lay in &self.state.saved_layouts {
                let lid = lay.id.clone();
                let lid_del = lay.id.clone();
                let hk_str = lay
                    .hotkey
                    .as_deref()
                    .and_then(|h| HotkeySpec::parse(h).ok())
                    .map(|sp| format!(" · {}", sp.mac_display_label()))
                    .unwrap_or_default();
                let grp_str = lay
                    .bound_group_id
                    .as_deref()
                    .and_then(|gid| group_names.get(gid))
                    .map(|gn| format!(" · @{gn}"))
                    .unwrap_or_default();
                let meta = format!("{} win(s){hk_str}{grp_str}", lay.slots.len());

                let mut apply_btn =
                    Button::new(SharedString::from(format!("btn-apply-layout-{}", lay.id)))
                        .accessibility_id(SharedString::from(format!(
                            "btn-apply-layout-{}",
                            lay.id
                        )))
                        .primary()
                        .xsmall()
                        .compact()
                        .label("Apply");
                if trusted {
                    apply_btn = apply_btn.on_click(cx.listener(move |this, _, window, cx| {
                        this.emit_dock_action(
                            DockUiCommand::ApplyLayout {
                                layout_id: lid.clone(),
                            },
                            cx,
                        );
                        this.close_dock_modal(window, cx);
                    }));
                } else {
                    apply_btn = apply_btn.disabled(true);
                }

                layouts_list =
                    layouts_list.child(
                        div()
                            .w_full()
                            .px_2()
                            .py_1()
                            .rounded_sm()
                            .bg(rgb(p.surface_elevated))
                            .border_1()
                            .border_color(rgb(p.border))
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap_1p5()
                            .child(
                                div()
                                    .min_w_0()
                                    .flex_1()
                                    .flex()
                                    .flex_col()
                                    .child(
                                        div()
                                            .text_xs()
                                            .font_weight(gpui_kit::FontWeight::SEMIBOLD)
                                            .text_color(rgb(p.text))
                                            .truncate()
                                            .child(sanitize_inline_text(&lay.name)),
                                    )
                                    .child(div().text_xs().text_color(rgb(p.muted)).child(meta)),
                            )
                            .child(
                                div().flex().items_center().gap_1().child(apply_btn).child(
                                    Button::new(SharedString::from(format!(
                                        "btn-del-layout-{}",
                                        lay.id
                                    )))
                                    .ghost()
                                    .xsmall()
                                    .compact()
                                    .label("✕")
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.emit_dock_action(
                                            DockUiCommand::DeleteLayout {
                                                layout_id: lid_del.clone(),
                                            },
                                            cx,
                                        );
                                    })),
                                ),
                            ),
                    );
            }
        }

        // Optional Callyard group binding selector for new layout.
        let group_options: Vec<(Option<String>, String)> = {
            let mut opts = vec![(None, "No Group".to_string())];
            if let Some(ref snap) = self.state.snapshot {
                for g in &snap.groups {
                    opts.push((Some(g.group_id.clone()), format!("@{}", g.name)));
                }
            }
            opts
        };
        let cur_group_label = group_options
            .iter()
            .find(|(gid, _)| *gid == self.layout_group_draft)
            .map_or_else(|| "No Group".to_string(), |(_, lbl)| lbl.clone());
        let next_group_id = {
            let cur_idx = group_options
                .iter()
                .position(|(gid, _)| *gid == self.layout_group_draft)
                .unwrap_or(0);
            group_options[(cur_idx + 1) % group_options.len()].0.clone()
        };

        // Global toggle hotkey preset pills (`M4.5b-02`, default `⌃⌥Space`, avoiding Stickies `⌘⇧Y`).
        let mut hk_row = div().flex().flex_wrap().gap_1();
        for (raw, label) in [
            (DEFAULT_GLOBAL_HOTKEY, "⌃⌥Space"),
            ("ctrl+opt+c", "⌃⌥C"),
            ("cmd+opt+space", "⌥⌘Space"),
            ("none", "Off"),
        ] {
            let active = self
                .state
                .global_hotkey
                .as_deref()
                .unwrap_or(DEFAULT_GLOBAL_HOTKEY)
                .eq_ignore_ascii_case(raw);
            let mut b = Button::new(SharedString::from(format!("btn-hk-{raw}")))
                .accessibility_id(SharedString::from(format!("btn-hk-{raw}")))
                .xsmall()
                .compact()
                .label(label)
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.emit_dock_action(
                        DockUiCommand::UpdateGlobalHotkey {
                            raw: raw.to_string(),
                        },
                        cx,
                    );
                }));
            b = if active { b.primary() } else { b.outline() };
            hk_row = hk_row.child(b);
        }

        let mut left_btn = Button::new("btn-dock-side-left")
            .accessibility_id("btn-dock-side-left")
            .xsmall()
            .compact()
            .label("◀ Left")
            .on_click(cx.listener(|this, _, _, cx| {
                this.state.preferred_dock_side = DockMode::DockedLeft;
                let mut cfg = CompanionConfig::load();
                cfg.preferred_dock_side = DockMode::DockedLeft;
                let _ = cfg.save();
                cx.notify();
            }));
        left_btn = if self.state.preferred_dock_side == DockMode::DockedLeft {
            left_btn.primary()
        } else {
            left_btn.outline()
        };
        let mut right_btn = Button::new("btn-dock-side-right")
            .accessibility_id("btn-dock-side-right")
            .xsmall()
            .compact()
            .label("Right ▶")
            .on_click(cx.listener(|this, _, _, cx| {
                this.state.preferred_dock_side = DockMode::DockedRight;
                let mut cfg = CompanionConfig::load();
                cfg.preferred_dock_side = DockMode::DockedRight;
                let _ = cfg.save();
                cx.notify();
            }));
        right_btn = if self.state.preferred_dock_side == DockMode::DockedRight {
            right_btn.primary()
        } else {
            right_btn.outline()
        };

        Some(
            div()
                .id("docking-layouts-modal")
                .occlude()
                .absolute()
                .inset_0()
                .font_family(SYSTEM_UI_FONT_FAMILY)
                .bg(ThemePalette::hsla(p.bg, 0.84))
                .flex()
                .items_center()
                .justify_center()
                .p_3()
                .child(
                    div()
                        .w_full()
                        .max_w(px(396.0))
                        .max_h(px(max_modal_h))
                        .p_3()
                        .rounded_lg()
                        .bg(rgb(p.surface))
                        .border_1()
                        .border_color(rgb(p.accent))
                        .flex()
                        .flex_col()
                        .gap_2()
                        .overflow_hidden()
                        .child(
                            div()
                                .flex_shrink_0()
                                .flex()
                                .items_center()
                                .justify_between()
                                .child(
                                    div()
                                        .text_size(px(13.0))
                                        .font_weight(gpui_kit::FontWeight::SEMIBOLD)
                                        .text_color(rgb(p.text))
                                        .child("Magnetic Docking & Layouts"),
                                )
                                .child(
                                    Button::new("btn-close-dock-modal")
                                        .accessibility_id("btn-close-dock-modal")
                                        .ghost()
                                        .xsmall()
                                        .compact()
                                        .label("Esc")
                                        .on_click(cx.listener(|this, _, window, cx| {
                                            this.close_dock_modal(window, cx);
                                        })),
                                ),
                        )
                        .child(
                            div()
                                .id("dock-modal-scroll")
                                .flex_1()
                                .min_h_0()
                                .overflow_y_scroll()
                                .flex()
                                .flex_col()
                                .gap_2p5()
                                // Section 1: Accessibility status & 1-click System Settings jump
                                .child(
                                    div()
                                        .p_2()
                                        .rounded_md()
                                        .bg(rgb(p.surface_elevated))
                                        .border_1()
                                        .border_color(rgb(if trusted {
                                            p.border
                                        } else {
                                            p.attention
                                        }))
                                        .flex()
                                        .flex_col()
                                        .gap_1()
                                        .child(
                                            div()
                                                .flex()
                                                .items_center()
                                                .justify_between()
                                                .gap_2()
                                                .child(
                                                    div()
                                                        .flex_1()
                                                        .min_w_0()
                                                        .text_xs()
                                                        .font_weight(gpui_kit::FontWeight::SEMIBOLD)
                                                        .text_color(rgb(p.text))
                                                        .child("macOS Window Control"),
                                                )
                                                .child(
                                                    div()
                                                        .flex_shrink_0()
                                                        .text_xs()
                                                        .font_weight(gpui_kit::FontWeight::SEMIBOLD)
                                                        .text_color(rgb(trust_color))
                                                        .child(trust_badge),
                                                ),
                                        )
                                        .when_some(guidance, |el, msg| {
                                            el.child(
                                                div()
                                                    .text_xs()
                                                    .text_color(rgb(p.muted))
                                                    .child(msg),
                                            )
                                        })
                                        .child(
                                            div()
                                                .flex()
                                                .flex_wrap()
                                                .gap_1p5()
                                                .when(!trusted, |el| {
                                                    el.child(
                                                        Button::new("btn-open-ax-settings")
                                                            .accessibility_id("btn-open-ax-settings")
                                                            .primary()
                                                            .xsmall()
                                                            .compact()
                                                            .label("Open Accessibility Settings")
                                                            .on_click(cx.listener(
                                                                |this, _, _, cx| {
                                                                    this.emit_dock_action(
                                                                        DockUiCommand::OpenAccessibilitySettings,
                                                                        cx,
                                                                    );
                                                                },
                                                            )),
                                                    )
                                                })
                                                .child(
                                                    Button::new("btn-recheck-ax")
                                                        .accessibility_id("btn-recheck-ax")
                                                        .outline()
                                                        .xsmall()
                                                        .compact()
                                                        .label("Refresh Windows & Trust")
                                                        .on_click(cx.listener(|this, _, _, cx| {
                                                            this.emit_dock_action(
                                                                DockUiCommand::RefreshWindowsAndTrust,
                                                                cx,
                                                            );
                                                        })),
                                                ),
                                        ),
                                )
                                // Section 2: Magnetic Host Attachment
                                .child(
                                    div()
                                        .flex()
                                        .flex_col()
                                        .gap_1()
                                        .child(
                                            div()
                                                .flex()
                                                .items_center()
                                                .justify_between()
                                                .child(
                                                    div()
                                                        .text_xs()
                                                        .font_weight(gpui_kit::FontWeight::SEMIBOLD)
                                                        .text_color(rgb(p.muted))
                                                        .child("MAGNETIC ATTACHMENT"),
                                                )
                                                .child(
                                                    div()
                                                        .flex()
                                                        .gap_1()
                                                        .child(left_btn)
                                                        .child(right_btn),
                                                ),
                                        )
                                        .when(self.state.dock_status.mode.is_docked(), |el| {
                                            let attached_lbl = self
                                                .state
                                                .dock_status
                                                .attached_host_label
                                                .clone()
                                                .unwrap_or_else(|| "Host window".to_string());
                                            el.child(
                                                div()
                                                    .p_1p5()
                                                    .rounded_sm()
                                                    .bg(ThemePalette::hsla(p.accent, 0.12))
                                                    .border_1()
                                                    .border_color(rgb(p.accent))
                                                    .flex()
                                                    .flex_wrap()
                                                    .items_center()
                                                    .justify_between()
                                                    .gap_1()
                                                    .child(
                                                        div()
                                                            .text_xs()
                                                            .text_color(rgb(p.text))
                                                            .child(format!(
                                                                "{}: {}",
                                                                self.state.dock_status.mode.label(),
                                                                sanitize_inline_text(&attached_lbl)
                                                            )),
                                                    )
                                                    .child(
                                                        div()
                                                            .flex()
                                                            .gap_1()
                                                            .child(
                                                                Button::new("btn-modal-sliver")
                                                                    .outline()
                                                                    .xsmall()
                                                                    .compact()
                                                                    .label("Sliver")
                                                                    .on_click(cx.listener(
                                                                        |this, _, window, cx| {
                                                                            this.close_dock_modal(
                                                                                window, cx,
                                                                            );
                                                                            this.emit_dock_action(
                                                                                DockUiCommand::ToggleCollapseToSliver,
                                                                                cx,
                                                                            );
                                                                        },
                                                                    )),
                                                            )
                                                            .child(
                                                                Button::new("btn-modal-detach")
                                                                    .accessibility_id(
                                                                        "btn-modal-detach",
                                                                    )
                                                                    .outline()
                                                                    .xsmall()
                                                                    .compact()
                                                                    .label("Detach")
                                                                    .on_click(cx.listener(
                                                                        |this, _, _, cx| {
                                                                            this.emit_dock_action(
                                                                                DockUiCommand::Detach {
                                                                                    restore_frame: true,
                                                                                },
                                                                                cx,
                                                                            );
                                                                        },
                                                                    )),
                                                            ),
                                                    ),
                                            )
                                        })
                                        .child(win_list),
                                )
                                // Section 3: Vorssaint-Plus Named Multi-Window Layouts
                                .child(
                                    div()
                                        .flex()
                                        .flex_col()
                                        .gap_1()
                                        .child(
                                            div()
                                                .text_xs()
                                                .font_weight(gpui_kit::FontWeight::SEMIBOLD)
                                                .text_color(rgb(p.muted))
                                                .child("VORSSAINT-PLUS NAMED LAYOUTS"),
                                        )
                                        .child(layouts_list)
                                        .child(
                                            div()
                                                .pt_1()
                                                .flex()
                                                .flex_col()
                                                .gap_1()
                                                .child(Input::new(&self.layout_name_input).xsmall())
                                                .child(
                                                    div()
                                                        .flex()
                                                        .items_center()
                                                        .gap_1()
                                                        .child(
                                                            div()
                                                                .flex_1()
                                                                .min_w_0()
                                                                .child(
                                                                    Input::new(
                                                                        &self.layout_hotkey_input,
                                                                    )
                                                                    .xsmall(),
                                                                ),
                                                        )
                                                        .child(
                                                            Button::new("btn-layout-group-cycle")
                                                                .outline()
                                                                .xsmall()
                                                                .compact()
                                                                .label(cur_group_label)
                                                                .on_click(cx.listener(
                                                                    move |this, _, _, cx| {
                                                                        this.layout_group_draft
                                                                            .clone_from(&next_group_id);
                                                                        cx.notify();
                                                                    },
                                                                )),
                                                        ),
                                                )
                                                .child(
                                                    Button::new("btn-save-layout")
                                                        .accessibility_id("btn-save-layout")
                                                        .primary()
                                                        .xsmall()
                                                        .compact()
                                                        .label("Save Current Window Layout")
                                                        .on_click(cx.listener(
                                                            |this, _, window, cx| {
                                                                let name = this
                                                                    .layout_name_draft
                                                                    .trim()
                                                                    .to_string();
                                                                if name.is_empty() {
                                                                    this.state.notice =
                                                                        Some(ActionNotice {
                                                                            level: NoticeLevel::Warning,
                                                                            message: "Enter a layout name first.".to_string(),
                                                                            copyable_cmd: None,
                                                                        });
                                                                    cx.notify();
                                                                    return;
                                                                }
                                                                let hk = {
                                                                    let raw = this
                                                                        .layout_hotkey_draft
                                                                        .trim();
                                                                    if raw.is_empty() {
                                                                        None
                                                                    } else {
                                                                        Some(raw.to_string())
                                                                    }
                                                                };
                                                                let grp =
                                                                    this.layout_group_draft.clone();
                                                                this.emit_dock_action(
                                                                    DockUiCommand::SaveCurrentLayout {
                                                                        name,
                                                                        hotkey: hk,
                                                                        bound_group_id: grp,
                                                                    },
                                                                    cx,
                                                                );
                                                                this.layout_name_draft.clear();
                                                                this.layout_hotkey_draft.clear();
                                                                this.layout_name_input.update(
                                                                    cx,
                                                                    |inp, cx| {
                                                                        inp.set_value("", window, cx);
                                                                    },
                                                                );
                                                                this.layout_hotkey_input.update(
                                                                    cx,
                                                                    |inp, cx| {
                                                                        inp.set_value("", window, cx);
                                                                    },
                                                                );
                                                                cx.notify();
                                                            },
                                                        )),
                                                ),
                                        ),
                                )
                                // Section 4: Global Toggle Hotkey
                                .child(
                                    div()
                                        .flex()
                                        .flex_col()
                                        .gap_1()
                                        .child(
                                            div()
                                                .text_xs()
                                                .font_weight(gpui_kit::FontWeight::SEMIBOLD)
                                                .text_color(rgb(p.muted))
                                                .child(format!(
                                                    "GLOBAL TOGGLE HOTKEY · {}",
                                                    self.state
                                                        .global_hotkey_label
                                                        .as_deref()
                                                        .unwrap_or("Off")
                                                )),
                                        )
                                        .child(hk_row)
                                        .when(!self.state.hotkey_errors.is_empty(), |el| {
                                            el.child(
                                                div()
                                                    .text_xs()
                                                    .text_color(rgb(p.urgent_text))
                                                    .child(self.state.hotkey_errors.join("; ")),
                                            )
                                        }),
                                ),
                        ),
                )
                .focus_trap("docking-layouts-modal", &self.dock_focus_handle)
                .into_any_element(),
        )
    }

    #[inline(never)]
    #[allow(clippy::too_many_lines)]
    fn render_palette_overlay(
        &self,
        p: ThemePalette,
        cx: &mut Context<Self>,
    ) -> Option<gpui_kit::AnyElement> {
        if !self.state.palette_open {
            return None;
        }
        let paused = self.state.snapshot.as_ref().is_some_and(|s| s.paused);
        let muted = self.state.snapshot.as_ref().is_some_and(|s| s.alerts_muted);
        let connected = matches!(self.state.connection, ConnectionState::Connected);
        let untrusted = matches!(
            self.state.connection,
            ConnectionState::UntrustedOrRevoked { .. }
        );
        let busy = self.state.daemon_lifecycle_busy.is_some();
        let installed = self.state.daemon_launchd_state.is_installed();
        let launchd_running = self.state.daemon_launchd_state.is_launchd_running();
        let unmanaged_connected = connected && !launchd_running;

        let mut list = div()
            .id("palette-action-list")
            .max_h(px(360.0))
            .overflow_y_scroll()
            .flex()
            .flex_col()
            .gap_0p5();
        list = list
            .child(
                Button::new("pal-open-docking")
                    .ghost()
                    .small()
                    .label("Magnetic Docking & Layouts…")
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.open_dock_modal(window, cx);
                    })),
            )
            .child(
                Button::new("pal-toggle-sliver")
                    .ghost()
                    .small()
                    .label("Toggle 14px Edge Sliver")
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.close_palette(window, cx);
                        this.emit_dock_action(DockUiCommand::ToggleCollapseToSliver, cx);
                    })),
            )
            .when(self.state.dock_status.mode.is_docked(), |el| {
                el.child(
                    Button::new("pal-detach-dock")
                        .ghost()
                        .small()
                        .label("Detach Docked Sidebar (Restore Host)")
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.close_palette(window, cx);
                            this.emit_dock_action(
                                DockUiCommand::Detach {
                                    restore_frame: true,
                                },
                                cx,
                            );
                        })),
                )
            })
            .child(
                Button::new("pal-open-settings")
                    .ghost()
                    .small()
                    .label("Preferences… (Scale, Font, Theme, 120fps)  ⌘,")
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.open_settings(window, cx);
                    })),
            )
            .child(
                Button::new("pal-toggle-pause")
                    .ghost()
                    .small()
                    .label(if paused {
                        "Resume Yard Delivery"
                    } else {
                        "Pause Yard Delivery"
                    })
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.close_palette(window, cx);
                        this.toggle_pause(cx);
                    })),
            )
            .child(
                Button::new("pal-toggle-mute")
                    .ghost()
                    .small()
                    .label(if muted {
                        "Unmute Human Alerts"
                    } else {
                        "Mute Human Alerts"
                    })
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.close_palette(window, cx);
                        this.toggle_mute(cx);
                    })),
            )
            .child(
                Button::new("pal-resync")
                    .ghost()
                    .small()
                    .label("Resync WatchSnapshot")
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.close_palette(window, cx);
                        this.request_gap_resync();
                    })),
            )
            .when(!connected && !untrusted && installed, |el| {
                el.child(
                    Button::new("pal-start-daemon")
                        .accessibility_id("pal-start-daemon")
                        .ghost()
                        .small()
                        .disabled(busy)
                        .label("Start Callyard Daemon")
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.close_palette(window, cx);
                            this.emit_dock_action(DockUiCommand::StartDaemon, cx);
                        })),
                )
            })
            .when(!untrusted && installed && !unmanaged_connected, |el| {
                el.child(
                    Button::new("pal-restart-daemon")
                        .accessibility_id("pal-restart-daemon")
                        .ghost()
                        .small()
                        .disabled(busy)
                        .label("Restart Callyard Daemon")
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.close_palette(window, cx);
                            this.emit_dock_action(DockUiCommand::RestartDaemon, cx);
                        })),
                )
            })
            .when(!untrusted && launchd_running, |el| {
                el.child(
                    Button::new("pal-stop-daemon")
                        .accessibility_id("pal-stop-daemon")
                        .ghost()
                        .small()
                        .disabled(busy)
                        .label("Stop Callyard Daemon")
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.close_palette(window, cx);
                            this.emit_dock_action(DockUiCommand::StopDaemon, cx);
                        })),
                )
            })
            .child(
                Button::new("pal-copy-doctor")
                    .ghost()
                    .small()
                    .label("Copy Diagnostics Command (cyrd doctor)")
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.close_palette(window, cx);
                        copy_to_clipboard("cyrd doctor");
                        this.state.notice = Some(ActionNotice {
                            level: NoticeLevel::Info,
                            message: "Copied `cyrd doctor` to clipboard.".to_string(),
                            copyable_cmd: None,
                        });
                        cx.notify();
                    })),
            )
            .child(
                Button::new("pal-quit-companion")
                    .ghost()
                    .small()
                    .label("Quit Companion (Daemon keeps running)")
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.close_palette(window, cx);
                        this.emit_dock_action(DockUiCommand::QuitCompanion, cx);
                    })),
            )
            .when(!untrusted && launchd_running, |el| {
                el.child(
                    Button::new("pal-quit-and-stop")
                        .accessibility_id("pal-quit-and-stop")
                        .ghost()
                        .small()
                        .disabled(busy)
                        .label("Quit Companion & Stop Daemon")
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.close_palette(window, cx);
                            this.emit_dock_action(DockUiCommand::QuitAndStopDaemon, cx);
                        })),
                )
            });
        for t in ThemeId::ALL {
            list = list.child(
                Button::new(SharedString::from(format!("pal-theme-{}", t.label())))
                    .ghost()
                    .small()
                    .label(format!(
                        "Theme: {}{}",
                        t.label(),
                        if t == self.state.theme {
                            " (active)"
                        } else {
                            ""
                        }
                    ))
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.close_palette(window, cx);
                        this.set_theme(t, cx);
                    })),
            );
        }

        Some(
            div()
                .occlude()
                .absolute()
                .inset_0()
                .bg(ThemePalette::hsla(p.bg, 0.78))
                .flex()
                .items_start()
                .justify_center()
                .pt_12()
                .px_4()
                .child(
                    div()
                        .w_full()
                        .max_w(px(360.0))
                        .p_3()
                        .rounded_lg()
                        .bg(rgb(p.surface))
                        .border_1()
                        .border_color(rgb(p.accent))
                        .flex()
                        .flex_col()
                        .gap_2()
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .justify_between()
                                .child(
                                    div()
                                        .text_xs()
                                        .font_weight(gpui_kit::FontWeight::SEMIBOLD)
                                        .text_color(rgb(p.text))
                                        .child("Command Palette (⌘K)"),
                                )
                                .child(
                                    Button::new("btn-close-palette")
                                        .accessibility_id("btn-close-palette")
                                        .ghost()
                                        .compact()
                                        .label("Esc")
                                        .on_click(cx.listener(|this, _, window, cx| {
                                            this.close_palette(window, cx);
                                        })),
                                ),
                        )
                        .child(list),
                )
                .focus_trap("command-palette-overlay", &self.palette_focus_handle)
                .into_any_element(),
        )
    }
}

impl Render for CompanionView {
    #[allow(clippy::too_many_lines)]
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        window.set_rem_size(px(16.0 * self.state.ui_scale));
        if (self.state.settings_open || self.state.ui_font_family.is_some())
            && self.available_fonts.is_none()
        {
            self.ensure_fonts_loaded(cx);
            let (resolved, _) = self.active_ui_font();
            apply_ui_font_to_gpui_theme(&resolved, cx);
        }
        let (active_ui_font, _) = self.active_ui_font();
        // Enforce strict modal focus containment (`R7 Low 4`, `Astra M2`, `Astra R6 M2`):
        // Each overlay (`confirmation-detail-modal`, `settings-modal`, `command-palette-overlay`)
        // installs a GPUI `focus_trap(...)` so Tab/Shift-Tab cycles strictly inside the active
        // modal AND focus is moved into the active trap whenever an overlay opens!
        if self.state.active_confirmation_detail.is_some() {
            if !self.confirmation_focus_handle.contains_focused(window, cx) {
                // Capture any previously focused background input BEFORE moving focus into the
                // confirmation trap so Close / Esc / Deny / Revoke restore it (`Astra R8 M2.1`).
                self.capture_pre_overlay_focus(window, cx);
                window.focus(&self.confirmation_focus_handle, cx);
            }
        } else if self.state.dock_modal_open {
            let name_focused = self
                .layout_name_input
                .read(cx)
                .focus_handle(cx)
                .is_focused(window);
            let hk_focused = self
                .layout_hotkey_input
                .read(cx)
                .focus_handle(cx)
                .is_focused(window);
            if !name_focused && !hk_focused && !self.dock_focus_handle.contains_focused(window, cx)
            {
                window.focus(&self.dock_focus_handle, cx);
            }
        } else if self.state.settings_open {
            let filter_focused = self
                .font_filter_input
                .read(cx)
                .focus_handle(cx)
                .is_focused(window);
            let allowed = if filter_focused {
                self.font_browser_open
            } else {
                self.settings_focus_handle.contains_focused(window, cx)
            };
            if !allowed {
                window.focus(&self.settings_focus_handle, cx);
            }
        } else if self.state.palette_open && !self.palette_focus_handle.contains_focused(window, cx)
        {
            window.focus(&self.palette_focus_handle, cx);
        }
        let p = self.state.theme.palette();
        let win_w = f32::from(window.viewport_size().width);
        let win_h = f32::from(window.viewport_size().height);
        let tier = WidthTier::from_width(win_w);

        let mut root = div()
            .id("callyard-companion-root")
            .track_focus(&self.focus_handle)
            .on_action(cx.listener(|this, _: &TabRoster, _, cx| {
                if this.state.active_confirmation_detail.is_some()
                    || this.state.settings_open
                    || this.state.dock_modal_open
                    || this.state.palette_open
                {
                    return;
                }
                this.state.active_tab = ActiveTab::Roster;
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &TabStream, _, cx| {
                if this.state.active_confirmation_detail.is_some()
                    || this.state.settings_open
                    || this.state.dock_modal_open
                    || this.state.palette_open
                {
                    return;
                }
                this.state.active_tab = ActiveTab::Stream;
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &TabGraph, _, cx| {
                if this.state.active_confirmation_detail.is_some()
                    || this.state.settings_open
                    || this.state.dock_modal_open
                    || this.state.palette_open
                {
                    return;
                }
                this.state.active_tab = ActiveTab::Graph;
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &TogglePalette, window, cx| {
                if this.state.active_confirmation_detail.is_some() {
                    return;
                }
                if this.state.palette_open {
                    this.close_palette(window, cx);
                } else {
                    this.open_palette(window, cx);
                }
            }))
            .on_action(cx.listener(|this, _: &ToggleSettings, window, cx| {
                if this.state.active_confirmation_detail.is_some() {
                    return;
                }
                if this.state.settings_open {
                    this.close_settings(window, cx);
                } else {
                    this.open_settings(window, cx);
                }
            }))
            .on_action(cx.listener(|this, _: &ZoomIn, window, cx| {
                let next = this.state.ui_scale + 0.05;
                this.set_ui_scale(next, window, cx);
            }))
            .on_action(cx.listener(|this, _: &ZoomOut, window, cx| {
                let next = this.state.ui_scale - 0.05;
                this.set_ui_scale(next, window, cx);
            }))
            .on_action(cx.listener(|this, _: &ZoomReset, window, cx| {
                this.set_ui_scale(DEFAULT_UI_SCALE, window, cx);
            }))
            .on_action(cx.listener(|this, _: &FocusComposer, window, cx| {
                // Never steal focus back to Composer while a confirmation modal, settings, docking,
                // palette, or inline group dialog is active (`M8`).
                if this.state.active_confirmation_detail.is_some()
                    || this.state.palette_open
                    || this.state.settings_open
                    || this.state.dock_modal_open
                    || this.state.group_dialog.is_some()
                {
                    return;
                }
                this.composer_input
                    .update(cx, |inp, cx| inp.focus(window, cx));
            }))
            .on_action(cx.listener(|this, _: &SubmitComposer, window, cx| {
                // Never fire Composer/Roster shortcuts while a modal, settings, docking, or palette overlay is open (`R2-Low2`)!
                if this.state.active_confirmation_detail.is_some()
                    || this.state.palette_open
                    || this.state.settings_open
                    || this.state.dock_modal_open
                    || this.state.group_dialog.is_some()
                {
                    return;
                }
                if let Some(tok) = this
                    .state
                    .unresolved_leading_mention_token()
                    .map(str::to_string)
                {
                    this.state.composer_error = Some(format!(
                        "Unknown recipient `{tok}` — pick a live @member, @group, or @all (or press Esc to send literally)."
                    ));
                    cx.notify();
                    return;
                }
                this.submit_composer(window, cx);
            }))
            .on_action(cx.listener(|this, _: &ReorderMemberUp, _, cx| {
                if this.state.active_confirmation_detail.is_some()
                    || this.state.palette_open
                    || this.state.settings_open
                    || this.state.dock_modal_open
                    || this.state.group_dialog.is_some()
                {
                    return;
                }
                if let Some(cid) = this.state.selected_member_conv_id.clone() {
                    this.reorder_member(&cid, -1, cx);
                }
            }))
            .on_action(cx.listener(|this, _: &ReorderMemberDown, _, cx| {
                if this.state.active_confirmation_detail.is_some()
                    || this.state.palette_open
                    || this.state.settings_open
                    || this.state.dock_modal_open
                    || this.state.group_dialog.is_some()
                {
                    return;
                }
                if let Some(cid) = this.state.selected_member_conv_id.clone() {
                    this.reorder_member(&cid, 1, cx);
                }
            }))
            .on_action(cx.listener(|this, _: &DismissOverlay, window, cx| {
                if this.split_drag_active {
                    this.split_drag_active = false;
                    // Claude L5: Prevent subsequent `on_drag_move` events of the same pointer drag
                    // from restarting split-divider resizing after Escape cancelled it!
                    this.split_drag_cancelled = true;
                    this.emit_dock_action(DockUiCommand::EndSplitDrag, cx);
                }
                if this.state.active_confirmation_detail.is_some() {
                    this.close_confirmation_modal(window, cx);
                } else if this.state.dock_modal_open {
                    this.close_dock_modal(window, cx);
                } else if this.state.palette_open {
                    this.close_palette(window, cx);
                } else if this.state.settings_open {
                    this.close_settings(window, cx);
                } else if this.state.group_dialog.is_some() {
                    this.state.group_dialog = None;
                    cx.notify();
                } else if this.composer_input.read(cx).focus_handle(cx).is_focused(window)
                    && let Some(name) = this
                        .state
                        .active_or_unresolved_mention_name()
                        .map(str::to_string)
                {
                    this.state.mention_dismissed_query = Some(name);
                    this.state.mention_selected_token = None;
                    this.state.composer_error = None;
                    cx.notify();
                } else if this.state.inspected.is_some() {
                    this.state.inspected = None;
                    cx.notify();
                }
            }))
            // H2: `on_drag_move::<SplitDividerDrag>` runs in Capture phase for ALL move events,
            // including when the pointer moves OUTSIDE the window to widen the docked sidebar!
            .on_drag_move::<SplitDividerDrag>(cx.listener(
                |this, ev: &gpui_kit::DragMoveEvent<SplitDividerDrag>, window, cx| {
                    if !this.state.dock_status.mode.is_docked() || this.split_drag_cancelled {
                        return;
                    }
                    if !this.split_drag_active {
                        this.split_drag_cancelled = false;
                        this.split_drag_active = true;
                        this.emit_dock_action(DockUiCommand::BeginSplitDrag, cx);
                    }
                    let local_x = f64::from(f32::from(ev.event.position.x));
                    let cur_w = f64::from(f32::from(window.viewport_size().width));
                    let desired = this.compute_split_drag_width(local_x, cur_w);
                    if (desired - this.split_drag_last_width).abs() >= 1.0 {
                        this.split_drag_last_width = desired;
                        this.emit_dock_action(
                            DockUiCommand::SplitResizeDrag {
                                desired_width: desired,
                                commit: false,
                            },
                            cx,
                        );
                    }
                },
            ))
            .on_mouse_move(
                cx.listener(|this, ev: &gpui_kit::MouseMoveEvent, window, cx| {
                    if !this.split_drag_active || !this.state.dock_status.mode.is_docked() {
                        return;
                    }
                    if ev.pressed_button != Some(gpui_kit::MouseButton::Left) {
                        this.commit_split_drag(cx);
                        return;
                    }
                    let local_x = f64::from(f32::from(ev.position.x));
                    let cur_w = f64::from(f32::from(window.viewport_size().width));
                    let desired = this.compute_split_drag_width(local_x, cur_w);
                    if (desired - this.split_drag_last_width).abs() >= 1.0 {
                        this.split_drag_last_width = desired;
                        this.emit_dock_action(
                            DockUiCommand::SplitResizeDrag {
                                desired_width: desired,
                                commit: false,
                            },
                            cx,
                        );
                    }
                }),
            )
            .on_mouse_up(
                gpui_kit::MouseButton::Left,
                cx.listener(|this, _ev: &gpui_kit::MouseUpEvent, _window, cx| {
                    this.commit_split_drag(cx);
                }),
            )
            .on_mouse_up_out(
                gpui_kit::MouseButton::Left,
                cx.listener(|this, _ev: &gpui_kit::MouseUpEvent, _window, cx| {
                    this.commit_split_drag(cx);
                }),
            )
            .relative()
            .size_full()
            .font_family(active_ui_font)
            .bg(rgb(p.bg))
            .text_color(rgb(p.text))
            .flex()
            .flex_col()
            .overflow_hidden()
            .child(self.render_header(tier, p, cx))
            .child(self.render_banners(p, cx));

        if tier == WidthTier::WideSplit {
            // Wide Two-Column Workspace (`>= 680px`):
            // Left (`336px`): Attention + Groups & Roster + Pinned Composer
            // Right (flex): Top Live 120fps Switchboard Canvas + Bottom Live Stream & Detail Inspector
            let left_col = div()
                .w(px(336.0))
                .h_full()
                .min_h_0()
                .border_r_1()
                .border_color(rgb(p.border))
                .flex()
                .flex_col()
                .overflow_hidden()
                .child(self.render_attention_strip(134.0, p, cx))
                .child(self.render_roster_pane(p, cx))
                .child(self.render_composer(p, cx));

            let right_col = div()
                .flex_1()
                .h_full()
                .min_h_0()
                .flex()
                .flex_col()
                .overflow_hidden()
                .child(self.render_canvas_section(196.0, p, cx))
                .child(self.render_stream_and_inspector(p, cx));

            root = root.child(
                div()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .flex()
                    .flex_row()
                    .overflow_hidden()
                    .child(left_col)
                    .child(right_col),
            );
        } else {
            // Single-column modes (`300–319px`, `320–440px`, `441–679px`):
            // Body strictly shrinks/scrolls (`flex_1().min_h_0().overflow_hidden()`) while the
            // Composer stays pinned on-screen as a `flex_shrink_0` footer (`M5`)!
            let attention_max_h = if tier == WidthTier::CompactNarrow {
                152.0
            } else {
                108.0
            };
            let mut body = div()
                .flex_1()
                .min_h_0()
                .w_full()
                .flex()
                .flex_col()
                .overflow_hidden()
                .child(self.render_attention_strip(attention_max_h, p, cx));

            if tier != WidthTier::CompactNarrow {
                let canvas_h = if tier == WidthTier::MediumSingle {
                    148.0
                } else {
                    102.0
                };
                body = body.child(self.render_canvas_section(canvas_h, p, cx));
            }

            // Normalize `ActiveTab::Graph` whenever leaving `CompactNarrow` so two graphs never
            // render simultaneously (`M11`).
            self.state
                .normalize_active_tab(tier == WidthTier::CompactNarrow);

            // Tab switcher (`Roster | Stream`, plus `Graph` tab at `300–319px`).
            let mut roster_tab = Button::new("tab-roster")
                .accessibility_id("tab-roster")
                .small()
                .compact()
                .label("Roster")
                .on_click(cx.listener(|this, _, _, cx| {
                    this.state.active_tab = ActiveTab::Roster;
                    cx.notify();
                }));
            roster_tab = if self.state.active_tab == ActiveTab::Roster {
                roster_tab.primary()
            } else {
                roster_tab.outline()
            };
            let mut stream_tab = Button::new("tab-stream")
                .accessibility_id("tab-stream")
                .small()
                .compact()
                .label("Stream")
                .on_click(cx.listener(|this, _, _, cx| {
                    this.state.active_tab = ActiveTab::Stream;
                    cx.notify();
                }));
            stream_tab = if self.state.active_tab == ActiveTab::Stream {
                stream_tab.primary()
            } else {
                stream_tab.outline()
            };

            let mut tabs = div()
                .flex_shrink_0()
                .px_1p5()
                .pt_1()
                .pb_0p5()
                .flex()
                .items_center()
                .gap_1()
                .child(roster_tab)
                .child(stream_tab);

            if tier == WidthTier::CompactNarrow {
                let mut graph_tab = Button::new("tab-graph")
                    .accessibility_id("tab-graph")
                    .small()
                    .compact()
                    .label("Graph")
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.state.active_tab = ActiveTab::Graph;
                        cx.notify();
                    }));
                graph_tab = if self.state.active_tab == ActiveTab::Graph {
                    graph_tab.primary()
                } else {
                    graph_tab.outline()
                };
                tabs = tabs.child(graph_tab);
            }
            body = body.child(tabs);

            match self.state.active_tab {
                ActiveTab::Roster => {
                    body = body.child(self.render_roster_pane(p, cx));
                }
                ActiveTab::Stream => {
                    body = body.child(self.render_stream_and_inspector(p, cx));
                }
                ActiveTab::Graph => {
                    body = body.child(self.render_canvas_section(196.0, p, cx));
                }
            }

            root = root.child(body).child(self.render_composer(p, cx));
        }

        // Interactive lockstep split-divider handle along the host-facing edge (`M4.5b-03`, `H2`).
        // Uses `on_drag(SplitDividerDrag)` so widening drags beyond the window edge continue
        // firing `on_drag_move::<SplitDividerDrag>` on the root without losing hover!
        if self.state.dock_status.mode.is_docked() {
            let is_left = self.state.dock_status.mode == DockMode::DockedLeft;
            let divider_bg = if self.split_drag_active {
                ThemePalette::hsla(p.accent, 1.0)
            } else {
                ThemePalette::hsla(p.accent, 0.32)
            };
            let mut handle = div()
                .id("dock-split-divider")
                .absolute()
                .top_0()
                .bottom_0()
                .w(px(SPLIT_DIVIDER_PX + 2.0))
                .cursor_col_resize()
                .flex()
                .flex_row()
                .when(is_left, gpui_kit::Styled::justify_end)
                .child(div().w(px(SPLIT_DIVIDER_PX)).h_full().bg(divider_bg))
                .hover(|s| s.bg(ThemePalette::hsla(p.accent, 0.45)))
                .on_mouse_down(
                    gpui_kit::MouseButton::Left,
                    cx.listener(|this, _ev: &gpui_kit::MouseDownEvent, window, cx| {
                        // Do NOT call `cx.stop_propagation()` here: GPUI's `.on_drag(...)`
                        // registers its `pending_mouse_down` listener after `mouse_down_listeners`
                        // on the same element (`H2`).
                        this.split_drag_cancelled = false;
                        this.split_drag_active = true;
                        this.split_drag_last_width =
                            f64::from(f32::from(window.viewport_size().width));
                        this.emit_dock_action(DockUiCommand::BeginSplitDrag, cx);
                        cx.notify();
                    }),
                )
                .on_drag(SplitDividerDrag, |_, _, _, cx| {
                    cx.new(|_| EmptySplitDragView)
                });
            handle = if is_left {
                handle.right_0()
            } else {
                handle.left_0()
            };
            root = root.child(handle);
        }

        // Render Confirmation Modal LAST (highest z-order) so Preferences, Docking, or Command
        // Palette can NEVER visually obscure an active security confirmation (`M8`).
        if let Some(dock_modal) = self.render_dock_modal(win_h, p, cx) {
            root = root.child(dock_modal);
        }
        if let Some(settings) = self.render_settings_modal(win_h, p, cx) {
            root = root.child(settings);
        }
        if let Some(palette) = self.render_palette_overlay(p, cx) {
            root = root.child(palette);
        }
        if let Some(modal) = self.render_confirmation_modal(win_h, p, cx) {
            root = root.child(modal);
        }

        // Keep wall clock helper used.
        let _ = wall_epoch_secs;
        let _ = ErrorCode::Forbidden;
        root
    }
}
