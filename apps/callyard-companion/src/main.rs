//! Callyard Companion — Phase A Native GPUI Kit Sidebar, Switchboard Canvas & Menu Bar App (`ADR-0012`).
//!
//! Security & isolation invariants:
//! - Strictly ZERO action-triggering CLI flags or URL schemes (`ADR-0012` §3).
//! - Connects only to Callyard's local UDS `broker.sock` as an enrolled `OperatorSurface::Companion`.
//! - Release bundles (`bundle-app.sh`) fail closed if `driver` or `test-support` is enabled.

mod canvas;
mod client;
mod config;
mod docking;
mod docking_macos;
mod hotkey_macos;
mod panel_macos;
mod state;
mod theme;
mod tray;
mod ui;

use std::env;
use std::sync::Arc;
#[cfg(target_os = "macos")]
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(any(feature = "driver", all(test, feature = "test-support")))]
use client::SnapshotSyncMode;
use client::{CompanionClient, DaemonUpdate, StreamHandle, now_ms, spawn_daemon_stream};
use config::CompanionConfig;
use docking::{
    DisplayInfo, DockEvent, DockMode, HotkeySpec, LayoutWindowSlot, MAX_SAVED_LAYOUTS,
    OsRaiseOutcome, RestoreOutcome, SIDEBAR_MAX_WIDTH, SIDEBAR_MIN_WIDTH, SavedLayout, ScreenRect,
    WindowDockingBackend, compute_sliver_frame, sanitize_layout_text,
};
use gpui_kit::prelude::*;
use gpui_kit::{
    AnyWindowHandle, App, Bounds, Entity, Focusable, Global, Size, Window, WindowBounds,
    WindowKind, WindowOptions, div, px, rgb,
};
use hotkey_macos::{GlobalHotkeyManager, HotkeyAction};
use state::{
    ActionNotice, CompanionState, ConnectionState, DaemonLaunchdState, NoticeLevel, PairedHostApp,
    PairedHostSource,
};
use theme::{ThemeId, ThemePalette, enumerate_user_font_families, resolve_active_ui_font};
use tray::{NativeSystemTray, SystemTrayBackend, TrayAction, TrayViewModel};
use ui::{CompanionView, DockUiCommand, register_keybindings};

/// App-owned system tray, docking backend, global hotkey manager, stream handle, and window
/// handles retained at `App` global scope so closing the sidebar window NEVER removes the macOS
/// menu bar icon (`N3`, `M4.5b`).
#[allow(clippy::struct_excessive_bools)]
struct CompanionAppState {
    tray: Option<NativeSystemTray>,
    vm: TrayViewModel,
    docking: Box<dyn WindowDockingBackend>,
    daemon_lifecycle: Arc<dyn panel_macos::DaemonLifecycleBackend>,
    lifecycle_gen: u64,
    last_frontmost_pid: Option<u32>,
    auto_paired_for_nonempty_yard: bool,
    auto_pair_in_flight: bool,
    auto_pair_generation: u64,
    user_cleared_host_pair: bool,
    hotkeys: GlobalHotkeyManager,
    displays: Vec<DisplayInfo>,
    stream_handle: Arc<StreamHandle>,
    client: CompanionClient,
    sidebar_window: Option<AnyWindowHandle>,
    sidebar_view: Option<Entity<CompanionView>>,
    sidebar_opening: bool,
    sliver_window: Option<AnyWindowHandle>,
    sliver_view: Option<Entity<SliverView>>,
    sliver_opening: bool,
    pending_confirmation_detail_id: Option<String>,
    pending_open_preferences: bool,
    pending_open_dock_modal: bool,
    pending_sidebar_rect: Option<ScreenRect>,
    cached_fonts: Option<Vec<String>>,
    last_state: CompanionState,
    #[cfg(test)]
    config_override_path: Option<std::path::PathBuf>,
}

impl Global for CompanionAppState {}

/// Async-signal-safe latch for `SIGUSR1` sidebar toggle requests (`L3`).
/// Multiple rapid `SIGUSR1` signals before the main loop drains intentionally coalesce into a
/// single close/open toggle transition.
#[cfg(target_os = "macos")]
static SIGUSR1_TOGGLE_SIDEBAR: AtomicBool = AtomicBool::new(false);

#[cfg(target_os = "macos")]
extern "C" fn handle_sigusr1(_sig: libc::c_int) {
    SIGUSR1_TOGGLE_SIDEBAR.store(true, Ordering::Release);
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
fn install_sigusr1_toggle_handler() {
    // SAFETY: `handle_sigusr1` only performs an async-signal-safe atomic store.
    unsafe {
        let prev = libc::signal(
            libc::SIGUSR1,
            handle_sigusr1 as *const () as libc::sighandler_t,
        );
        if prev == libc::SIG_ERR {
            eprintln!("callyard-companion: failed to install SIGUSR1 toggle handler");
        }
    }
}

#[allow(clippy::struct_excessive_bools)]
struct SliverView {
    attention_count: usize,
    has_urgent: bool,
    connected: bool,
    theme: ThemeId,
    traffic_ticks: [u8; 8],
    dock_mode: DockMode,
    host_label: Option<String>,
}

impl SliverView {
    fn from_state(state: &CompanionState) -> Self {
        let connected = matches!(state.connection, ConnectionState::Connected);
        let attention_count = state.attention_total_count();
        let has_urgent = connected
            && state
                .attention_rows
                .iter()
                .any(|r| !r.obsolete && r.is_urgent);
        let mut traffic_ticks = [0u8; 8];
        if connected && !state.traffic_pulses.is_empty() {
            let now = now_ms();
            for (idx, pulse) in state.traffic_pulses.iter().rev().take(8).enumerate() {
                let age = now.saturating_sub(pulse.started_at_ms);
                let dur = pulse.duration_ms.max(350);
                let active_ms = if state.reduce_motion { dur } else { dur + 600 };
                if age <= active_ms {
                    let level = if age <= dur / 2 {
                        4
                    } else if age <= dur {
                        3
                    } else {
                        2
                    };
                    traffic_ticks[idx] = level;
                }
            }
        }
        Self {
            attention_count,
            has_urgent,
            connected,
            theme: state.theme,
            traffic_ticks,
            dock_mode: state.dock_status.mode,
            host_label: state.dock_status.attached_host_label.clone(),
        }
    }
}

impl Render for SliverView {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        let p = self.theme.palette();
        let beacon = if !self.connected {
            p.muted
        } else if self.has_urgent {
            p.urgent
        } else if self.attention_count > 0 {
            p.attention
        } else {
            p.accent
        };
        let expand_chevron = match self.dock_mode {
            DockMode::DockedRight => "‹",
            DockMode::DockedLeft | DockMode::Floating => "›",
        };
        let mut ticks = div()
            .flex_1()
            .w_full()
            .flex()
            .flex_col()
            .items_center()
            .justify_center()
            .gap(px(4.0));
        for level in self.traffic_ticks {
            let bar_w = match level {
                4 => 8.0,
                3 => 6.0,
                2 => 4.0,
                _ => 2.0,
            };
            let bar_col = if level > 0 {
                ThemePalette::hsla(p.accent, 1.0)
            } else {
                ThemePalette::hsla(p.border, 0.55)
            };
            ticks = ticks.child(div().w(px(bar_w)).h(px(3.0)).rounded_sm().bg(bar_col));
        }

        let _ = &self.host_label;
        div()
            .id("callyard-sliver-rail")
            .size_full()
            .bg(rgb(p.surface))
            .border_1()
            .border_color(rgb(beacon))
            .hover(|s| s.bg(rgb(p.surface_elevated)))
            .flex()
            .flex_col()
            .items_center()
            .justify_between()
            .py_2()
            .on_mouse_down(gpui_kit::MouseButton::Left, |_, _, cx| {
                // Astra H2: Defer expansion until after mouse dispatch returns the sliver window
                // handle to GPUI's window map so `close_sliver_window` cleanly removes it without
                // orphaning the native panel!
                cx.defer(|cx| {
                    expand_from_sliver_or_open_sidebar(cx);
                });
            })
            .child(
                div()
                    .flex()
                    .flex_col()
                    .items_center()
                    .gap(px(3.0))
                    .child(div().w(px(7.0)).h(px(7.0)).rounded_full().bg(rgb(beacon)))
                    .when(self.attention_count > 0, |el| {
                        let count_lbl = if self.attention_count > 9 {
                            "9+".to_string()
                        } else {
                            self.attention_count.to_string()
                        };
                        el.child(
                            div()
                                .text_size(px(9.0))
                                .font_weight(gpui_kit::FontWeight::BOLD)
                                .text_color(rgb(beacon))
                                .child(count_lbl),
                        )
                    }),
            )
            .child(ticks)
            .child(
                div()
                    .text_size(px(10.0))
                    .text_color(rgb(p.muted))
                    .child(expand_chevron),
            )
    }
}

fn sync_sliver_view(cx: &mut App) {
    if !cx.has_global::<CompanionAppState>() {
        return;
    }
    let (sliver_opt, state_snap) = {
        let st = cx.global::<CompanionAppState>();
        (st.sliver_view.clone(), st.last_state.clone())
    };
    if let Some(sv) = sliver_opt {
        sv.update(cx, |this, cx| {
            *this = SliverView::from_state(&state_snap);
            cx.notify();
        });
    }
}

fn sync_daemon_lifecycle_state_to_ui(cx: &mut App) {
    if !cx.has_global::<CompanionAppState>() {
        return;
    }
    let (launchd_st, busy, view_opt) = {
        let st = cx.global_mut::<CompanionAppState>();
        let vm = st
            .last_state
            .to_tray_view_model(st.sidebar_window.is_some(), st.sliver_window.is_some());
        st.vm = vm.clone();
        if let Some(t) = st.tray.as_mut() {
            t.update(&vm);
        }
        (
            st.last_state.daemon_launchd_state.clone(),
            st.last_state.daemon_lifecycle_busy.clone(),
            st.sidebar_view.clone(),
        )
    };
    if let Some(view) = view_opt {
        view.update(cx, |this, cx| {
            this.state.daemon_launchd_state = launchd_st;
            this.state.daemon_lifecycle_busy = busy;
            cx.notify();
        });
    }
    sync_sliver_view(cx);
    sync_dock_policy_and_icon(cx);
}

fn spawn_probe_daemon_launchd_status(cx: &mut App) {
    if !cx.has_global::<CompanionAppState>() {
        return;
    }
    let (backend, probe_gen) = {
        let st = cx.global::<CompanionAppState>();
        if st.last_state.daemon_lifecycle_busy.is_some() {
            return;
        }
        (Arc::clone(&st.daemon_lifecycle), st.lifecycle_gen)
    };
    cx.spawn(async move |cx| {
        let probed = cx
            .background_executor()
            .spawn(async move { backend.probe_status() })
            .await;
        cx.update(|cx| {
            if !cx.has_global::<CompanionAppState>() {
                return;
            }
            // Astra M4: Discard stale async probe results if any lifecycle op started/finished
            // after this probe began.
            let st = cx.global_mut::<CompanionAppState>();
            if st.lifecycle_gen != probe_gen || st.last_state.daemon_lifecycle_busy.is_some() {
                return;
            }
            st.last_state.daemon_launchd_state = probed;
            sync_daemon_lifecycle_state_to_ui(cx);
        });
    })
    .detach();
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DaemonLifecycleOp {
    Start,
    Restart,
    Stop,
    QuitAndStop,
}

fn quit_companion_cleanly(cx: &mut App) {
    if cx.has_global::<CompanionAppState>() {
        let st = cx.global_mut::<CompanionAppState>();
        if st.docking.status().mode.is_docked() {
            // R2-H2: Clear `managed_dock` on quit ONLY when restore returned a definitive
            // `Ok(...)` outcome; keep on `Err` so crash recovery can restore next launch!
            if matches!(
                st.docking.detach_and_restore(true),
                Ok(RestoreOutcome::Restored
                    | RestoreOutcome::SkippedUserMoved
                    | RestoreOutcome::WindowGone)
            ) {
                let _ = persist_managed_dock_record(None);
            }
        }
        st.stream_handle.shutdown();
    }
    cx.quit();
}

fn run_daemon_lifecycle_op(op: DaemonLifecycleOp, cx: &mut App) {
    if !cx.has_global::<CompanionAppState>() {
        return;
    }
    let (backend, stream_handle, busy_now, untrusted) = {
        let st = cx.global::<CompanionAppState>();
        (
            Arc::clone(&st.daemon_lifecycle),
            Arc::clone(&st.stream_handle),
            st.last_state.daemon_lifecycle_busy.is_some(),
            matches!(
                st.last_state.connection,
                ConnectionState::UntrustedOrRevoked { .. }
            ),
        )
    };
    if busy_now {
        return;
    }
    // Astra H3: A revoked or untrusted Companion MUST NOT start, restart, or stop the daemon.
    if untrusted {
        set_notice_and_sync(
            NoticeLevel::Error,
            "Companion is untrusted or revoked — enroll via `callyard companion trust` before managing daemon lifecycle."
                .to_string(),
            Some("callyard companion trust".to_string()),
            cx,
        );
        if cx.global::<CompanionAppState>().sidebar_window.is_none() {
            open_or_show_sidebar_window(cx, true);
        }
        return;
    }
    let busy_label = match op {
        DaemonLifecycleOp::Start => "Starting daemon…",
        DaemonLifecycleOp::Restart => "Restarting daemon…",
        DaemonLifecycleOp::Stop => "Stopping daemon…",
        DaemonLifecycleOp::QuitAndStop => "Stopping daemon & quitting…",
    };
    {
        let st = cx.global_mut::<CompanionAppState>();
        st.lifecycle_gen = st.lifecycle_gen.wrapping_add(1);
        st.last_state.daemon_lifecycle_busy = Some(busy_label.to_string());
    }
    sync_daemon_lifecycle_state_to_ui(cx);

    let broker_sock = client::broker_socket_path();
    cx.spawn(async move |cx| {
        let res = cx
            .background_executor()
            .spawn(async move {
                match op {
                    DaemonLifecycleOp::Start => backend.start_daemon(&broker_sock),
                    DaemonLifecycleOp::Restart => backend.restart_daemon(&broker_sock),
                    DaemonLifecycleOp::Stop | DaemonLifecycleOp::QuitAndStop => {
                        backend.stop_daemon(&broker_sock)
                    }
                }
            })
            .await;

        let should_quit = cx.update(|cx| {
            if !cx.has_global::<CompanionAppState>() {
                return false;
            }
            {
                let st = cx.global_mut::<CompanionAppState>();
                st.lifecycle_gen = st.lifecycle_gen.wrapping_add(1);
                st.last_state.daemon_lifecycle_busy = None;
            }
            match res {
                Ok(next_st) => {
                    cx.global_mut::<CompanionAppState>()
                        .last_state
                        .daemon_launchd_state = next_st.clone();
                    match op {
                        DaemonLifecycleOp::Start => {
                            let pid_suffix = match next_st {
                                DaemonLaunchdState::Running { pid: Some(p) } => {
                                    format!(" (pid {p})")
                                }
                                _ => String::new(),
                            };
                            stream_handle.request_reconnect();
                            set_notice_and_sync(
                                NoticeLevel::Info,
                                format!("Callyard daemon started{pid_suffix}."),
                                None,
                                cx,
                            );
                        }
                        DaemonLifecycleOp::Restart => {
                            let pid_suffix = match next_st {
                                DaemonLaunchdState::Running { pid: Some(p) } => {
                                    format!(" (pid {p})")
                                }
                                _ => String::new(),
                            };
                            stream_handle.request_reconnect();
                            set_notice_and_sync(
                                NoticeLevel::Info,
                                format!("Callyard daemon restarted{pid_suffix}."),
                                None,
                                cx,
                            );
                        }
                        DaemonLifecycleOp::Stop => {
                            set_notice_and_sync(
                                NoticeLevel::Info,
                                "Callyard daemon stopped (LaunchAgent preserved — click Start Daemon anytime)."
                                    .to_string(),
                                None,
                                cx,
                            );
                        }
                        DaemonLifecycleOp::QuitAndStop => {
                            sync_daemon_lifecycle_state_to_ui(cx);
                            return true;
                        }
                    }
                    sync_daemon_lifecycle_state_to_ui(cx);
                    false
                }
                Err(err) => {
                    set_notice_and_sync(NoticeLevel::Error, err, None, cx);
                    sync_daemon_lifecycle_state_to_ui(cx);
                    // Astra M6: If triggered from tray while sidebar is closed (or on failed
                    // Quit & Stop), raise the sidebar so the failure notice is immediately visible!
                    if cx.global::<CompanionAppState>().sidebar_window.is_none()
                        || matches!(op, DaemonLifecycleOp::QuitAndStop)
                    {
                        open_or_show_sidebar_window(cx, true);
                    }
                    spawn_probe_daemon_launchd_status(cx);
                    false
                }
            }
        });

        if should_quit {
            cx.update(quit_companion_cleanly);
        } else if matches!(op, DaemonLifecycleOp::Start | DaemonLifecycleOp::Restart) {
            // Brief second reconnect nudge in case the broker UDS finished binding right after start.
            cx.background_executor()
                .timer(Duration::from_millis(300))
                .await;
            let _ = cx.update(|cx| {
                if cx.has_global::<CompanionAppState>() {
                    let st = cx.global::<CompanionAppState>();
                    if !matches!(st.last_state.connection, ConnectionState::Connected) {
                        st.stream_handle.request_reconnect();
                    }
                }
            });
        }
    })
    .detach();
}

fn sync_window_behavior_to_ui(cx: &mut App) {
    if !cx.has_global::<CompanionAppState>() {
        return;
    }
    let (always_on_top, surface_with_host, auto_pair, paired_host, config_save_error, view_opt) = {
        let st = cx.global::<CompanionAppState>();
        (
            st.last_state.always_on_top,
            st.last_state.surface_with_host_app,
            st.last_state.auto_pair_on_first_join,
            st.last_state.paired_host.clone(),
            st.last_state.config_save_error.clone(),
            st.sidebar_view.clone(),
        )
    };
    panel_macos::set_sidebar_always_on_top(always_on_top);
    if let Some(view) = view_opt {
        view.update(cx, |this, cx| {
            this.state.always_on_top = always_on_top;
            this.state.surface_with_host_app = surface_with_host;
            this.state.auto_pair_on_first_join = auto_pair;
            this.state.paired_host = paired_host;
            this.state.config_save_error = config_save_error;
            cx.notify();
        });
    }
}

/// Returns `true` when Companion currently has an open security confirmation modal (`H2`).
fn has_open_confirmation_modal(cx: &App) -> bool {
    if !cx.has_global::<CompanionAppState>() {
        return false;
    }
    let st = cx.global::<CompanionAppState>();
    if let Some(ref view) = st.sidebar_view {
        return view.read(cx).state.active_confirmation_detail.is_some();
    }
    st.last_state.active_confirmation_detail.is_some()
}

/// Re-arms the 400 ms anti-misclick disarm window on any active confirmation modal or pending
/// confirmation Attention rows before programmatically unminimizing or resurfacing Companion (`H2`).
fn rearm_confirmation_disarm_timers(cx: &mut App) {
    if !cx.has_global::<CompanionAppState>() {
        return;
    }
    let now = now_ms();
    let view_opt = {
        let st = cx.global_mut::<CompanionAppState>();
        if st.last_state.active_confirmation_detail.is_some() {
            st.last_state.modal_opened_at_ms = now;
        }
        for row in &mut st.last_state.attention_rows {
            if matches!(row.kind, state::AttentionKind::Confirmation(_)) {
                row.first_seen_ms = now;
                st.last_state
                    .attention_first_seen
                    .insert(row.key.clone(), now);
            }
        }
        st.sidebar_view.clone()
    };
    if let Some(view) = view_opt {
        view.update(cx, |this, cx| {
            if this.state.active_confirmation_detail.is_some() {
                this.state.modal_opened_at_ms = now;
            }
            for row in &mut this.state.attention_rows {
                if matches!(row.kind, state::AttentionKind::Confirmation(_)) {
                    row.first_seen_ms = now;
                    this.state.attention_first_seen.insert(row.key.clone(), now);
                }
            }
            cx.notify();
        });
    }
}

/// Pure transition evaluator for surface-with-host-app (`M6`, `H2`).
///
/// Updates `last_frontmost_pid` for EVERY frontmost app (including `Accessory` apps like
/// Companion itself or Spotlight) so `host -> Companion(accessory) -> host` transitions are never
/// missed, while raising ONLY when a paired `Regular` GUI app becomes newly frontmost and no
/// confirmation modal is currently under review.
fn evaluate_frontmost_surface_transition(
    last_frontmost_pid: &mut Option<u32>,
    front: Option<&panel_macos::FrontmostApp>,
    my_pid: u32,
    paired_host: Option<&PairedHostApp>,
    confirmation_modal_open: bool,
) -> bool {
    let Some(front) = front else {
        *last_frontmost_pid = None;
        return false;
    };
    let prev = last_frontmost_pid.replace(front.pid);
    if !front.is_regular || front.pid == my_pid || prev == Some(front.pid) {
        return false;
    }
    if confirmation_modal_open {
        return false;
    }
    paired_host.is_some_and(|ph| ph.matches_frontmost(front.pid, Some(&front.bundle_id)))
}

/// Checks whether the frontmost macOS app switched to Companion's paired/docked harness host app
/// and, if so, re-arms confirmation disarm timers and raises Companion's non-minimized sidebar
/// alongside it WITHOUT stealing keyboard focus (`always_on_top == false && surface_with_host_app`).
fn poll_frontmost_host_surface(cx: &mut App) {
    if !cx.has_global::<CompanionAppState>() {
        return;
    }
    let should_check = {
        let st = cx.global::<CompanionAppState>();
        st.sidebar_window.is_some()
            && !st.last_state.always_on_top
            && st.last_state.surface_with_host_app
            && st.last_state.paired_host.is_some()
    };
    if !should_check {
        return;
    }
    let front = panel_macos::frontmost_app();
    let confirmation_open = has_open_confirmation_modal(cx);
    let my_pid = std::process::id();
    let should_raise = {
        let st = cx.global_mut::<CompanionAppState>();
        evaluate_frontmost_surface_transition(
            &mut st.last_frontmost_pid,
            front.as_ref(),
            my_pid,
            st.last_state.paired_host.as_ref(),
            confirmation_open,
        )
    };
    if should_raise {
        rearm_confirmation_disarm_timers(cx);
        let _ = panel_macos::raise_sidebar_above_without_focus();
    }
}

/// Snapshot-bound identity of a candidate first-joined member for stale-async validation (`M2`).
#[derive(Debug, Clone)]
struct AutoPairCandidate {
    member_name: String,
    conversation_id: String,
    membership_epoch: i64,
    attachment_gen: i64,
    hint: callyard_protocol::FocusedWindowHint,
    generation: u64,
}

/// Selects a single unambiguous on-screen, non-fullscreen, non-minimized window belonging to the
/// kernel-ancestry-verified `app_pid` for automatic magnetic docking (`H1`, `M1`).
///
/// Returns `None` when multiple windows of that app are open and neither a numeric `window_id`
/// nor a unique window title disambiguates them, avoiding shrinking an unrelated terminal window.
fn select_unambiguous_auto_dock_window(
    app_pid: u32,
    hint: &callyard_protocol::FocusedWindowHint,
    windows: &[docking::AttachableWindow],
) -> Option<u32> {
    let eligible: Vec<&docking::AttachableWindow> = windows
        .iter()
        .filter(|w| !w.is_fullscreen && !w.is_minimized && w.is_onscreen && w.pid == app_pid)
        .collect();
    if eligible.is_empty() {
        return None;
    }
    if let Some(hint_wid) = hint
        .window_id
        .as_deref()
        .and_then(|s| s.trim().parse::<u32>().ok())
        && let Some(exact) = eligible.iter().find(|w| w.window_id == hint_wid)
    {
        return Some(exact.window_id);
    }
    if let Some(hint_title) = hint
        .title
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let mut title_matches = eligible.iter().filter(|w| w.title.trim() == hint_title);
        if let Some(first) = title_matches.next()
            && title_matches.next().is_none()
        {
            return Some(first.window_id);
        }
    }
    if eligible.len() == 1 {
        return Some(eligible[0].window_id);
    }
    None
}

/// Returns `true` when the sidebar is currently visible and non-minimized for automatic docking (`M4`).
fn sidebar_visible_for_auto_dock(cx: &App) -> bool {
    if !cx.has_global::<CompanionAppState>() {
        return false;
    }
    let st = cx.global::<CompanionAppState>();
    if st.sidebar_window.is_none() || st.sliver_window.is_some() {
        return false;
    }
    #[cfg(test)]
    {
        true
    }
    #[cfg(not(test))]
    {
        !panel_macos::is_sidebar_window_minimized()
            && panel_macos::is_sidebar_window_actually_visible()
    }
}

fn pick_auto_pair_candidate(cx: &mut App) -> Option<AutoPairCandidate> {
    if !cx.has_global::<CompanionAppState>() {
        return None;
    }
    let mut cleared_auto_pair = false;
    let picked = {
        let st = cx.global_mut::<CompanionAppState>();
        if !matches!(st.last_state.connection, ConnectionState::Connected) {
            return None;
        }
        let active_members: Vec<&callyard_protocol::MemberSummary> = st
            .last_state
            .snapshot
            .as_ref()
            .map(|s| {
                s.members
                    .iter()
                    .filter(|m| m.status.eq_ignore_ascii_case("active"))
                    .collect()
            })
            .unwrap_or_default();
        if active_members.is_empty() {
            let had_auto_pair = st
                .last_state
                .paired_host
                .as_ref()
                .is_some_and(|p| p.source.is_auto());
            st.auto_paired_for_nonempty_yard = false;
            st.auto_pair_in_flight = false;
            st.user_cleared_host_pair = false;
            st.auto_pair_generation = st.auto_pair_generation.wrapping_add(1);
            if had_auto_pair && !st.docking.status().mode.is_docked() {
                st.last_state.paired_host = None;
                cleared_auto_pair = true;
            }
            None
        } else if !st.last_state.auto_pair_on_first_join
            || st.user_cleared_host_pair
            || st.auto_paired_for_nonempty_yard
            || st.auto_pair_in_flight
            || st.last_state.paired_host.is_some()
            || st.docking.status().mode.is_docked()
        {
            None
        } else {
            let mut sorted = active_members;
            sorted.sort_by(|a, b| {
                a.joined_at
                    .cmp(&b.joined_at)
                    .then_with(|| a.name.cmp(&b.name))
            });
            let generation = st.auto_pair_generation;
            let candidate = sorted.into_iter().find_map(|m| {
                m.host_window_hint.clone().map(|hint| AutoPairCandidate {
                    member_name: m.name.clone(),
                    conversation_id: m.conversation_id.clone(),
                    membership_epoch: m.membership_epoch,
                    attachment_gen: m.attachment_gen,
                    hint,
                    generation,
                })
            });
            if candidate.is_some() {
                st.auto_pair_in_flight = true;
            }
            candidate
        }
    };
    if cleared_auto_pair {
        sync_window_behavior_to_ui(cx);
    }
    picked
}

fn apply_auto_pair_resolution(
    candidate: &AutoPairCandidate,
    resolved_app: Option<docking::RunningGuiApp>,
    cx: &mut App,
) {
    if !cx.has_global::<CompanionAppState>() {
        return;
    }
    let has_disk_recovery = load_companion_config_for_app(cx).managed_dock.is_some();
    let sidebar_ready = sidebar_visible_for_auto_dock(cx);
    let (auto_dock_win_id, multi_window_ambiguous, preferred_side, app_name_opt) = {
        let st = cx.global_mut::<CompanionAppState>();
        if st.auto_pair_generation != candidate.generation {
            return;
        }
        st.auto_pair_in_flight = false;
        if !matches!(st.last_state.connection, ConnectionState::Connected)
            || !st.last_state.auto_pair_on_first_join
            || st.user_cleared_host_pair
            || st.last_state.paired_host.is_some()
            || st.docking.status().mode.is_docked()
        {
            return;
        }
        let still_active = st.last_state.snapshot.as_ref().is_some_and(|s| {
            s.members.iter().any(|m| {
                m.status.eq_ignore_ascii_case("active")
                    && m.conversation_id == candidate.conversation_id
                    && m.membership_epoch == candidate.membership_epoch
                    && m.attachment_gen == candidate.attachment_gen
            })
        });
        if !still_active {
            return;
        }
        let Some(app) = resolved_app else {
            return;
        };
        st.auto_paired_for_nonempty_yard = true;
        let bundle_opt = (!app.bundle_id.trim().is_empty()).then_some(app.bundle_id.clone());
        st.last_state.paired_host = Some(PairedHostApp {
            pid: Some(app.pid),
            bundle_id: bundle_opt,
            app_name: app.name.clone(),
            source: PairedHostSource::AutoFirstJoin {
                member_name: candidate.member_name.clone(),
            },
        });
        let can_auto_dock = st.docking.status().trust.is_trusted()
            && st.last_state.pending_recovery.is_none()
            && !has_disk_recovery
            && sidebar_ready;
        let (dock_win, ambiguous) = if can_auto_dock {
            let wins = st.docking.enumerate_windows();
            let chosen = select_unambiguous_auto_dock_window(app.pid, &candidate.hint, &wins);
            let eligible_count = wins
                .iter()
                .filter(|w| {
                    !w.is_fullscreen && !w.is_minimized && w.is_onscreen && w.pid == app.pid
                })
                .count();
            (chosen, chosen.is_none() && eligible_count > 1)
        } else {
            (None, false)
        };
        (
            dock_win,
            ambiguous,
            st.last_state.preferred_dock_side,
            Some(app.name),
        )
    };

    sync_window_behavior_to_ui(cx);
    if let Some(wid) = auto_dock_win_id {
        attach_window_to_dock(
            wid,
            preferred_side,
            None,
            Some(candidate.member_name.clone()),
            cx,
        );
    } else if let Some(app_name) = app_name_opt {
        let msg = if multi_window_ambiguous {
            format!(
                "Following {app_name} (from @{}) — multiple windows open; click Dock to pick one to attach.",
                candidate.member_name
            )
        } else {
            format!(
                "Following {app_name} (from @{}) — Companion surfaces when {app_name} is focused.",
                candidate.member_name
            )
        };
        set_notice_and_sync(NoticeLevel::Info, msg, None, cx);
    }
}

/// Automatically pairs Companion (and magnetically docks when already AX-trusted, visible,
/// recovery-free, and unambiguous) to the enclosing GUI host app of the first active joined
/// session (`0 -> 1` members).
fn maybe_auto_pair_first_joined_member(cx: &mut App) {
    let Some(candidate) = pick_auto_pair_candidate(cx) else {
        return;
    };
    let hint = candidate.hint.clone();
    cx.spawn(async move |cx| {
        let resolved_app = cx
            .background_executor()
            .spawn(async move { docking_macos::resolve_running_gui_app_for_hint(&hint) })
            .await;
        cx.update(|cx| apply_auto_pair_resolution(&candidate, resolved_app, cx));
    })
    .detach();
}

fn sync_dock_state_to_ui(cx: &mut App) {
    if !cx.has_global::<CompanionAppState>() {
        return;
    }
    let (status, view_opt) = {
        let st = cx.global_mut::<CompanionAppState>();
        let status = st.docking.status();
        st.last_state.dock_status = status.clone();
        let vm = st
            .last_state
            .to_tray_view_model(st.sidebar_window.is_some(), st.sliver_window.is_some());
        st.vm = vm.clone();
        if let Some(t) = st.tray.as_mut() {
            t.update(&vm);
        }
        (status, st.sidebar_view.clone())
    };
    if let Some(view) = view_opt {
        let (windows, layouts, hk_label, hk_errs, pending_rec) = {
            let st = cx.global::<CompanionAppState>();
            (
                st.last_state.attachable_windows.clone(),
                st.last_state.saved_layouts.clone(),
                st.last_state.global_hotkey_label.clone(),
                st.last_state.hotkey_errors.clone(),
                st.last_state.pending_recovery.clone(),
            )
        };
        view.update(cx, |this, cx| {
            this.state.dock_status = status;
            this.state.attachable_windows = windows;
            this.state.saved_layouts = layouts;
            this.state.global_hotkey_label = hk_label;
            this.state.hotkey_errors = hk_errs;
            this.state.pending_recovery = pending_rec;
            cx.notify();
        });
    }
    sync_sliver_view(cx);
}

fn set_notice_and_sync(
    level: NoticeLevel,
    message: String,
    copyable_cmd: Option<String>,
    cx: &mut App,
) {
    if !cx.has_global::<CompanionAppState>() {
        return;
    }
    let notice = ActionNotice {
        level,
        message,
        copyable_cmd,
    };
    let view_opt = {
        let st = cx.global_mut::<CompanionAppState>();
        st.last_state.notice = Some(notice.clone());
        st.sidebar_view.clone()
    };
    if let Some(view) = view_opt {
        view.update(cx, |this, cx| {
            this.state.notice = Some(notice);
            cx.notify();
        });
    }
}

/// Applies a native `NSWindow` frame move/resize on the sidebar AND notifies GPUI via deferred
/// `window.bounds_changed(cx)` so GPUI layout, `viewport_size()`, and `#dock-split-divider`
/// never lag behind native frames (`H1`)!
fn apply_sidebar_frame_and_sync_bounds(rect: ScreenRect, primary_h: f64, cx: &mut App) -> bool {
    let moved = panel_macos::set_sidebar_window_frame_top_left(rect, primary_h);
    if moved
        && cx.has_global::<CompanionAppState>()
        && let Some(handle) = cx.global::<CompanionAppState>().sidebar_window
    {
        cx.defer(move |cx| {
            let _ = handle.update(cx, |_, window, cx| {
                window.bounds_changed(cx);
            });
        });
    }
    moved
}

/// Applies a native `GPUIPanel` frame move/resize on the sliver AND notifies GPUI via deferred
/// `window.bounds_changed(cx)` (`H1`).
fn apply_sliver_frame_and_sync_bounds(rect: ScreenRect, primary_h: f64, cx: &mut App) -> bool {
    let moved = panel_macos::set_sliver_window_frame_top_left(rect, primary_h);
    if moved
        && cx.has_global::<CompanionAppState>()
        && let Some(handle) = cx.global::<CompanionAppState>().sliver_window
    {
        cx.defer(move |cx| {
            let _ = handle.update(cx, |_, window, cx| {
                window.bounds_changed(cx);
            });
        });
    }
    moved
}

fn load_companion_config_for_app(cx: &App) -> CompanionConfig {
    #[cfg(test)]
    if cx.has_global::<CompanionAppState>()
        && let Some(ref path) = cx.global::<CompanionAppState>().config_override_path
    {
        return CompanionConfig::load_from_path(path);
    }
    let _ = cx;
    CompanionConfig::load()
}

fn save_companion_config_for_app(cfg: &CompanionConfig, cx: &App) -> Result<(), String> {
    #[cfg(test)]
    if cx.has_global::<CompanionAppState>()
        && let Some(ref path) = cx.global::<CompanionAppState>().config_override_path
    {
        return cfg.save_to_path(path);
    }
    let _ = cx;
    cfg.save()
}

fn persist_managed_dock_record_for_app(
    record: Option<docking::ManagedDockRecord>,
    cx: &App,
) -> Result<(), String> {
    let mut cfg = load_companion_config_for_app(cx);
    cfg.managed_dock = record;
    save_companion_config_for_app(&cfg, cx)
}

/// Clears `managed_dock` on disk ONLY if it matches `(window_id, pid, pid_start_time)` of
/// `expected`, preventing pending-recovery dismissal/restore for window A from wiping a live
/// dock record for window B (`R3-E`).
fn clear_managed_dock_if_matches(
    expected: &docking::ManagedDockRecord,
    cx: &App,
) -> Result<(), String> {
    let mut cfg = load_companion_config_for_app(cx);
    if let Some(ref cur) = cfg.managed_dock
        && cur.window_id == expected.window_id
        && cur.pid == expected.pid
        && (cur.pid_start_time - expected.pid_start_time).abs() <= 2
    {
        cfg.managed_dock = None;
        return save_companion_config_for_app(&cfg, cx);
    }
    Ok(())
}

/// Clears `pending_recovery` ONLY when its record belongs to `target_window_id` so acting on
/// window B NEVER erases a preserved recovery banner belonging to window A (`R3-M2`).
fn clear_pending_recovery_for_window(target_window_id: Option<u32>, cx: &mut App) {
    let Some(wid) = target_window_id else {
        return;
    };
    let st = cx.global_mut::<CompanionAppState>();
    if st
        .last_state
        .pending_recovery
        .as_ref()
        .is_some_and(|(_, rec)| rec.window_id == wid)
    {
        st.last_state.pending_recovery = None;
    }
}

fn persist_managed_dock_record(record: Option<docking::ManagedDockRecord>) -> Result<(), String> {
    let mut cfg = CompanionConfig::load();
    cfg.managed_dock = record;
    cfg.save()
}

fn expand_from_sliver_or_open_sidebar(cx: &mut App) {
    if !cx.has_global::<CompanionAppState>() {
        return;
    }
    let is_docked_collapsed = {
        let st = cx.global::<CompanionAppState>();
        st.docking.status().mode.is_docked() && st.docking.status().collapsed_to_sliver
    };
    if is_docked_collapsed {
        handle_dock_ui_command(DockUiCommand::ToggleCollapseToSliver, cx);
    } else {
        open_or_show_sidebar_window(cx, true);
    }
}

#[allow(clippy::too_many_lines)]
fn handle_dock_ui_command(cmd: DockUiCommand, cx: &mut App) {
    if !cx.has_global::<CompanionAppState>() {
        return;
    }
    match cmd {
        DockUiCommand::RefreshWindowsAndTrust => {
            let displays = panel_macos::current_displays();
            let mut cfg = CompanionConfig::load();
            let last_stamp = cfg.last_trusted_binary_stamp.clone();
            let (trust, windows) = {
                let st = cx.global_mut::<CompanionAppState>();
                st.displays.clone_from(&displays);
                st.docking.update_displays(displays);
                let trust = st.docking.refresh_trust(last_stamp.as_deref());
                let windows = st.docking.enumerate_windows();
                st.last_state.attachable_windows.clone_from(&windows);
                (trust, windows)
            };
            if trust.is_trusted()
                && let Some(stamp) = panel_macos::current_binary_stamp()
                && cfg.last_trusted_binary_stamp.as_deref() != Some(stamp.as_str())
            {
                cfg.last_trusted_binary_stamp = Some(stamp);
                let _ = cfg.save();
            }
            let _ = windows;
            sync_dock_state_to_ui(cx);
        }
        DockUiCommand::Attach {
            window_id,
            side,
            desired_width,
        } => {
            attach_window_to_dock(window_id, side, desired_width, None, cx);
        }
        DockUiCommand::Detach { restore_frame } => {
            {
                let st = cx.global_mut::<CompanionAppState>();
                // Prevent auto-dock from re-attaching behind the operator's back after manual detach.
                st.user_cleared_host_pair = true;
                st.auto_pair_in_flight = false;
                st.auto_pair_generation = st.auto_pair_generation.wrapping_add(1);
                if let Some(ref mut ph) = st.last_state.paired_host
                    && matches!(
                        ph.source,
                        PairedHostSource::DockedWindow | PairedHostSource::AutoDocked { .. }
                    )
                {
                    ph.source = PairedHostSource::Manual;
                }
            }
            sync_window_behavior_to_ui(cx);
            let prev_window_id = cx
                .global::<CompanionAppState>()
                .docking
                .status()
                .attached_window_id;
            let prev_rec = load_companion_config_for_app(cx).managed_dock;
            let res = cx
                .global_mut::<CompanionAppState>()
                .docking
                .detach_and_restore(restore_frame);
            close_sliver_window(cx);
            panel_macos::set_sidebar_window_resizable(true);
            open_or_show_sidebar_window(cx, true);
            match res {
                Ok(RestoreOutcome::Restored) => {
                    clear_pending_recovery_for_window(prev_window_id, cx);
                    let _ = persist_managed_dock_record_for_app(None, cx);
                    set_notice_and_sync(
                        NoticeLevel::Info,
                        "Detached to Floating mode and restored host window frame.".to_string(),
                        None,
                        cx,
                    );
                }
                Ok(RestoreOutcome::SkippedUserMoved) => {
                    clear_pending_recovery_for_window(prev_window_id, cx);
                    let _ = persist_managed_dock_record_for_app(None, cx);
                    set_notice_and_sync(
                        NoticeLevel::Info,
                        "Detached to Floating mode (preserved manual host placement).".to_string(),
                        None,
                        cx,
                    );
                }
                Ok(RestoreOutcome::DeferredNotRestorableNow) => {
                    // R2-M1: Host is full-screen, minimized, or on another Space — keep
                    // `managed_dock` on disk and show explicit non-destructive recovery banner!
                    let msg = "Detached while host is full-screen or hidden; original frame preserved for manual recovery once it returns.".to_string();
                    if let Some(rec) = prev_rec {
                        cx.global_mut::<CompanionAppState>()
                            .last_state
                            .pending_recovery = Some((msg.clone(), rec));
                    }
                    set_notice_and_sync(NoticeLevel::Warning, msg, None, cx);
                }
                Ok(RestoreOutcome::WindowGone) => {
                    clear_pending_recovery_for_window(prev_window_id, cx);
                    let _ = persist_managed_dock_record_for_app(None, cx);
                    set_notice_and_sync(
                        NoticeLevel::Info,
                        "Detached to Floating mode.".to_string(),
                        None,
                        cx,
                    );
                }
                Err(err) => {
                    // R2-H2: Preserve `managed_dock` on disk & surface explicit recovery banner!
                    if let Some(rec) = prev_rec {
                        cx.global_mut::<CompanionAppState>()
                            .last_state
                            .pending_recovery = Some((err.clone(), rec));
                    }
                    set_notice_and_sync(NoticeLevel::Warning, err, None, cx);
                }
            }
            sync_dock_state_to_ui(cx);
        }
        DockUiCommand::ToggleCollapseToSliver => {
            let displays = panel_macos::current_displays();
            let primary_h = panel_macos::primary_display_height(&displays);
            #[cfg(test)]
            let cfg_override = cx
                .global::<CompanionAppState>()
                .config_override_path
                .clone();
            let status = {
                let st = cx.global_mut::<CompanionAppState>();
                st.displays.clone_from(&displays);
                st.docking.update_displays(displays.clone());
                st.docking.status()
            };
            if !status.mode.is_docked() {
                toggle_sliver_window(cx, None);
                sync_dock_state_to_ui(cx);
                return;
            }
            if status.collapsed_to_sliver {
                // Re-expand: hide sliver, persist fresh original_frame + collapsed=false BEFORE
                // shrinking host (`H7`), and open Sidebar flush with synced GPUI bounds (`H1`)!
                close_sliver_window(cx);
                match cx.global_mut::<CompanionAppState>().docking.set_collapsed(
                    false,
                    &mut |rec| {
                        #[cfg(test)]
                        if let Some(ref p) = cfg_override {
                            let mut c = CompanionConfig::load_from_path(p);
                            c.managed_dock = Some(rec.clone());
                            return c.save_to_path(p);
                        }
                        persist_managed_dock_record(Some(rec.clone()))
                    },
                ) {
                    Ok(comp_rect) => {
                        clear_pending_recovery_for_window(status.attached_window_id, cx);
                        cx.global_mut::<CompanionAppState>().pending_sidebar_rect = Some(comp_rect);
                        open_or_show_sidebar_window(cx, true);
                        panel_macos::set_sidebar_window_resizable(false);
                        let _ = apply_sidebar_frame_and_sync_bounds(comp_rect, primary_h, cx);
                    }
                    Err(err) => {
                        // R2-H1: NEVER call `open_or_show_sidebar_window(cx, true)` here (it would
                        // recurse back into `ToggleCollapseToSliver` when still docked & collapsed!).
                        // Reopen/keep the sliver cleanly, surface warning notice, and return!
                        let disp = displays
                            .iter()
                            .find(|d| status.display_id == Some(d.display_id))
                            .or_else(|| displays.first())
                            .cloned()
                            .unwrap_or_else(DisplayInfo::fallback_primary);
                        let sliver_rect =
                            compute_sliver_frame(status.attached_host_frame, status.mode, &disp);
                        open_or_position_sliver_window(cx, sliver_rect);
                        set_notice_and_sync(NoticeLevel::Warning, err, None, cx);
                    }
                }
            } else {
                // Collapse to 14px sliver: close Sidebar ONLY after `set_collapsed(true)` succeeds
                // (`R2-L2`) so a failed AX restore never leaves the host shrunk behind a sliver!
                match cx
                    .global_mut::<CompanionAppState>()
                    .docking
                    .set_collapsed(true, &mut |rec| {
                        #[cfg(test)]
                        if let Some(ref p) = cfg_override {
                            let mut c = CompanionConfig::load_from_path(p);
                            c.managed_dock = Some(rec.clone());
                            return c.save_to_path(p);
                        }
                        persist_managed_dock_record(Some(rec.clone()))
                    }) {
                    Ok(sliver_rect) => {
                        clear_pending_recovery_for_window(status.attached_window_id, cx);
                        if cx.global::<CompanionAppState>().sidebar_window.is_some() {
                            close_sidebar_window_without_dock_hook(cx);
                        }
                        open_or_position_sliver_window(cx, sliver_rect);
                    }
                    Err(err) => {
                        // R3-L2: If collapse was triggered by the red close button (so sidebar
                        // window is already closed) and collapse failed, reopen the sidebar so
                        // Companion NEVER ends up with zero visible windows!
                        if cx.global::<CompanionAppState>().sidebar_window.is_none() {
                            open_or_show_sidebar_window(cx, true);
                        }
                        set_notice_and_sync(NoticeLevel::Warning, err, None, cx);
                    }
                }
            }
            sync_dock_state_to_ui(cx);
        }
        DockUiCommand::BeginSplitDrag => {
            cx.global_mut::<CompanionAppState>()
                .docking
                .begin_split_drag();
            // Astra H3 + R3-L2: Persist unobserved marker BEFORE any intermediate drag frame
            // mutates the host window — UNLESS the user already manually moved the host!
            let mut cfg = load_companion_config_for_app(cx);
            if let Some(ref mut rec) = cfg.managed_dock
                && !rec.user_repositioned
            {
                rec.last_observed_frame = ScreenRect::new(0.0, 0.0, 0.0, 0.0);
                let _ = save_companion_config_for_app(&cfg, cx);
            }
        }
        DockUiCommand::EndSplitDrag => {
            cx.global_mut::<CompanionAppState>()
                .docking
                .end_split_drag();
        }
        DockUiCommand::SplitResizeDrag {
            desired_width,
            commit,
        } => {
            let displays = panel_macos::current_displays();
            let primary_h = panel_macos::primary_display_height(&displays);
            let res = {
                let st = cx.global_mut::<CompanionAppState>();
                st.displays.clone_from(&displays);
                st.docking.update_displays(displays);
                st.docking.request_split_resize(desired_width)
            };
            if let Ok(plan) = res {
                let _ = apply_sidebar_frame_and_sync_bounds(plan.companion_frame, primary_h, cx);
                let mut cfg = load_companion_config_for_app(cx);
                let needs_stage_save = commit
                    || cfg.managed_dock.as_ref().is_some_and(|rec| {
                        !rec.user_repositioned
                            && (rec.last_observed_frame.is_valid()
                                || (rec.last_applied_frame.width - plan.host_frame.width).abs()
                                    >= 20.0
                                || (rec.last_applied_frame.x - plan.host_frame.x).abs() >= 20.0)
                    });
                if needs_stage_save {
                    if commit {
                        #[allow(clippy::cast_possible_truncation)]
                        {
                            cfg.window_width =
                                (plan.effective_sidebar_width as f32).clamp(300.0, 560.0);
                        }
                    }
                    let st_now = cx.global::<CompanionAppState>().docking.status();
                    if let Some(ref mut rec) = cfg.managed_dock {
                        rec.last_applied_frame = plan.host_frame;
                        // Astra H3 + R3-L2: Keep `last_observed_frame` invalid until
                        // `DockEvent::ResizeApplied` delivers post-snap AX readback, EXCEPT when
                        // `rec.user_repositioned` is already true!
                        if !rec.user_repositioned {
                            rec.last_observed_frame = ScreenRect::new(0.0, 0.0, 0.0, 0.0);
                        }
                        rec.docking_gen = st_now.docking_gen;
                    }
                    let _ = save_companion_config_for_app(&cfg, cx);
                }
            }
        }
        DockUiCommand::OpenAccessibilitySettings => {
            if let Err(err) = cx
                .global::<CompanionAppState>()
                .docking
                .open_accessibility_settings()
            {
                set_notice_and_sync(NoticeLevel::Warning, err, None, cx);
            }
        }
        DockUiCommand::RestorePendingRecovery => {
            // H6 + R2-H2: NEVER clear `pending_recovery` or delete `managed_dock` on `Err(...)`!
            let rec_opt = cx
                .global::<CompanionAppState>()
                .last_state
                .pending_recovery
                .as_ref()
                .map(|(_, r)| r.clone());
            if let Some(rec) = rec_opt {
                let res = cx
                    .global_mut::<CompanionAppState>()
                    .docking
                    .restore_managed_record(&rec, true);
                match res {
                    Ok(RestoreOutcome::Restored) => {
                        cx.global_mut::<CompanionAppState>()
                            .last_state
                            .pending_recovery = None;
                        let _ = clear_managed_dock_if_matches(&rec, cx);
                        set_notice_and_sync(
                            NoticeLevel::Info,
                            format!("Restored previous frame for {}.", rec.app_id),
                            None,
                            cx,
                        );
                    }
                    Ok(RestoreOutcome::WindowGone) => {
                        cx.global_mut::<CompanionAppState>()
                            .last_state
                            .pending_recovery = None;
                        let _ = clear_managed_dock_if_matches(&rec, cx);
                        set_notice_and_sync(
                            NoticeLevel::Warning,
                            format!("Window for {} is no longer open.", rec.app_id),
                            None,
                            cx,
                        );
                    }
                    Ok(
                        RestoreOutcome::SkippedUserMoved | RestoreOutcome::DeferredNotRestorableNow,
                    ) => {
                        set_notice_and_sync(
                            NoticeLevel::Warning,
                            format!(
                                "Skipped automatic frame move for {}; recovery record preserved.",
                                rec.app_id
                            ),
                            None,
                            cx,
                        );
                    }
                    Err(err) => set_notice_and_sync(NoticeLevel::Warning, err, None, cx),
                }
            }
            sync_dock_state_to_ui(cx);
        }
        DockUiCommand::DismissPendingRecovery => {
            let rec_opt = cx
                .global_mut::<CompanionAppState>()
                .last_state
                .pending_recovery
                .take()
                .map(|(_, r)| r);
            if let Some(rec) = rec_opt {
                let _ = clear_managed_dock_if_matches(&rec, cx);
            }
            sync_dock_state_to_ui(cx);
        }
        DockUiCommand::SaveCurrentLayout {
            name,
            hotkey,
            bound_group_id,
        } => {
            let clean_name = sanitize_layout_text(&name, 48);
            if clean_name.is_empty() {
                set_notice_and_sync(
                    NoticeLevel::Warning,
                    "Layout name cannot be empty.".to_string(),
                    None,
                    cx,
                );
                return;
            }
            let validated_hk = if let Some(ref raw_hk) = hotkey {
                match HotkeySpec::parse(raw_hk) {
                    Ok(sp) => Some(sp.canonical_string()),
                    Err(err) => {
                        set_notice_and_sync(NoticeLevel::Warning, err, None, cx);
                        return;
                    }
                }
            } else {
                None
            };

            let displays = panel_macos::current_displays();
            let (windows, status) = {
                let st = cx.global_mut::<CompanionAppState>();
                st.displays.clone_from(&displays);
                st.docking.update_displays(displays.clone());
                let w = st.docking.enumerate_windows();
                st.last_state.attachable_windows.clone_from(&w);
                (w, st.docking.status())
            };
            let eligible_wins: Vec<&docking::AttachableWindow> = windows
                .iter()
                .filter(|w| !w.is_fullscreen && !w.is_minimized)
                .take(docking::MAX_SLOTS_PER_LAYOUT)
                .collect();
            let slots: Vec<LayoutWindowSlot> = eligible_wins
                .iter()
                .map(|w| LayoutWindowSlot::from_window(w, &displays))
                .collect();
            let dock_target_slot_index = status
                .attached_window_id
                .and_then(|wid| eligible_wins.iter().position(|w| w.window_id == wid));
            let dock_target_app_id = status.attached_window_id.and_then(|wid| {
                windows
                    .iter()
                    .find(|w| w.window_id == wid)
                    .map(|w| w.bundle_id.clone())
            });
            let mut cfg = CompanionConfig::load();
            let slug = clean_name
                .to_ascii_lowercase()
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
                .collect::<String>();
            let id = format!(
                "{}-{}",
                slug.trim_matches('-'),
                &uuid::Uuid::new_v4().simple().to_string()[..6]
            );
            let layout = SavedLayout {
                id,
                name: clean_name.clone(),
                slots: slots.clone(),
                companion_side: status.mode,
                companion_width: cfg.window_width.clamp(300.0, 560.0),
                dock_target_app_id,
                dock_target_slot_index,
                hotkey: validated_hk,
                bound_group_id,
            };
            cfg.saved_layouts
                .retain(|l| !l.name.eq_ignore_ascii_case(&clean_name));
            if cfg.saved_layouts.len() >= MAX_SAVED_LAYOUTS {
                cfg.saved_layouts.remove(0);
            }
            cfg.saved_layouts.push(layout);
            if let Err(err) = cfg.save() {
                set_notice_and_sync(NoticeLevel::Error, err, None, cx);
                return;
            }
            let summary = {
                let st = cx.global_mut::<CompanionAppState>();
                st.last_state.saved_layouts.clone_from(&cfg.saved_layouts);
                let sum = st
                    .hotkeys
                    .sync_hotkeys(cfg.global_hotkey.as_deref(), &cfg.saved_layouts);
                st.last_state
                    .global_hotkey_label
                    .clone_from(&sum.toggle_label);
                st.last_state.hotkey_errors.clone_from(&sum.errors);
                sum
            };
            let _ = summary;
            set_notice_and_sync(
                NoticeLevel::Info,
                format!("Saved layout \"{clean_name}\" ({} window(s)).", slots.len()),
                None,
                cx,
            );
            sync_dock_state_to_ui(cx);
        }
        DockUiCommand::ApplyLayout { layout_id } => {
            let layout_opt = cx
                .global::<CompanionAppState>()
                .last_state
                .saved_layouts
                .iter()
                .find(|l| l.id == layout_id)
                .cloned();
            let Some(layout) = layout_opt else {
                set_notice_and_sync(
                    NoticeLevel::Warning,
                    "Saved layout no longer exists.".to_string(),
                    None,
                    cx,
                );
                return;
            };
            let displays = panel_macos::current_displays();
            let res = {
                let st = cx.global_mut::<CompanionAppState>();
                st.displays.clone_from(&displays);
                st.docking.update_displays(displays);
                st.docking.apply_layout(&layout)
            };
            match res {
                Ok(plan) => {
                    let mut attach_warning: Option<String> = None;
                    if layout.companion_side.is_docked()
                        && let Some(target_wid) = plan.dock_target_window_id
                    {
                        handle_dock_ui_command(
                            DockUiCommand::Attach {
                                window_id: target_wid,
                                side: layout.companion_side,
                                desired_width: Some(f64::from(layout.companion_width)),
                            },
                            cx,
                        );
                        let st_now = cx.global::<CompanionAppState>().docking.status();
                        if st_now.mode != layout.companion_side
                            || st_now.attached_window_id != Some(target_wid)
                        {
                            attach_warning = cx
                                .global::<CompanionAppState>()
                                .last_state
                                .notice
                                .as_ref()
                                .map(|n| n.message.clone());
                        }
                    }
                    if let Some(ref gid) = layout.bound_group_id {
                        let view_opt = cx.global::<CompanionAppState>().sidebar_view.clone();
                        if let Some(view) = view_opt {
                            view.update(cx, |this, cx| {
                                if !this.state.can_change_target_selection() {
                                    return;
                                }
                                if let Some(grp) = this
                                    .state
                                    .snapshot
                                    .as_ref()
                                    .and_then(|s| s.groups.iter().find(|g| g.group_id == *gid))
                                    .cloned()
                                {
                                    this.state.select_group_target(&grp);
                                    this.refresh_recipient_preview(cx);
                                    cx.notify();
                                }
                            });
                        }
                    }
                    let unmatched_note = if plan.unmatched_slots.is_empty() {
                        String::new()
                    } else {
                        format!(" ({} not open)", plan.unmatched_slots.join(", "))
                    };
                    if let Some(warn) = attach_warning {
                        // R2-L-b: Preserve attach warning instead of clobbering with Info!
                        set_notice_and_sync(
                            NoticeLevel::Warning,
                            format!(
                                "Applied \"{}\" ({}/{} windows placed){unmatched_note}, but docking failed: {warn}",
                                layout.name,
                                plan.placed_count,
                                layout.slots.len()
                            ),
                            None,
                            cx,
                        );
                    } else {
                        set_notice_and_sync(
                            NoticeLevel::Info,
                            format!(
                                "Applied \"{}\" ({}/{} windows placed){unmatched_note}.",
                                layout.name,
                                plan.placed_count,
                                layout.slots.len()
                            ),
                            None,
                            cx,
                        );
                    }
                }
                Err(err) => set_notice_and_sync(NoticeLevel::Warning, err, None, cx),
            }
            sync_dock_state_to_ui(cx);
        }
        DockUiCommand::DeleteLayout { layout_id } => {
            let mut cfg = CompanionConfig::load();
            cfg.saved_layouts.retain(|l| l.id != layout_id);
            let _ = cfg.save();
            {
                let st = cx.global_mut::<CompanionAppState>();
                st.last_state.saved_layouts.clone_from(&cfg.saved_layouts);
                let sum = st
                    .hotkeys
                    .sync_hotkeys(cfg.global_hotkey.as_deref(), &cfg.saved_layouts);
                st.last_state.global_hotkey_label = sum.toggle_label;
                st.last_state.hotkey_errors = sum.errors;
            }
            sync_dock_state_to_ui(cx);
        }
        DockUiCommand::UpdateGlobalHotkey { raw } => {
            let mut cfg = CompanionConfig::load();
            if raw.eq_ignore_ascii_case("none") || raw.eq_ignore_ascii_case("off") {
                cfg.global_hotkey = Some("none".to_string());
            } else {
                match HotkeySpec::parse(&raw) {
                    Ok(sp) => cfg.global_hotkey = Some(sp.canonical_string()),
                    Err(err) => {
                        set_notice_and_sync(NoticeLevel::Warning, err, None, cx);
                        return;
                    }
                }
            }
            if let Err(err) = cfg.save() {
                set_notice_and_sync(NoticeLevel::Error, err, None, cx);
                return;
            }
            {
                let st = cx.global_mut::<CompanionAppState>();
                st.last_state.global_hotkey.clone_from(&cfg.global_hotkey);
                let sum = st
                    .hotkeys
                    .sync_hotkeys(cfg.global_hotkey.as_deref(), &cfg.saved_layouts);
                st.last_state.global_hotkey_label = sum.toggle_label;
                st.last_state.hotkey_errors = sum.errors;
            }
            sync_dock_state_to_ui(cx);
        }
        DockUiCommand::RaiseFocusedWindow {
            member_name,
            outcome,
            detail,
            resume_cmd,
            hint,
        } => {
            let raise_outcome = hint.as_ref().map_or_else(
                || OsRaiseOutcome::NoGuiWindow {
                    reason: "No OS window metadata returned for session".to_string(),
                },
                |h| {
                    cx.global_mut::<CompanionAppState>()
                        .docking
                        .raise_host_window(h)
                },
            );
            let (os_lbl, os_pid) = match &raise_outcome {
                OsRaiseOutcome::RaisedAppAndWindow { pid, .. } => ("raised_app_and_window", *pid),
                OsRaiseOutcome::ActivatedAppOnly { pid, .. } => ("activated_app_only", *pid),
                OsRaiseOutcome::NoGuiWindow { .. } => ("no_gui_window", 0),
            };
            eprintln!(
                "companion_lifecycle: event=deep_focus_raised member={member_name} rpc_outcome={outcome} os_outcome={os_lbl} pid={os_pid}"
            );
            let (level, msg, copy_cmd) = match (outcome.as_str(), raise_outcome) {
                ("focused", OsRaiseOutcome::RaisedAppAndWindow { app_name, .. }) => (
                    NoticeLevel::Info,
                    format!("Focused @{member_name} ({app_name} raised)"),
                    None,
                ),
                ("focused", _) => (NoticeLevel::Info, format!("Focused @{member_name}"), None),
                (
                    "selected_window_not_raised",
                    OsRaiseOutcome::RaisedAppAndWindow { app_name, .. },
                ) => (
                    NoticeLevel::Info,
                    format!("Focused @{member_name} (raised {app_name})"),
                    None,
                ),
                (
                    "selected_window_not_raised",
                    OsRaiseOutcome::ActivatedAppOnly { app_name, .. },
                ) => (
                    // H9: Preserve warning + detail when only app was activated without exact
                    // window raise or host switch confirmation!
                    NoticeLevel::Warning,
                    format!("Activated {app_name} for @{member_name} — {detail}"),
                    resume_cmd,
                ),
                ("selected_window_not_raised", OsRaiseOutcome::NoGuiWindow { .. }) => (
                    NoticeLevel::Warning,
                    format!("Selected @{member_name} — raise terminal window to view ({detail})"),
                    resume_cmd,
                ),
                (
                    "unsupported_with_hint",
                    OsRaiseOutcome::RaisedAppAndWindow { app_name, .. }
                    | OsRaiseOutcome::ActivatedAppOnly { app_name, .. },
                ) => (
                    NoticeLevel::Info,
                    format!(
                        "Raised {app_name} for @{member_name} (plain terminal — tab focus unsupported)"
                    ),
                    resume_cmd,
                ),
                _ => (
                    NoticeLevel::Warning,
                    format!("Could not focus @{member_name} ({outcome}): {detail}"),
                    resume_cmd,
                ),
            };
            set_notice_and_sync(level, msg, copy_cmd, cx);
        }
        DockUiCommand::RefreshDaemonStatus => {
            spawn_probe_daemon_launchd_status(cx);
        }
        DockUiCommand::StartDaemon => {
            run_daemon_lifecycle_op(DaemonLifecycleOp::Start, cx);
        }
        DockUiCommand::RestartDaemon => {
            run_daemon_lifecycle_op(DaemonLifecycleOp::Restart, cx);
        }
        DockUiCommand::StopDaemon => {
            run_daemon_lifecycle_op(DaemonLifecycleOp::Stop, cx);
        }
        DockUiCommand::QuitCompanion => {
            quit_companion_cleanly(cx);
        }
        DockUiCommand::QuitAndStopDaemon => {
            run_daemon_lifecycle_op(DaemonLifecycleOp::QuitAndStop, cx);
        }
        DockUiCommand::SetAlwaysOnTop(val) => {
            let mut cfg = load_companion_config_for_app(cx);
            cfg.always_on_top = val;
            let save_err = save_companion_config_for_app(&cfg, cx).err();
            {
                let st = cx.global_mut::<CompanionAppState>();
                st.last_state.always_on_top = val;
                st.last_state.config_save_error = save_err;
            }
            sync_window_behavior_to_ui(cx);
        }
        DockUiCommand::SetSurfaceWithHostApp(val) => {
            let mut cfg = load_companion_config_for_app(cx);
            cfg.surface_with_host_app = val;
            let save_err = save_companion_config_for_app(&cfg, cx).err();
            {
                let st = cx.global_mut::<CompanionAppState>();
                st.last_state.surface_with_host_app = val;
                st.last_state.config_save_error = save_err;
            }
            sync_window_behavior_to_ui(cx);
        }
        DockUiCommand::SetAutoPairOnFirstJoin(val) => {
            let mut cfg = load_companion_config_for_app(cx);
            cfg.auto_pair_on_first_join = val;
            let save_err = save_companion_config_for_app(&cfg, cx).err();
            {
                let st = cx.global_mut::<CompanionAppState>();
                st.last_state.auto_pair_on_first_join = val;
                st.last_state.config_save_error = save_err;
                st.auto_pair_in_flight = false;
                st.auto_pair_generation = st.auto_pair_generation.wrapping_add(1);
                if val {
                    st.user_cleared_host_pair = false;
                }
            }
            sync_window_behavior_to_ui(cx);
            if val {
                maybe_auto_pair_first_joined_member(cx);
            }
        }
        DockUiCommand::SyncWindowBehaviorFromConfig {
            always_on_top,
            surface_with_host_app,
            auto_pair_on_first_join,
        } => {
            {
                let st = cx.global_mut::<CompanionAppState>();
                st.last_state.always_on_top = always_on_top;
                st.last_state.surface_with_host_app = surface_with_host_app;
                st.last_state.auto_pair_on_first_join = auto_pair_on_first_join;
                if auto_pair_on_first_join {
                    st.user_cleared_host_pair = false;
                }
            }
            sync_window_behavior_to_ui(cx);
        }
        DockUiCommand::ClearPairedHost => {
            {
                let st = cx.global_mut::<CompanionAppState>();
                st.last_state.paired_host = None;
                st.user_cleared_host_pair = true;
                st.auto_pair_in_flight = false;
                st.auto_pair_generation = st.auto_pair_generation.wrapping_add(1);
            }
            sync_window_behavior_to_ui(cx);
        }
    }
}

/// Executes magnetic docking for manual `DockUiCommand::Attach` (`auto_member == None`) or
/// first-join automatic docking (`auto_member == Some(member_name)`).
#[allow(clippy::too_many_lines)]
fn attach_window_to_dock(
    window_id: u32,
    side: DockMode,
    desired_width: Option<f64>,
    auto_member: Option<String>,
    cx: &mut App,
) {
    // M4: Automatic docking MUST NEVER unexpectedly reopen a hidden/closed/minimized sidebar
    // or close a user's collapsed sliver!
    if auto_member.is_some() && !sidebar_visible_for_auto_dock(cx) {
        return;
    }
    let displays = panel_macos::current_displays();
    let primary_h = panel_macos::primary_display_height(&displays);
    let cfg = load_companion_config_for_app(cx);
    let prev_rec = cfg.managed_dock.clone();
    let prev_status = cx.global::<CompanionAppState>().docking.status();
    let recovery_hint = cx
        .global::<CompanionAppState>()
        .last_state
        .pending_recovery
        .as_ref()
        .map(|(_, r)| r.clone());
    // M5: Never overwrite an unresolved crash-recovery record during automatic docking!
    if auto_member.is_some() && (recovery_hint.is_some() || prev_rec.is_some()) {
        return;
    }
    #[cfg(test)]
    let cfg_override = cx
        .global::<CompanionAppState>()
        .config_override_path
        .clone();
    let desired_w = desired_width
        .unwrap_or_else(|| f64::from(cfg.window_width))
        .clamp(SIDEBAR_MIN_WIDTH, SIDEBAR_MAX_WIDTH);
    let attach_res = {
        let st = cx.global_mut::<CompanionAppState>();
        st.displays.clone_from(&displays);
        st.docking.update_displays(displays);
        st.docking.attach(
            window_id,
            side,
            desired_w,
            recovery_hint.as_ref(),
            &mut |rec| {
                #[cfg(test)]
                if let Some(ref p) = cfg_override {
                    let mut c = CompanionConfig::load_from_path(p);
                    c.managed_dock = Some(rec.clone());
                    return c.save_to_path(p);
                }
                persist_managed_dock_record(Some(rec.clone()))
            },
        )
    };
    match attach_res {
        Ok(plan) => {
            if let Some(ref rh) = recovery_hint
                && rh.window_id == window_id
            {
                cx.global_mut::<CompanionAppState>()
                    .last_state
                    .pending_recovery = None;
            }
            close_sliver_window(cx);
            panel_macos::set_sidebar_window_resizable(!side.is_docked());
            if !apply_sidebar_frame_and_sync_bounds(plan.companion_frame, primary_h, cx)
                && auto_member.is_none()
            {
                cx.global_mut::<CompanionAppState>().pending_sidebar_rect =
                    Some(plan.companion_frame);
                open_or_show_sidebar_window(cx, true);
            }
            let mut cfg2 = load_companion_config_for_app(cx);
            cfg2.preferred_dock_side = side;
            #[allow(clippy::cast_possible_truncation)]
            {
                cfg2.window_width = (plan.effective_sidebar_width as f32).clamp(300.0, 560.0);
            }
            let _ = save_companion_config_for_app(&cfg2, cx);
            let (label, attached_pid, matched_win) = {
                let st = cx.global::<CompanionAppState>();
                let ds = st.docking.status();
                let win_meta = st
                    .last_state
                    .attachable_windows
                    .iter()
                    .find(|w| w.window_id == window_id)
                    .cloned();
                (
                    ds.attached_host_label
                        .unwrap_or_else(|| "host window".to_string()),
                    ds.attached_pid,
                    win_meta,
                )
            };
            {
                let st = cx.global_mut::<CompanionAppState>();
                if auto_member.is_none() {
                    st.user_cleared_host_pair = false;
                }
                st.auto_paired_for_nonempty_yard = true;
                let source = match auto_member {
                    Some(member_name) => PairedHostSource::AutoDocked { member_name },
                    None => PairedHostSource::DockedWindow,
                };
                st.last_state.paired_host = Some(PairedHostApp {
                    pid: attached_pid.or_else(|| matched_win.as_ref().map(|w| w.pid)),
                    bundle_id: matched_win
                        .as_ref()
                        .filter(|w| !w.bundle_id.is_empty())
                        .map(|w| w.bundle_id.clone()),
                    app_name: matched_win
                        .as_ref()
                        .map_or_else(|| label.clone(), |w| w.app_name.clone()),
                    source,
                });
            }
            sync_window_behavior_to_ui(cx);
            set_notice_and_sync(
                NoticeLevel::Info,
                format!("{} to {label}", side.label()),
                None,
                cx,
            );
        }
        Err(err) => {
            let st_after = cx.global::<CompanionAppState>().docking.status();
            if !st_after.mode.is_docked() {
                close_sliver_window(cx);
                panel_macos::set_sidebar_window_resizable(true);
            }
            if err.host_untouched_or_rolled_back {
                let prev_was_detached_live_dock = prev_rec.as_ref().is_some_and(|pr| {
                    prev_status.attached_window_id == Some(pr.window_id)
                        && prev_status.attached_window_id != Some(window_id)
                        && st_after.attached_window_id != Some(pr.window_id)
                });
                if prev_was_detached_live_dock {
                    let _ = persist_managed_dock_record_for_app(None, cx);
                } else {
                    let _ = persist_managed_dock_record_for_app(prev_rec, cx);
                }
            } else if let Some(disk_rec) = load_companion_config_for_app(cx).managed_dock {
                cx.global_mut::<CompanionAppState>()
                    .last_state
                    .pending_recovery = Some((err.message.clone(), disk_rec));
            }
            set_notice_and_sync(NoticeLevel::Warning, err.message, None, cx);
        }
    }
    sync_dock_state_to_ui(cx);
}

fn wall_secs() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
    )
    .unwrap_or(0)
}

fn sync_fonts_cache(fonts: &[String], cx: &mut App) {
    if cx.has_global::<CompanionAppState>() {
        cx.global_mut::<CompanionAppState>().cached_fonts = Some(fonts.to_vec());
    }
}

fn sync_dock_policy_and_icon(cx: &mut App) {
    if !cx.has_global::<CompanionAppState>() {
        let cfg = CompanionConfig::load();
        panel_macos::apply_activation_policy(cx, cfg.show_in_dock);
        panel_macos::sync_dock_icon(
            panel_macos::DockIconVisualState::ActiveVisible,
            cfg.show_in_dock,
        );
        return;
    }
    let (show_in_dock, has_sidebar, connected) = {
        let st = cx.global::<CompanionAppState>();
        (
            st.last_state.show_in_dock,
            st.sidebar_window.is_some(),
            matches!(st.last_state.connection, ConnectionState::Connected),
        )
    };
    let sidebar_visible = has_sidebar && panel_macos::is_sidebar_window_actually_visible();
    panel_macos::apply_activation_policy(cx, show_in_dock);
    // Astra L2: When daemon is disconnected/stopped, dim the Dock icon and remove the green
    // live dot even while the sidebar window remains open!
    let vis = if !connected {
        panel_macos::DockIconVisualState::Disconnected
    } else if sidebar_visible {
        panel_macos::DockIconVisualState::ActiveVisible
    } else {
        panel_macos::DockIconVisualState::BackgroundDaemonRunning
    };
    panel_macos::sync_dock_icon(vis, show_in_dock);
}

fn sync_tray_from_state(state: &CompanionState, cx: &mut App) {
    if !cx.has_global::<CompanionAppState>() {
        return;
    }
    let app_state = cx.global_mut::<CompanionAppState>();
    app_state.last_state = state.clone();
    let vm = state.to_tray_view_model(
        app_state.sidebar_window.is_some(),
        app_state.sliver_window.is_some(),
    );
    app_state.vm = vm.clone();
    if let Some(t) = app_state.tray.as_mut() {
        t.update(&vm);
    }
    sync_sliver_view(cx);
    sync_dock_policy_and_icon(cx);
}

/// Closes the floating sidebar window cleanly without re-triggering dock collapse (used when
/// collapsing to sliver already restored the host frame, `M1`).
fn close_sidebar_window_without_dock_hook(cx: &mut App) {
    if !cx.has_global::<CompanionAppState>() {
        return;
    }
    let view_opt = cx.global::<CompanionAppState>().sidebar_view.clone();
    if let Some(view) = view_opt {
        let mut saved = view.read(cx).state.clone();
        saved.sanitize_for_window_hide(now_ms());
        cx.global_mut::<CompanionAppState>().last_state = saved;
    }
    let existing = {
        let st = cx.global_mut::<CompanionAppState>();
        st.sidebar_view = None;
        st.sidebar_window.take()
    };
    if let Some(win) = existing {
        let _ = win.update(cx, |_, window, _| {
            window.remove_window();
        });
        let tray_alive = {
            let st = cx.global_mut::<CompanionAppState>();
            st.vm.sidebar_visible = false;
            let vm = st.vm.clone();
            if let Some(t) = st.tray.as_mut() {
                t.update(&vm);
                true
            } else {
                false
            }
        };
        sync_dock_policy_and_icon(cx);
        eprintln!(
            "companion_lifecycle: event=sidebar_closed via=programmatic_toggle policy={} tray_alive={tray_alive}",
            panel_macos::live_activation_policy_name().unwrap_or("unknown")
        );
    }
}

#[allow(clippy::too_many_lines)]
fn open_or_show_sidebar_window(cx: &mut App, force_open: bool) {
    // Single-click unminimize: if the sidebar window is currently minimized in the macOS Dock
    // (yellow button), re-arm confirmation disarm timers (`H2`) and deminiaturize immediately
    // instead of toggling it closed!
    if cx.has_global::<CompanionAppState>()
        && cx.global::<CompanionAppState>().sidebar_window.is_some()
        && panel_macos::is_sidebar_window_minimized()
    {
        rearm_confirmation_disarm_timers(cx);
        let _ = panel_macos::restore_minimized_sidebar_window();
        sync_dock_policy_and_icon(cx);
        return;
    }

    // M1: When closing/hiding a docked expanded sidebar, collapse to sliver (restoring the host
    // frame cleanly!) rather than leaving the host window shrunk; when reopening while docked &
    // collapsed, re-expand in lockstep!
    if cx.has_global::<CompanionAppState>() {
        let st = cx.global::<CompanionAppState>();
        let dock_st = st.docking.status();
        if !force_open
            && st.sidebar_window.is_some()
            && dock_st.mode.is_docked()
            && !dock_st.collapsed_to_sliver
        {
            handle_dock_ui_command(DockUiCommand::ToggleCollapseToSliver, cx);
            return;
        }
        if st.sidebar_window.is_none()
            && dock_st.mode.is_docked()
            && dock_st.collapsed_to_sliver
            && st.pending_sidebar_rect.is_none()
        {
            handle_dock_ui_command(DockUiCommand::ToggleCollapseToSliver, cx);
            return;
        }
    }

    let existing = if cx.has_global::<CompanionAppState>() {
        if force_open {
            if cx.global::<CompanionAppState>().sidebar_opening {
                return;
            }
            let win_opt = cx.global::<CompanionAppState>().sidebar_window;
            if let Some(win) = win_opt {
                // Verify handle is still alive (guards against any missed close notification, `M3`).
                if win
                    .update(cx, |_, window, _| window.activate_window())
                    .is_ok()
                {
                    return;
                }
                let st = cx.global_mut::<CompanionAppState>();
                st.sidebar_window = None;
                st.sidebar_view = None;
            }
            None
        } else {
            if cx.global::<CompanionAppState>().sidebar_opening {
                return;
            }
            // Save & sanitize live CompanionView state BEFORE hiding (`H7`, `R2-Medium2`)!
            let view_opt = cx.global::<CompanionAppState>().sidebar_view.clone();
            if let Some(view) = view_opt {
                let mut saved = view.read(cx).state.clone();
                saved.sanitize_for_window_hide(now_ms());
                cx.global_mut::<CompanionAppState>().last_state = saved;
            }
            let st = cx.global_mut::<CompanionAppState>();
            st.sidebar_view = None;
            st.sidebar_window.take()
        }
    } else {
        None
    };

    if let Some(win) = existing {
        let _ = win.update(cx, |_, window, _| {
            window.remove_window();
        });
        let tray_alive = if cx.has_global::<CompanionAppState>() {
            let st = cx.global_mut::<CompanionAppState>();
            st.vm.sidebar_visible = false;
            let vm = st.vm.clone();
            if let Some(t) = st.tray.as_mut() {
                t.update(&vm);
                true
            } else {
                false
            }
        } else {
            false
        };
        sync_dock_policy_and_icon(cx);
        eprintln!(
            "companion_lifecycle: event=sidebar_closed via=programmatic_toggle policy={} tray_alive={tray_alive}",
            panel_macos::live_activation_policy_name().unwrap_or("unknown")
        );
        return;
    }

    let cfg = CompanionConfig::load();
    let (mut init_state, client, stream_handle, preloaded_fonts) =
        if cx.has_global::<CompanionAppState>() {
            let st = cx.global_mut::<CompanionAppState>();
            st.sidebar_opening = true;
            (
                st.last_state.clone(),
                st.client.clone(),
                Arc::clone(&st.stream_handle),
                st.cached_fonts.clone(),
            )
        } else {
            let client = CompanionClient::default();
            let (h, _) = spawn_daemon_stream(client.clone());
            let mut st = CompanionState::new(cfg.theme, panel_macos::os_reduce_motion_enabled());
            st.apply_config(&cfg, now_ms());
            (st, client, Arc::new(h), None)
        };
    // Re-arm any open approval modal on reopen so its 400ms anti-misclick delay always holds (`R2-Medium2`).
    if init_state.active_confirmation_detail.is_some() {
        init_state.modal_opened_at_ms = now_ms();
    }

    // Optional viewport override strictly for non-production debug driver verification!
    #[cfg(feature = "driver")]
    let (w, h) = {
        let env_w = env::var("CALLYARD_COMPANION_WINDOW_WIDTH")
            .ok()
            .and_then(|s| s.parse::<f32>().ok())
            .map(|v| v.clamp(300.0, 1400.0));
        let env_h = env::var("CALLYARD_COMPANION_WINDOW_HEIGHT")
            .ok()
            .and_then(|s| s.parse::<f32>().ok())
            .map(|v| v.clamp(420.0, 1200.0));
        (
            env_w.unwrap_or(cfg.window_width),
            env_h.unwrap_or(cfg.window_height),
        )
    };
    #[cfg(not(feature = "driver"))]
    let (w, h) = (cfg.window_width, cfg.window_height);

    let bounds = Bounds::centered(None, Size::new(px(w), px(h)), cx);
    let opts = WindowOptions {
        window_bounds: Some(WindowBounds::Windowed(bounds)),
        kind: WindowKind::Floating,
        focus: true,
        show: true,
        ..WindowOptions::default()
    };

    let tray_cb: ui::TraySyncCallback = Arc::new(sync_tray_from_state);
    let fonts_cb: ui::FontsSyncCallback = Arc::new(sync_fonts_cache);
    let dock_cb: ui::DockingActionCallback = Arc::new(handle_dock_ui_command);

    let task = gpui_kit::open_window(opts, cx, move |window, cx| {
        let view = cx.new(|cx| {
            CompanionView::new_with_fonts(
                init_state,
                client,
                Some(stream_handle),
                Some(tray_cb),
                Some(fonts_cb),
                Some(dock_cb),
                preloaded_fonts,
                window,
                cx,
            )
        });
        let view_close = view.clone();
        // Native close hook (`M3`, `H7`, `M12`): save live state, keep tray & Accessory policy alive!
        window.on_window_should_close(cx, move |_window, cx| {
            if cx.has_global::<CompanionAppState>() {
                let is_current = cx
                    .global::<CompanionAppState>()
                    .sidebar_view
                    .as_ref()
                    .is_some_and(|cur| cur == &view_close);
                if is_current {
                    let mut saved = view_close.read(cx).state.clone();
                    saved.sanitize_for_window_hide(now_ms());
                    let docked_expanded = {
                        let st = cx.global_mut::<CompanionAppState>();
                        st.last_state = saved;
                        st.sidebar_window = None;
                        st.sidebar_view = None;
                        let vm = st
                            .last_state
                            .to_tray_view_model(false, st.sliver_window.is_some());
                        st.vm = vm.clone();
                        let tray_alive = if let Some(t) = st.tray.as_mut() {
                            t.update(&vm);
                            true
                        } else {
                            false
                        };
                        let d = st.docking.status();
                        let docked = d.mode.is_docked() && !d.collapsed_to_sliver;
                        eprintln!(
                            "companion_lifecycle: event=sidebar_closed via=native_should_close policy={} tray_alive={tray_alive}",
                            panel_macos::live_activation_policy_name().unwrap_or("unknown")
                        );
                        docked
                    };
                    sync_dock_policy_and_icon(cx);
                    // M1: Closing a docked sidebar via red close button cleanly collapses to sliver
                    // and restores the host window frame (deferred outside close callback!).
                    if docked_expanded {
                        cx.defer(|cx| {
                            handle_dock_ui_command(DockUiCommand::ToggleCollapseToSliver, cx);
                        });
                    }
                }
            }
            true
        });
        view
    });

    cx.spawn(async move |cx| {
        let opened = task.await;
        cx.update(|cx| {
            if cx.has_global::<CompanionAppState>() {
                cx.global_mut::<CompanionAppState>().sidebar_opening = false;
            }
            if let Ok((handle, view_entity)) = opened {
                let (
                    latest_state,
                    pending_cfm,
                    pending_prefs,
                    pending_dock,
                    pending_rect,
                    tray_alive,
                ) = if cx.has_global::<CompanionAppState>() {
                    let st = cx.global_mut::<CompanionAppState>();
                    st.sidebar_window = Some(handle);
                    st.sidebar_view = Some(view_entity.clone());
                    st.vm.sidebar_visible = true;
                    let vm = st.vm.clone();
                    let tray_alive = if let Some(t) = st.tray.as_mut() {
                        t.update(&vm);
                        true
                    } else {
                        false
                    };
                    let mut latest = st.last_state.clone();
                    let open_ts = now_ms();
                    if latest.active_confirmation_detail.is_some() {
                        latest.modal_opened_at_ms = open_ts;
                    }
                    // Start the 400ms anti-misclick confirmation disarm timer when the window
                    // actually appears on screen (except static driver screenshot captures where
                    // `CALLYARD_DRIVER_KEEP_DISARM` is unset so armed `Review` buttons render cleanly).
                    #[cfg(feature = "driver")]
                    let rearm_confirmations_on_open =
                        env::var("CALLYARD_DRIVER_MOCK_SNAPSHOT").is_err()
                            || env::var("CALLYARD_DRIVER_KEEP_DISARM").is_ok_and(|v| v == "1");
                    #[cfg(not(feature = "driver"))]
                    let rearm_confirmations_on_open = true;
                    if rearm_confirmations_on_open {
                        for row in &mut latest.attention_rows {
                            if matches!(row.kind, state::AttentionKind::Confirmation(_)) {
                                row.first_seen_ms = open_ts;
                                latest.attention_first_seen.insert(row.key.clone(), open_ts);
                            }
                        }
                    }
                    #[cfg(feature = "driver")]
                    if env::var("CALLYARD_DRIVER_MOCK_SNAPSHOT").is_ok() {
                        for p in &mut latest.traffic_pulses {
                            p.started_at_ms = open_ts;
                        }
                    }
                    let open_prefs = st.pending_open_preferences;
                    st.pending_open_preferences = false;
                    let open_dock = st.pending_open_dock_modal;
                    st.pending_open_dock_modal = false;
                    let rect = st.pending_sidebar_rect.take();
                    (
                        Some(latest),
                        st.pending_confirmation_detail_id.take(),
                        open_prefs,
                        open_dock,
                        rect,
                        tray_alive,
                    )
                } else {
                    (None, None, false, false, None, false)
                };
                if let Some(latest) = latest_state {
                    let reply_refresh_sid = match &latest.composer_mode {
                        state::ComposerMode::ReplyTo { short_id, .. }
                            if latest.recipient_preview.is_none() && !latest.preview_failed =>
                        {
                            Some(short_id.clone())
                        }
                        _ => None,
                    };
                    let needs_new_msg_preview = matches!(
                        latest.composer_mode,
                        state::ComposerMode::NewMessage { .. }
                    ) && !latest.target_tokens.is_empty()
                        && latest.recipient_preview.is_none()
                        && !latest.preview_failed;
                    view_entity.update(cx, |this, cx| {
                        this.state = latest;
                        this.apply_theme_and_font(cx);
                        // Mode-aware preview restore after hide/reopen (`M1`).
                        if let Some(sid) = reply_refresh_sid {
                            this.refresh_reply_preview(sid, cx);
                        } else if needs_new_msg_preview {
                            this.refresh_recipient_preview(cx);
                        }
                        this.ensure_burst_ticker(cx);
                        cx.notify();
                    });
                }
                if let Some(cid) = pending_cfm {
                    view_entity.update(cx, |this, cx| {
                        this.open_confirmation_detail(cid, cx);
                    });
                }
                let always_on_top = cx.has_global::<CompanionAppState>()
                    && cx.global::<CompanionAppState>().last_state.always_on_top;
                panel_macos::configure_active_sidebar_panel_from_appkit(always_on_top);
                let is_docked = cx.has_global::<CompanionAppState>()
                    && cx.global::<CompanionAppState>().docking.status().mode.is_docked();
                panel_macos::set_sidebar_window_resizable(!is_docked);
                if let Some(rect) = pending_rect {
                    let displays = panel_macos::current_displays();
                    let ph = panel_macos::primary_display_height(&displays);
                    let _ = apply_sidebar_frame_and_sync_bounds(rect, ph, cx);
                }
                sync_dock_policy_and_icon(cx);
                // Report GPUI internal input focus handle attachment and OS key-window active state
                // honestly as separate signals without overclaiming OS key focus or IME (`Opus M-1`).
                let (gpui_focus_attached, os_window_active) = handle
                    .update(cx, |_, window, cx| {
                        let attached = view_entity.update(cx, |this, cx| {
                            this.composer_input.update(cx, |inp, cx| inp.focus(window, cx));
                            this.composer_input.read(cx).focus_handle(cx).is_focused(window)
                        });
                        // Astra R7 M2.2 + L1.1: route deferred tray `Preferences…` through the
                        // exact same `open_settings(window, cx)` path (clears any stale palette,
                        // refreshes OS fonts + app cache, resyncs theme, and focuses modal trap!).
                        if pending_prefs {
                            view_entity.update(cx, |this, cx| {
                                this.open_settings(window, cx);
                            });
                        } else if pending_dock {
                            view_entity.update(cx, |this, cx| {
                                this.open_dock_modal(window, cx);
                            });
                        }
                        (attached, window.is_window_active())
                    })
                    .unwrap_or((false, false));
                eprintln!(
                    "companion_lifecycle: event=sidebar_opened policy={} tray_alive={tray_alive} gpui_input_focus_attached={gpui_focus_attached} os_window_active={os_window_active}",
                    panel_macos::live_activation_policy_name().unwrap_or("unknown")
                );
            }
        });
    })
    .detach();
}

fn close_sliver_window(cx: &mut App) {
    let existing = if cx.has_global::<CompanionAppState>() {
        let st = cx.global_mut::<CompanionAppState>();
        st.sliver_view = None;
        st.sliver_window.take()
    } else {
        None
    };
    if let Some(win) = existing {
        // Astra H2: If `win.update` fails because this window is currently executing an event
        // handler (temporarily removed from GPUI's window map), defer removal onto the next tick
        // instead of discarding the error and orphaning the native window!
        if win
            .update(cx, |_, window, _| {
                window.remove_window();
            })
            .is_err()
        {
            cx.defer(move |cx| {
                let _ = win.update(cx, |_, window, _| {
                    window.remove_window();
                });
                eprintln!("companion_lifecycle: event=sliver_closed via=deferred");
            });
        } else {
            eprintln!("companion_lifecycle: event=sliver_closed via=direct");
        }
        if cx.has_global::<CompanionAppState>() {
            let st = cx.global_mut::<CompanionAppState>();
            st.vm.sliver_visible = false;
            let vm = st.vm.clone();
            if let Some(t) = st.tray.as_mut() {
                t.update(&vm);
            }
        }
    }
}

fn open_or_position_sliver_window(cx: &mut App, target_rect: ScreenRect) {
    let displays = panel_macos::current_displays();
    let ph = panel_macos::primary_display_height(&displays);
    if cx.has_global::<CompanionAppState>()
        && cx.global::<CompanionAppState>().sliver_window.is_some()
    {
        let _ = apply_sliver_frame_and_sync_bounds(target_rect, ph, cx);
        sync_sliver_view(cx);
        return;
    }
    toggle_sliver_window(cx, Some(target_rect));
}

#[allow(clippy::too_many_lines)]
fn toggle_sliver_window(cx: &mut App, target_rect: Option<ScreenRect>) {
    if cx.has_global::<CompanionAppState>() && cx.global::<CompanionAppState>().sliver_opening {
        return;
    }
    let existing = if cx.has_global::<CompanionAppState>() {
        let st = cx.global_mut::<CompanionAppState>();
        st.sliver_view = None;
        st.sliver_window.take()
    } else {
        None
    };
    if let Some(win) = existing {
        let _ = win.update(cx, |_, window, _| {
            window.remove_window();
        });
        if cx.has_global::<CompanionAppState>() {
            let st = cx.global_mut::<CompanionAppState>();
            st.vm.sliver_visible = false;
            let vm = st.vm.clone();
            if let Some(t) = st.tray.as_mut() {
                t.update(&vm);
            }
        }
        return;
    }

    if cx.has_global::<CompanionAppState>() {
        cx.global_mut::<CompanionAppState>().sliver_opening = true;
    }
    let sliver_init = if cx.has_global::<CompanionAppState>() {
        SliverView::from_state(&cx.global::<CompanionAppState>().last_state)
    } else {
        SliverView::from_state(&CompanionState::default())
    };
    let rect = target_rect.unwrap_or_else(|| {
        let displays = panel_macos::current_displays();
        let disp = displays
            .first()
            .cloned()
            .unwrap_or_else(DisplayInfo::fallback_primary);
        compute_sliver_frame(None, DockMode::Floating, &disp)
    });
    #[allow(clippy::cast_possible_truncation)]
    let bounds = Bounds::new(
        gpui_kit::Point::new(px(rect.x as f32), px(rect.y as f32)),
        Size::new(px(rect.width as f32), px(rect.height as f32)),
    );
    let opts = WindowOptions {
        window_bounds: Some(WindowBounds::Windowed(bounds)),
        titlebar: None,
        kind: WindowKind::PopUp,
        focus: false,
        show: true,
        is_movable: false,
        is_resizable: false,
        ..WindowOptions::default()
    };
    let task = gpui_kit::open_window(opts, cx, move |window, cx| {
        window.on_window_should_close(cx, move |_window, cx| {
            if cx.has_global::<CompanionAppState>() {
                let st = cx.global_mut::<CompanionAppState>();
                st.sliver_window = None;
                st.sliver_view = None;
                st.vm.sliver_visible = false;
                let vm = st.vm.clone();
                if let Some(t) = st.tray.as_mut() {
                    t.update(&vm);
                }
            }
            true
        });
        cx.new(|_| sliver_init)
    });
    cx.spawn(async move |cx| {
        let opened = task.await;
        cx.update(|cx| {
            if cx.has_global::<CompanionAppState>() {
                cx.global_mut::<CompanionAppState>().sliver_opening = false;
            }
            if let Ok((handle, view)) = opened {
                let panel_cfg = panel_macos::configure_active_sliver_panel_from_appkit();
                let displays = panel_macos::current_displays();
                let ph = panel_macos::primary_display_height(&displays);
                let tray_alive = if cx.has_global::<CompanionAppState>() {
                    let st = cx.global_mut::<CompanionAppState>();
                    st.sliver_window = Some(handle);
                    st.sliver_view = Some(view);
                    st.vm.sliver_visible = true;
                    let vm = st.vm.clone();
                    if let Some(t) = st.tray.as_mut() {
                        t.update(&vm);
                        true
                    } else {
                        false
                    }
                } else {
                    false
                };
                let _ = apply_sliver_frame_and_sync_bounds(rect, ph, cx);
                sync_dock_policy_and_icon(cx);
                eprintln!(
                    "companion_lifecycle: event=sliver_opened panel={} policy={} tray_alive={tray_alive}",
                    panel_cfg.as_deref().unwrap_or("unconfigured"),
                    panel_macos::live_activation_policy_name().unwrap_or("unknown")
                );
            }
        });
    })
    .detach();
}

#[allow(clippy::too_many_lines)]
fn main() {
    #[cfg(target_os = "macos")]
    install_sigusr1_toggle_handler();

    let app = gpui_kit::application().with_assets(gpui_kit::assets::Assets);
    app.on_reopen(|cx: &mut App| {
        eprintln!(
            "companion_lifecycle: event=app_reopen policy={}",
            panel_macos::live_activation_policy_name().unwrap_or("unknown")
        );
        panel_macos::kickstart_daemon_if_installed(client::broker_socket_path());
        if cx.has_global::<CompanionAppState>() {
            let reloaded = CompanionConfig::load();
            let view_opt = {
                let st = cx.global_mut::<CompanionAppState>();
                st.stream_handle.request_reconnect();
                st.last_state.show_in_dock = reloaded.show_in_dock;
                let vm = st
                    .last_state
                    .to_tray_view_model(st.sidebar_window.is_some(), st.sliver_window.is_some());
                st.vm = vm.clone();
                if let Some(t) = st.tray.as_mut() {
                    t.update(&vm);
                }
                st.sidebar_view.clone()
            };
            if let Some(view) = view_opt {
                view.update(cx, |this, cx| {
                    this.state.show_in_dock = reloaded.show_in_dock;
                    cx.notify();
                });
            }
        }
        open_or_show_sidebar_window(cx, true);
        sync_dock_policy_and_icon(cx);
    });
    app.run(|cx: &mut App| {
        let cfg = CompanionConfig::load();
        panel_macos::apply_activation_policy(cx, cfg.show_in_dock);
        gpui_kit::init(cx);
        register_keybindings(cx);
        let startup_fonts = cfg
            .ui_font_family
            .as_ref()
            .map(|_| enumerate_user_font_families(cx));
        let (startup_font, _) =
            resolve_active_ui_font(cfg.ui_font_family.as_deref(), startup_fonts.as_deref());
        cfg.theme.apply_gpui_theme(&startup_font, cx);
        let reduce_motion = panel_macos::os_reduce_motion_enabled();
        let mut init_state = CompanionState::new(cfg.theme, reduce_motion);
        init_state.apply_config(&cfg, now_ms());

        // Strictly debug-driver-only (`--features driver`, 0 bytes in signed release bundles!)
        // read-only snapshot fixture hook for automated Metal screenshot & AccessKit testing.
        #[cfg(feature = "driver")]
        let driver_mock_loaded = if let Ok(mock_path) = env::var("CALLYARD_DRIVER_MOCK_SNAPSHOT")
            && !mock_path.trim().is_empty()
            && let Ok(raw) = std::fs::read_to_string(&mock_path)
            && let Ok(snap) = serde_json::from_str::<callyard_protocol::WatchSnapshot>(&raw)
        {
            let seed_events = snap.recent_events.clone();
            let ts_now = now_ms();
            // Keep real live timestamp when `CALLYARD_DRIVER_KEEP_DISARM=1` so the interactive
            // disarm test can prove BOTH sides of the 400ms transition (`M12`); otherwise
            // backdate `first_seen_ms` for static populated screenshots (`R2-Low14`).
            let keep_disarm = env::var("CALLYARD_DRIVER_KEEP_DISARM").is_ok_and(|v| v == "1");
            let apply_ts = if keep_disarm {
                ts_now
            } else {
                ts_now.saturating_sub(600)
            };
            init_state.apply_snapshot(
                snap,
                vec!["groups_v1".into(), "companion_auth_v1".into()],
                SnapshotSyncMode::InitialConnect,
                apply_ts,
                wall_secs(),
            );
            for ev in &seed_events {
                init_state.record_traffic_pulse(ev, ts_now);
            }
            // Optional driver-only confirmation detail modal fixture for verifying BOTH sides of
            // the 400ms disarm boundary on actual `Approve` and `Deny` controls (`M10`).
            if env::var("CALLYARD_DRIVER_MOCK_MODAL").is_ok_and(|v| v == "1") {
                init_state.active_confirmation_detail =
                    Some(callyard_protocol::ConfirmationDetailView {
                        confirmation_id: "cfm-live-1".to_string(),
                        action_kind: "guardrails".to_string(),
                        binding_sha256: "deadbeef0123456789abcdef".to_string(),
                        status: "pending".to_string(),
                        initiator_surface: "outside_terminal".to_string(),
                        approver_surface: None,
                        display_summary:
                            "Switch guardrails to yolo mode for operator confirmation test"
                                .to_string(),
                        display_json: Some(serde_json::json!({
                            "mode": "yolo",
                            "complete": true
                        })),
                        created_at: wall_secs(),
                        expires_at: wall_secs() + 600,
                    });
                init_state.modal_opened_at_ms = ts_now;
            }
            true
        } else {
            false
        };
        #[cfg(not(feature = "driver"))]
        let driver_mock_loaded = false;

        let client = CompanionClient::default();
        let (stream_handle_raw, daemon_rx) = if driver_mock_loaded {
            let (h, rx) =
                spawn_daemon_stream(CompanionClient::new("/nonexistent/driver.sock".into()));
            h.shutdown();
            (h, rx)
        } else {
            spawn_daemon_stream(client.clone())
        };
        let stream_handle = Arc::new(stream_handle_raw);
        let displays = panel_macos::current_displays();
        let mut docking_backend =
            docking_macos::create_platform_docking_backend(cfg.last_trusted_binary_stamp.as_deref());
        docking_backend.update_displays(displays.clone());

        // Record binary stamp whenever macOS Accessibility is trusted so future ad-hoc rebuilds
        // detect stale TCC grants automatically (`M4.5b-01`).
        if docking_backend.accessibility_trust().is_trusted()
            && let Some(stamp) = panel_macos::current_binary_stamp()
            && cfg.last_trusted_binary_stamp.as_deref() != Some(stamp.as_str())
        {
            let mut updated_cfg = cfg.clone();
            updated_cfg.last_trusted_binary_stamp = Some(stamp);
            let _ = updated_cfg.save();
        }

        // Ownership-aware crash-safe frame recovery (`M4.5b-02`, `R2-H2`, `R2-H3`): if a previous
        // Companion session crashed while docked, auto-restore ONLY if target identity + managed
        // geometry match; NEVER delete `managed_dock` on `Err` or off-screen/minimized windows!
        if let Some(ref rec) = cfg.managed_dock {
            if rec.collapsed {
                let _ = persist_managed_dock_record(None);
            } else {
                match docking_backend.restore_managed_record(rec, false) {
                    Ok(RestoreOutcome::Restored | RestoreOutcome::WindowGone) => {
                        let _ = persist_managed_dock_record(None);
                    }
                    Ok(RestoreOutcome::SkippedUserMoved) => {
                        // Keep `managed_dock` on disk; `ManualRecoverySuggested` emitted by the
                        // backend will surface the non-destructive recovery banner.
                    }
                    Ok(RestoreOutcome::DeferredNotRestorableNow) => {
                        init_state.pending_recovery = Some((
                            format!(
                                "{} is full-screen or hidden; original window frame preserved for manual recovery.",
                                rec.app_id
                            ),
                            rec.clone(),
                        ));
                    }
                    Err(err) => {
                        init_state.pending_recovery = Some((err, rec.clone()));
                    }
                }
            }
        }
        init_state.dock_status = docking_backend.status();
        init_state.attachable_windows = docking_backend.enumerate_windows();

        #[cfg(feature = "driver")]
        if let Ok(mock_dock) = env::var("CALLYARD_DRIVER_MOCK_DOCK") {
            match mock_dock.trim() {
                "stale_grant" => {
                    init_state.dock_status.trust = docking::AccessibilityTrust::StaleGrant {
                        last_trusted_stamp: "prev-build".to_string(),
                        current_stamp: "cur-build".to_string(),
                    };
                    init_state.dock_modal_open = true;
                    init_state.pending_recovery = Some((
                        "cmux was manually moved since last dock; keep current or restore."
                            .to_string(),
                        docking::ManagedDockRecord {
                            app_id: "com.cmuxterm.app".to_string(),
                            pid: 1001,
                            pid_start_time: 1000,
                            window_id: 501,
                            display_id: 1,
                            side: DockMode::DockedLeft,
                            original_frame: ScreenRect::new(0.0, 38.0, 1512.0, 884.0),
                            last_applied_frame: ScreenRect::new(380.0, 38.0, 1132.0, 884.0),
                            last_observed_frame: ScreenRect::new(380.0, 38.0, 1132.0, 884.0),
                            docking_gen: 2,
                            collapsed: false,
                            user_repositioned: false,
                        },
                    ));
                }
                "docked_left" => {
                    init_state.dock_status.trust = docking::AccessibilityTrust::Trusted;
                    init_state.dock_status.mode = DockMode::DockedLeft;
                    init_state.dock_status.attached_window_id = Some(501);
                    init_state.dock_status.attached_host_label = Some("cmux — callyard".to_string());
                }
                _ => {}
            }
        }

        let (hotkeys, hotkey_rx) =
            GlobalHotkeyManager::init(cfg.global_hotkey.as_deref(), &cfg.saved_layouts);
        init_state
            .global_hotkey_label
            .clone_from(&hotkeys.summary().toggle_label);
        init_state
            .hotkey_errors
            .clone_from(&hotkeys.summary().errors);
        let trust_tag = match &init_state.dock_status.trust {
            docking::AccessibilityTrust::Trusted => "trusted",
            docking::AccessibilityTrust::StaleGrant { .. } => "stale_grant",
            docking::AccessibilityTrust::Denied => "denied",
            docking::AccessibilityTrust::UnsupportedPlatform => "unsupported",
        };
        eprintln!(
            "companion_lifecycle: event=dock_init trust={trust_tag} displays={} attachable_windows={} hotkey_registered={} hotkey_label={}",
            displays.len(),
            init_state.attachable_windows.len(),
            hotkeys.summary().registered_count,
            init_state.global_hotkey_label.as_deref().unwrap_or("off"),
        );

        let initial_vm = init_state.to_tray_view_model(true, false);

        let (tray_opt, tray_rx_opt) = match NativeSystemTray::init(initial_vm.clone()) {
            Ok((t, rx)) => (Some(t), Some(rx)),
            Err(err) => {
                eprintln!("callyard-companion: tray init error: {err}");
                (None, None)
            }
        };

        // Astra H3: Isolate mock-driver sessions with a no-op lifecycle backend so automated
        // driver captures NEVER touch the host's live LaunchAgent!
        struct NoopMockDaemonLifecycle;
        impl panel_macos::DaemonLifecycleBackend for NoopMockDaemonLifecycle {
            fn probe_status(&self) -> DaemonLaunchdState {
                DaemonLaunchdState::Running { pid: Some(1) }
            }
            fn start_daemon(&self, _: &std::path::Path) -> Result<DaemonLaunchdState, String> {
                Err("Daemon lifecycle controls are disabled in mock driver mode.".to_string())
            }
            fn restart_daemon(&self, _: &std::path::Path) -> Result<DaemonLaunchdState, String> {
                Err("Daemon lifecycle controls are disabled in mock driver mode.".to_string())
            }
            fn stop_daemon(&self, _: &std::path::Path) -> Result<DaemonLaunchdState, String> {
                Err("Daemon lifecycle controls are disabled in mock driver mode.".to_string())
            }
        }

        let daemon_lifecycle: Arc<dyn panel_macos::DaemonLifecycleBackend> = if driver_mock_loaded {
            Arc::new(NoopMockDaemonLifecycle)
        } else {
            Arc::new(panel_macos::PlatformDaemonLifecycle)
        };

        cx.set_global(CompanionAppState {
            tray: tray_opt,
            vm: initial_vm,
            docking: docking_backend,
            daemon_lifecycle: Arc::clone(&daemon_lifecycle),
            lifecycle_gen: 0,
            last_frontmost_pid: None,
            auto_paired_for_nonempty_yard: false,
            auto_pair_in_flight: false,
            auto_pair_generation: 0,
            user_cleared_host_pair: false,
            hotkeys,
            displays,
            stream_handle: Arc::clone(&stream_handle),
            client,
            sidebar_window: None,
            sidebar_view: None,
            sidebar_opening: false,
            sliver_window: None,
            sliver_view: None,
            sliver_opening: false,
            pending_confirmation_detail_id: None,
            pending_open_preferences: false,
            pending_open_dock_modal: false,
            pending_sidebar_rect: None,
            cached_fonts: startup_fonts,
            last_state: init_state,
            #[cfg(test)]
            config_override_path: None,
        });

        // Ordered startup daemon probe + auto-kickstart (Astra M3 + M4):
        // handles both Stopped and loaded-but-idle (`Running { pid: None }`), serializes via
        // `lifecycle_gen` / `busy` so a user's early Stop can never be undone, and surfaces
        // real startup failures instead of discarding them!
        if !driver_mock_loaded {
            let startup_backend = Arc::clone(&daemon_lifecycle);
            let startup_stream = Arc::clone(&stream_handle);
            let broker_sock = client::broker_socket_path();
            cx.spawn(async move |cx| {
                let probed = cx
                    .background_executor()
                    .spawn({
                        let b = Arc::clone(&startup_backend);
                        async move { b.probe_status() }
                    })
                    .await;
                let needs_kickstart = matches!(
                    probed,
                    DaemonLaunchdState::Stopped | DaemonLaunchdState::Running { pid: None }
                );
                let sock_reachable = std::os::unix::net::UnixStream::connect(&broker_sock).is_ok();
                let should_start = cx.update(|cx| {
                    if !cx.has_global::<CompanionAppState>() {
                        return false;
                    }
                    let st = cx.global_mut::<CompanionAppState>();
                    if st.lifecycle_gen != 0 || st.last_state.daemon_lifecycle_busy.is_some() {
                        return false;
                    }
                    st.last_state.daemon_launchd_state = probed.clone();
                    if needs_kickstart && !sock_reachable {
                        st.lifecycle_gen = st.lifecycle_gen.wrapping_add(1);
                        st.last_state.daemon_lifecycle_busy =
                            Some("Starting daemon…".to_string());
                        sync_daemon_lifecycle_state_to_ui(cx);
                        true
                    } else {
                        sync_daemon_lifecycle_state_to_ui(cx);
                        false
                    }
                });
                if should_start {
                    let start_res = cx
                        .background_executor()
                        .spawn(async move { startup_backend.start_daemon(&broker_sock) })
                        .await;
                    cx.update(|cx| {
                        if !cx.has_global::<CompanionAppState>() {
                            return;
                        }
                        {
                            let st = cx.global_mut::<CompanionAppState>();
                            st.lifecycle_gen = st.lifecycle_gen.wrapping_add(1);
                            st.last_state.daemon_lifecycle_busy = None;
                        }
                        match start_res {
                            Ok(running) => {
                                cx.global_mut::<CompanionAppState>()
                                    .last_state
                                    .daemon_launchd_state = running;
                                startup_stream.request_reconnect();
                                sync_daemon_lifecycle_state_to_ui(cx);
                            }
                            Err(err) => {
                                set_notice_and_sync(
                                    NoticeLevel::Warning,
                                    format!("Auto-start daemon failed: {err}"),
                                    None,
                                    cx,
                                );
                                sync_daemon_lifecycle_state_to_ui(cx);
                                spawn_probe_daemon_launchd_status(cx);
                            }
                        }
                    });
                }
            })
            .detach();
        }

        // Background loop draining live UDS snapshots, stream packets & POSIX SIGUSR1 toggle.
        cx.spawn(async move |cx| {
            loop {
                #[cfg(target_os = "macos")]
                if SIGUSR1_TOGGLE_SIDEBAR.swap(false, Ordering::AcqRel) {
                    let has_sidebar = cx.update(|cx| {
                        cx.has_global::<CompanionAppState>()
                            && cx.global::<CompanionAppState>().sidebar_window.is_some()
                    });
                    if has_sidebar {
                        // Exercise macOS AppKit's REAL `performClose:` -> `windowShouldClose:`
                        // -> GPUI `on_window_should_close` delegate path OUTSIDE any `cx.update`
                        // borrow so GPUI's re-entrant `AsyncWindowContext::update` executes cleanly (`M10` / `M-5`)!
                        if !panel_macos::perform_native_close_sidebar_window() {
                            cx.update(|cx| {
                                open_or_show_sidebar_window(cx, false);
                            });
                        }
                    } else {
                        cx.update(|cx| {
                            open_or_show_sidebar_window(cx, true);
                        });
                    }
                }
                let mut updates = Vec::new();
                while let Ok(u) = daemon_rx.try_recv() {
                    updates.push(u);
                }
                if !updates.is_empty() {
                    cx.update(|cx| {
                        if !cx.has_global::<CompanionAppState>() {
                            return;
                        }
                        let view_opt = cx.global::<CompanionAppState>().sidebar_view.clone();
                        let now = now_ms();
                        let wsecs = wall_secs();
                        let prev_connected = matches!(
                            cx.global::<CompanionAppState>().last_state.connection,
                            ConnectionState::Connected
                        );
                        if let Some(view) = view_opt {
                            view.update(cx, |this, cx| {
                                for upd in &updates {
                                    match upd {
                                        DaemonUpdate::Snapshot {
                                            snapshot,
                                            capabilities,
                                            sync_mode,
                                        } => {
                                            this.state.apply_snapshot(
                                                (**snapshot).clone(),
                                                capabilities.clone(),
                                                *sync_mode,
                                                now,
                                                wsecs,
                                            );
                                        }
                                        DaemonUpdate::Packet(pkt) => {
                                            this.state.apply_packet(pkt.clone(), now);
                                        }
                                        DaemonUpdate::UntrustedOrRevoked { reason } => {
                                            this.state.set_untrusted(reason.clone());
                                        }
                                        DaemonUpdate::Offline { reason } => {
                                            this.state.set_offline(reason.clone());
                                        }
                                    }
                                }
                                this.ensure_burst_ticker(cx);
                                this.sync_tray(cx);
                                cx.notify();
                            });
                        } else {
                            let st = cx.global_mut::<CompanionAppState>();
                            for upd in updates {
                                match upd {
                                    DaemonUpdate::Snapshot {
                                        snapshot,
                                        capabilities,
                                        sync_mode,
                                    } => {
                                        st.last_state.apply_snapshot(
                                            *snapshot,
                                            capabilities,
                                            sync_mode,
                                            now,
                                            wsecs,
                                        );
                                    }
                                    DaemonUpdate::Packet(pkt) => {
                                        st.last_state.apply_packet(pkt, now);
                                    }
                                    DaemonUpdate::UntrustedOrRevoked { reason } => {
                                        st.last_state.set_untrusted(reason);
                                    }
                                    DaemonUpdate::Offline { reason } => {
                                        st.last_state.set_offline(reason);
                                    }
                                }
                            }
                            let vm = st.last_state.to_tray_view_model(
                                st.sidebar_window.is_some(),
                                st.sliver_window.is_some(),
                            );
                            st.vm = vm.clone();
                            if let Some(t) = st.tray.as_mut() {
                                t.update(&vm);
                            }
                            // H8: Keep collapsed sliver beacon & traffic ticks live even while
                            // sidebar view is closed!
                            sync_sliver_view(cx);
                            sync_dock_policy_and_icon(cx);
                        }
                        let now_connected = matches!(
                            cx.global::<CompanionAppState>().last_state.connection,
                            ConnectionState::Connected
                        );
                        if prev_connected != now_connected {
                            if !now_connected {
                                let st = cx.global_mut::<CompanionAppState>();
                                st.auto_pair_in_flight = false;
                                st.auto_pair_generation = st.auto_pair_generation.wrapping_add(1);
                            }
                            spawn_probe_daemon_launchd_status(cx);
                        }
                        if now_connected {
                            maybe_auto_pair_first_joined_member(cx);
                        }
                    });
                }

                // Surface Companion alongside its paired/docked harness host app whenever that
                // host app gains focus (zero Accessibility permission required, normal z-order!).
                cx.update(poll_frontmost_host_surface);

                // H8: Decay active sliver traffic ticks smoothly while collapsed (zero idle CPU
                // once all traffic pulses have finished decaying!).
                cx.update(|cx| {
                    if !cx.has_global::<CompanionAppState>() {
                        return;
                    }
                    let needs_decay = {
                        let st = cx.global::<CompanionAppState>();
                        if st.sliver_view.is_none() || st.last_state.traffic_pulses.is_empty() {
                            false
                        } else {
                            let now = now_ms();
                            let red = st.last_state.reduce_motion;
                            st.last_state.traffic_pulses.iter().any(|p| {
                                let dur = p.duration_ms.max(350);
                                let ttl = if red { dur + 100 } else { dur + 700 };
                                now.saturating_sub(p.started_at_ms) <= ttl
                            })
                        }
                    };
                    if needs_decay {
                        sync_sliver_view(cx);
                    }
                });

                // Drain dedicated AX CFRunLoop worker events (`M4.5b-02`, `M4.5b-03`).
                cx.update(|cx| {
                    if !cx.has_global::<CompanionAppState>() {
                        return;
                    }
                    let dock_events = cx.global_mut::<CompanionAppState>().docking.drain_events();
                    if !dock_events.is_empty() {
                        let displays = panel_macos::current_displays();
                        let ph = panel_macos::primary_display_height(&displays);
                        for ev in dock_events {
                            let cur_status = cx.global::<CompanionAppState>().docking.status();
                            match ev {
                                DockEvent::ResizeApplied {
                                    window_id,
                                    docking_gen,
                                    target_host_frame,
                                    observed_host_frame,
                                    companion_frame,
                                    display_id,
                                    user_repositioned,
                                } => {
                                    // Claude L1 + Astra H3 + R2-L4: Verify event matches active
                                    // docked window, sync GPUI bounds, and persist actual
                                    // post-snap `observed_host_frame` ONLY when user has not
                                    // manually moved the host!
                                    if !cur_status.mode.is_docked()
                                        || cur_status.collapsed_to_sliver
                                        || cur_status.attached_window_id != Some(window_id)
                                        || docking_gen < cur_status.docking_gen
                                    {
                                        continue;
                                    }
                                    let _ = apply_sidebar_frame_and_sync_bounds(
                                        companion_frame,
                                        ph,
                                        cx,
                                    );
                                    let mut cfg = load_companion_config_for_app(cx);
                                    if let Some(ref mut rec) = cfg.managed_dock
                                        && rec.window_id == window_id
                                    {
                                        rec.last_applied_frame = target_host_frame;
                                        if user_repositioned {
                                            rec.user_repositioned = true;
                                        } else {
                                            rec.last_observed_frame = observed_host_frame;
                                        }
                                        rec.display_id = display_id;
                                        rec.docking_gen = docking_gen;
                                        let _ = save_companion_config_for_app(&cfg, cx);
                                    }
                                }
                                DockEvent::ResizeFailed {
                                    window_id,
                                    docking_gen,
                                    target_host_frame,
                                    observed_host_frame,
                                    companion_frame,
                                    display_id,
                                    user_repositioned,
                                    observer_active,
                                    reason,
                                } => {
                                    if cur_status.mode.is_docked()
                                        && cur_status.attached_window_id == Some(window_id)
                                    {
                                        if observer_active {
                                            if !cur_status.collapsed_to_sliver
                                                && let Some(cf) = companion_frame
                                            {
                                                let _ = apply_sidebar_frame_and_sync_bounds(
                                                    cf, ph, cx,
                                                );
                                            }
                                            let mut cfg = load_companion_config_for_app(cx);
                                            if let Some(ref mut rec) = cfg.managed_dock
                                                && rec.window_id == window_id
                                            {
                                                rec.last_applied_frame = target_host_frame;
                                                if user_repositioned {
                                                    rec.user_repositioned = true;
                                                } else {
                                                    rec.last_observed_frame = observed_host_frame;
                                                }
                                                if let Some(did) = display_id {
                                                    rec.display_id = did;
                                                }
                                                rec.docking_gen = docking_gen;
                                                let _ = save_companion_config_for_app(&cfg, cx);
                                            }
                                        }
                                        set_notice_and_sync(
                                            NoticeLevel::Warning,
                                            format!(
                                                "Host window resize failed ({reason}); recovery record preserved."
                                            ),
                                            None,
                                            cx,
                                        );
                                    }
                                }
                                DockEvent::HostGeometryChanged {
                                    window_id,
                                    observed_host_frame,
                                    companion_frame,
                                    sliver_frame,
                                    display_id,
                                    is_managed_echo,
                                    user_repositioned,
                                } => {
                                    if !cur_status.mode.is_docked()
                                        || cur_status.attached_window_id != Some(window_id)
                                    {
                                        continue;
                                    }
                                    if is_managed_echo || user_repositioned {
                                        // R2-L1 + R3-L2: Persist late cell-snap echo OR manual
                                        // user-move flag to disk so crash recovery matches live!
                                        let mut cfg = load_companion_config_for_app(cx);
                                        if let Some(ref mut rec) = cfg.managed_dock
                                            && rec.window_id == window_id
                                        {
                                            let mut changed = false;
                                            if user_repositioned && !rec.user_repositioned {
                                                rec.user_repositioned = true;
                                                changed = true;
                                            }
                                            if is_managed_echo && !rec.user_repositioned {
                                                rec.last_observed_frame = observed_host_frame;
                                                rec.display_id = display_id;
                                                changed = true;
                                            }
                                            if changed {
                                                let _ = save_companion_config_for_app(&cfg, cx);
                                            }
                                        }
                                    }
                                    if cur_status.collapsed_to_sliver {
                                        let _ = apply_sliver_frame_and_sync_bounds(
                                            sliver_frame,
                                            ph,
                                            cx,
                                        );
                                    } else {
                                        let _ = apply_sidebar_frame_and_sync_bounds(
                                            companion_frame,
                                            ph,
                                            cx,
                                        );
                                    }
                                }
                                DockEvent::HostSuspended { window_id, .. } => {
                                    if cur_status.mode.is_docked()
                                        && cur_status.attached_window_id == Some(window_id)
                                    {
                                        panel_macos::set_docked_windows_visible(false, true, true);
                                    }
                                }
                                DockEvent::HostResumed {
                                    window_id,
                                    companion_frame,
                                    sliver_frame,
                                    user_repositioned,
                                    ..
                                } => {
                                    if !cur_status.mode.is_docked()
                                        || cur_status.attached_window_id != Some(window_id)
                                    {
                                        continue;
                                    }
                                    if user_repositioned {
                                        let mut cfg = load_companion_config_for_app(cx);
                                        if let Some(ref mut rec) = cfg.managed_dock
                                            && rec.window_id == window_id
                                            && !rec.user_repositioned
                                        {
                                            rec.user_repositioned = true;
                                            let _ = save_companion_config_for_app(&cfg, cx);
                                        }
                                    }
                                    if cur_status.collapsed_to_sliver {
                                        let _ = apply_sliver_frame_and_sync_bounds(
                                            sliver_frame,
                                            ph,
                                            cx,
                                        );
                                        panel_macos::set_docked_windows_visible(true, false, true);
                                    } else {
                                        let _ = apply_sidebar_frame_and_sync_bounds(
                                            companion_frame,
                                            ph,
                                            cx,
                                        );
                                        panel_macos::set_docked_windows_visible(true, true, false);
                                    }
                                }
                                DockEvent::HostClosed { host_label, .. } => {
                                    let _ = persist_managed_dock_record_for_app(None, cx);
                                    close_sliver_window(cx);
                                    panel_macos::set_sidebar_window_resizable(true);
                                    panel_macos::set_docked_windows_visible(true, true, false);
                                    // M3: Clear docked/auto-docked pairing when the host window
                                    // closes so future first-join sessions can auto-pair cleanly.
                                    {
                                        let st = cx.global_mut::<CompanionAppState>();
                                        if st.last_state.paired_host.as_ref().is_some_and(|p| {
                                            matches!(
                                                p.source,
                                                PairedHostSource::DockedWindow
                                                    | PairedHostSource::AutoDocked { .. }
                                            )
                                        }) {
                                            st.last_state.paired_host = None;
                                            st.auto_paired_for_nonempty_yard = false;
                                            st.auto_pair_in_flight = false;
                                            st.auto_pair_generation =
                                                st.auto_pair_generation.wrapping_add(1);
                                        }
                                    }
                                    sync_window_behavior_to_ui(cx);
                                    // R2-L-c: If the host closed while collapsed to sliver, reopen
                                    // the floating sidebar so the user is never left with zero windows!
                                    if cx.global::<CompanionAppState>().sidebar_window.is_none() {
                                        open_or_show_sidebar_window(cx, true);
                                    }
                                    set_notice_and_sync(
                                        NoticeLevel::Info,
                                        format!("Host window closed ({host_label}); detached to Floating mode."),
                                        None,
                                        cx,
                                    );
                                }
                                DockEvent::ManualRecoverySuggested { reason, record } => {
                                    cx.global_mut::<CompanionAppState>()
                                        .last_state
                                        .pending_recovery = Some((reason, record));
                                }
                                DockEvent::Error(err) => {
                                    set_notice_and_sync(NoticeLevel::Warning, err, None, cx);
                                }
                                _ => {}
                            }
                        }
                        sync_dock_state_to_ui(cx);
                    }

                    // Drain global Carbon hotkey presses (`⌃⌥Space` + layout hotkeys, `M4.5b-02` / `M4.5b-04`).
                    while let Ok(hk_act) = hotkey_rx.try_recv() {
                        match hk_act {
                            HotkeyAction::ToggleCompanion => {
                                // M7: Route through `open_or_show_sidebar_window(cx, false)` so a
                                // minimized docked window unminimizes in one press (with confirmation
                                // re-disarm), while non-minimized docked windows still collapse/expand
                                // to sliver cleanly!
                                open_or_show_sidebar_window(cx, false);
                            }
                            HotkeyAction::ApplyLayout(layout_id) => {
                                handle_dock_ui_command(
                                    DockUiCommand::ApplyLayout { layout_id },
                                    cx,
                                );
                            }
                        }
                    }
                });

                cx.background_executor()
                    .timer(Duration::from_millis(35))
                    .await;
            }
        })
        .detach();

        // Poll tray menu actions cleanly without blocking GPUI's main loop.
        if let Some(rx) = tray_rx_opt {
            cx.spawn(async move |cx| {
                loop {
                    while let Ok(action) = rx.try_recv() {
                        cx.update(|cx| match action {
                            TrayAction::ToggleSidebar => open_or_show_sidebar_window(cx, false),
                            TrayAction::ToggleSliver => {
                                handle_dock_ui_command(DockUiCommand::ToggleCollapseToSliver, cx);
                            }
                            TrayAction::OpenDockingModal => {
                                let (existing_win, existing_view) =
                                    if cx.has_global::<CompanionAppState>() {
                                        let st = cx.global::<CompanionAppState>();
                                        (st.sidebar_window, st.sidebar_view.clone())
                                    } else {
                                        (None, None)
                                    };
                                if let (Some(win), Some(view)) = (existing_win, existing_view) {
                                    open_or_show_sidebar_window(cx, true);
                                    let _ = win.update(cx, |_, window, cx| {
                                        view.update(cx, |this, cx| {
                                            this.open_dock_modal(window, cx);
                                        });
                                    });
                                } else {
                                    if cx.has_global::<CompanionAppState>() {
                                        cx.global_mut::<CompanionAppState>()
                                            .pending_open_dock_modal = true;
                                    }
                                    open_or_show_sidebar_window(cx, true);
                                }
                            }
                            TrayAction::OpenAccessibilitySettings => {
                                handle_dock_ui_command(
                                    DockUiCommand::OpenAccessibilitySettings,
                                    cx,
                                );
                            }
                            TrayAction::DetachDock => {
                                handle_dock_ui_command(
                                    DockUiCommand::Detach {
                                        restore_frame: true,
                                    },
                                    cx,
                                );
                            }
                            TrayAction::ApplyLayout(layout_id) => {
                                handle_dock_ui_command(
                                    DockUiCommand::ApplyLayout { layout_id },
                                    cx,
                                );
                            }
                            TrayAction::OpenPreferences => {
                                let (existing_win, existing_view) =
                                    if cx.has_global::<CompanionAppState>() {
                                        let st = cx.global::<CompanionAppState>();
                                        (st.sidebar_window, st.sidebar_view.clone())
                                    } else {
                                        (None, None)
                                    };
                                if let (Some(win), Some(view)) = (existing_win, existing_view) {
                                    open_or_show_sidebar_window(cx, true);
                                    let _ = win.update(cx, |_, window, cx| {
                                        view.update(cx, |this, cx| {
                                            this.open_settings(window, cx);
                                        });
                                    });
                                } else {
                                    // Deferred path (`Astra R7 M2.2 / L1.1`): queue open_settings
                                    // to run once the new window mounts so stale palette state is
                                    // cleared and OS font list + app cache are refreshed!
                                    if cx.has_global::<CompanionAppState>() {
                                        cx.global_mut::<CompanionAppState>()
                                            .pending_open_preferences = true;
                                    }
                                    open_or_show_sidebar_window(cx, true);
                                }
                            }
                            TrayAction::OpenAttentionItem {
                                id,
                                is_confirmation,
                            } => {
                                // Always raise Sidebar and open full untruncated detail (NEVER blind approve!).
                                // Queue confirmation detail if sidebar is currently hidden/opening (`M3`).
                                let existing_view = if cx.has_global::<CompanionAppState>() {
                                    cx.global::<CompanionAppState>().sidebar_view.clone()
                                } else {
                                    None
                                };
                                if let Some(view) = existing_view {
                                    open_or_show_sidebar_window(cx, true);
                                    if is_confirmation {
                                        view.update(cx, |this, cx| {
                                            this.open_confirmation_detail(id, cx);
                                        });
                                    }
                                } else {
                                    if is_confirmation && cx.has_global::<CompanionAppState>() {
                                        cx.global_mut::<CompanionAppState>()
                                            .pending_confirmation_detail_id = Some(id);
                                    }
                                    open_or_show_sidebar_window(cx, true);
                                }
                            }
                            TrayAction::TogglePause => {
                                if cx.has_global::<CompanionAppState>() {
                                    if let Some(view) =
                                        cx.global::<CompanionAppState>().sidebar_view.clone()
                                    {
                                        view.update(cx, CompanionView::toggle_pause);
                                    } else {
                                        let (client, stream_h, next_paused) = {
                                            let st = cx.global::<CompanionAppState>();
                                            (
                                                st.client.clone(),
                                                Arc::clone(&st.stream_handle),
                                                !st.last_state
                                                    .snapshot
                                                    .as_ref()
                                                    .is_some_and(|s| s.paused),
                                            )
                                        };
                                        cx.spawn(async move |cx| {
                                            let ok = cx
                                                .background_executor()
                                                .spawn(
                                                    async move { client.set_paused(next_paused) },
                                                )
                                                .await
                                                .is_ok();
                                            if ok {
                                                stream_h.request_refresh();
                                            }
                                        })
                                        .detach();
                                    }
                                }
                            }
                            TrayAction::ToggleMute => {
                                if cx.has_global::<CompanionAppState>() {
                                    if let Some(view) =
                                        cx.global::<CompanionAppState>().sidebar_view.clone()
                                    {
                                        view.update(cx, CompanionView::toggle_mute);
                                    } else {
                                        let (client, stream_h, next_muted) = {
                                            let st = cx.global::<CompanionAppState>();
                                            (
                                                st.client.clone(),
                                                Arc::clone(&st.stream_handle),
                                                !st.last_state
                                                    .snapshot
                                                    .as_ref()
                                                    .is_some_and(|s| s.alerts_muted),
                                            )
                                        };
                                        cx.spawn(async move |cx| {
                                            let ok = cx
                                                .background_executor()
                                                .spawn(async move { client.set_mute(next_muted) })
                                                .await
                                                .is_ok();
                                            if ok {
                                                stream_h.request_refresh();
                                            }
                                        })
                                        .detach();
                                    }
                                }
                            }
                            TrayAction::ToggleShowInDock => {
                                if cx.has_global::<CompanionAppState>() {
                                    let mut cfg = CompanionConfig::load();
                                    let next = !cfg.show_in_dock;
                                    cfg.show_in_dock = next;
                                    let save_err = cfg.save().err();
                                    let view_opt = {
                                        let st = cx.global_mut::<CompanionAppState>();
                                        st.last_state.show_in_dock = next;
                                        st.last_state.config_save_error = save_err.clone();
                                        let vm = st.last_state.to_tray_view_model(
                                            st.sidebar_window.is_some(),
                                            st.sliver_window.is_some(),
                                        );
                                        st.vm = vm.clone();
                                        if let Some(t) = st.tray.as_mut() {
                                            t.update(&vm);
                                        }
                                        st.sidebar_view.clone()
                                    };
                                    if let Some(view) = view_opt {
                                        view.update(cx, |this, cx| {
                                            this.state.show_in_dock = next;
                                            this.state.config_save_error = save_err;
                                            cx.notify();
                                        });
                                    }
                                    sync_dock_policy_and_icon(cx);
                                }
                            }
                            TrayAction::SetTheme(theme) => {
                                if cx.has_global::<CompanionAppState>() {
                                    if let Some(view) =
                                        cx.global::<CompanionAppState>().sidebar_view.clone()
                                    {
                                        view.update(cx, |this, cx| this.set_theme(theme, cx));
                                    } else {
                                        let mut cfg = CompanionConfig::load();
                                        let hidden_fonts = cfg
                                            .ui_font_family
                                            .as_ref()
                                            .map(|_| enumerate_user_font_families(cx));
                                        let (resolved_font, _) = resolve_active_ui_font(
                                            cfg.ui_font_family.as_deref(),
                                            hidden_fonts.as_deref(),
                                        );
                                        theme.apply_gpui_theme(&resolved_font, cx);
                                        cfg.theme = theme;
                                        let save_err = cfg.save().err();
                                        let st = cx.global_mut::<CompanionAppState>();
                                        st.last_state.theme = theme;
                                        st.last_state.config_save_error = save_err;
                                        let vm = st.last_state.to_tray_view_model(
                                            st.sidebar_window.is_some(),
                                            st.sliver_window.is_some(),
                                        );
                                        st.vm = vm.clone();
                                        if let Some(t) = st.tray.as_mut() {
                                            t.update(&vm);
                                        }
                                    }
                                }
                            }
                            TrayAction::StartDaemon => {
                                run_daemon_lifecycle_op(DaemonLifecycleOp::Start, cx);
                            }
                            TrayAction::RestartDaemon => {
                                run_daemon_lifecycle_op(DaemonLifecycleOp::Restart, cx);
                            }
                            TrayAction::StopDaemon => {
                                run_daemon_lifecycle_op(DaemonLifecycleOp::Stop, cx);
                            }
                            TrayAction::ReconnectDaemon => {
                                if cx.has_global::<CompanionAppState>() {
                                    cx.global::<CompanionAppState>()
                                        .stream_handle
                                        .request_reconnect();
                                }
                                spawn_probe_daemon_launchd_status(cx);
                            }
                            TrayAction::CopyDiagnostics => {
                                ui::copy_to_clipboard("cyrd doctor");
                                set_notice_and_sync(
                                    NoticeLevel::Info,
                                    "Copied `cyrd doctor` to clipboard.".to_string(),
                                    None,
                                    cx,
                                );
                            }
                            TrayAction::QuitCompanion => {
                                quit_companion_cleanly(cx);
                            }
                            TrayAction::QuitAndStopDaemon => {
                                run_daemon_lifecycle_op(DaemonLifecycleOp::QuitAndStop, cx);
                            }
                        });
                    }
                    cx.background_executor()
                        .timer(Duration::from_millis(40))
                        .await;
                }
            })
            .detach();
        }

        open_or_show_sidebar_window(cx, true);
        if env::var("CALLYARD_COMPANION_OPEN_SLIVER").is_ok_and(|v| v == "1") {
            toggle_sliver_window(cx, None);
        }
    });
}

#[cfg(all(test, feature = "test-support"))]
mod gpui_tests {
    use super::*;
    use callyard_protocol::{
        ConfirmationSummaryView, EventLogEntry, EventStreamPacket, GroupSummary, GuardrailMode,
        IsolationBoundary, MemberSummary, WatchSnapshot,
    };
    use gpui_kit::TestAppContext;
    use gpui_kit::test::TestWindowExt;

    #[allow(clippy::too_many_lines)]
    fn populated_snapshot() -> WatchSnapshot {
        WatchSnapshot {
            machine_id: "tardis".to_string(),
            daemon_gen: 2,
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
                MemberSummary {
                    name: "alpha".to_string(),
                    description: "backend worker".to_string(),
                    status: "active".to_string(),
                    harness: "claude".to_string(),
                    harness_version: "2.1.352".to_string(),
                    sandbox_mode: "sandboxed".to_string(),
                    permission_mode: "default".to_string(),
                    isolation: IsolationBoundary::OsIsolatedWriteConfined,
                    conversation_id: "conv-alpha".to_string(),
                    native_session_id: "sid-alpha".to_string(),
                    membership_epoch: 1,
                    attachment_gen: 1,
                    cwd: "/tmp/ws".to_string(),
                    machine_id: "tardis".to_string(),
                    model: None,
                    git_branch: Some("main".to_string()),
                    attachment_state: "idle".to_string(),
                    joined_at: 1000,
                    last_seen_at: 1000,
                    dnd_until: None,
                    urgent_allowed: false,
                    display_order: 0,
                    group_id: Some("grp-be".to_string()),
                    host_window_hint: None,
                },
                MemberSummary {
                    name: "beta".to_string(),
                    description: "codex worker".to_string(),
                    status: "offline".to_string(),
                    harness: "codex".to_string(),
                    harness_version: "0.179.0".to_string(),
                    sandbox_mode: "sandboxed".to_string(),
                    permission_mode: "default".to_string(),
                    isolation: IsolationBoundary::OsIsolatedWriteConfined,
                    conversation_id: "conv-beta".to_string(),
                    native_session_id: "sid-beta".to_string(),
                    membership_epoch: 1,
                    attachment_gen: 1,
                    cwd: "/tmp/ws".to_string(),
                    machine_id: "tardis".to_string(),
                    model: None,
                    git_branch: None,
                    attachment_state: "detached".to_string(),
                    joined_at: 1000,
                    last_seen_at: 1000,
                    dnd_until: None,
                    urgent_allowed: false,
                    display_order: 1,
                    group_id: Some("grp-be".to_string()),
                    host_window_hint: None,
                },
            ],
            total_members: 2,
            members_truncated: false,
            open_owed: Vec::new(),
            total_open_owed: 0,
            open_owed_truncated: false,
            active_brb: None,
            recent_alerts: Vec::new(),
            alerts_truncated: false,
            recent_events: vec![EventLogEntry {
                seq: 12,
                event_kind: "message_sent".to_string(),
                payload: serde_json::json!({
                    "short_id": "k7q",
                    "sender": "alpha",
                    "sender_conv_id": "conv-alpha",
                    "recipient_conv_ids": ["conv-beta"],
                    "body_preview": "ready to review"
                }),
                created_at: 1010,
            }],
            latest_seq: 12,
            groups: vec![GroupSummary {
                group_id: "grp-be".to_string(),
                name: "backend".to_string(),
                parent_group_id: None,
                display_order: 0,
                revision: 1,
                description: "backend team".to_string(),
                member_conv_ids: vec!["conv-alpha".to_string(), "conv-beta".to_string()],
            }],
            total_groups: 1,
            groups_truncated: false,
            pending_confirmations: vec![ConfirmationSummaryView {
                confirmation_id: "cfm-99".to_string(),
                action_kind: "guardrails".to_string(),
                binding_sha256: "deadbeef".to_string(),
                status: "pending".to_string(),
                initiator_surface: "outside_terminal".to_string(),
                approver_surface: None,
                summary_preview: "set guardrails to yolo".to_string(),
                has_full_detail: true,
                created_at: 1000,
                expires_at: 2000,
            }],
            total_pending_confirmations: 1,
            pending_confirmations_truncated: false,
            operator_mailbox: Vec::new(),
            unread_operator_replies: 0,
            operator_mailbox_truncated: false,
            attention_total_count: 1,
            companion_trusted: true,
        }
    }

    #[gpui_kit::test]
    #[allow(clippy::unused_async)]
    async fn populated_companion_renders_attention_groups_canvas_and_composer(
        cx: &mut TestAppContext,
    ) {
        cx.update(|cx| {
            gpui_kit::init(cx);
            register_keybindings(cx);
        });
        let mut st = CompanionState::new(ThemeId::SwitchboardObsidian, false);
        st.apply_snapshot(
            populated_snapshot(),
            vec!["groups_v1".into()],
            SnapshotSyncMode::InitialConnect,
            1000,
            100,
        );
        st.apply_packet(
            EventStreamPacket::Event(EventLogEntry {
                seq: 13,
                event_kind: "message_sent".to_string(),
                payload: serde_json::json!({
                    "short_id": "m2p",
                    "sender": "callyard operator",
                    "recipient_conv_ids": ["conv-alpha", "conv-beta"],
                    "group_names": ["backend"],
                    "msg_type": 2,
                    "body_preview": "sync check"
                }),
                created_at: 1015,
            }),
            1100,
        );

        let handle = cx.add_window(|window, cx| {
            let view = cx.new(|cx| {
                CompanionView::new(
                    st,
                    CompanionClient::new("/nonexistent/broker.sock".into()),
                    None,
                    None,
                    window,
                    cx,
                )
            });
            gpui_kit::base::Root::new(view, window, cx)
        });

        cx.update_window(handle.into(), |_, window, cx| {
            window.render_frame(cx);
            assert!(window.find("btn-open-settings").visible());
            assert!(window.find("btn-cycle-theme").visible());
            assert!(window.find("btn-open-palette").visible());
            assert!(window.find("btn-new-group").visible());
            assert!(window.find("btn-send-mail").visible());
            assert!(window.find("btn-attn-review-0").visible());
            assert!(window.find("btn-grp-select-grp-be").visible());
            assert!(window.find("btn-mem-select-conv-alpha").visible());
            assert!(window.find("btn-mem-focus-conv-alpha").visible());
            assert!(window.find("btn-toggle-canvas").visible());
        })
        .expect("render populated companion");
    }

    #[gpui_kit::test]
    #[allow(clippy::unused_async, clippy::too_many_lines)]
    async fn precision_ui_scale_default_settings_modal_occlude_and_live_config(
        cx: &mut TestAppContext,
    ) {
        cx.update(|cx| {
            gpui_kit::init(cx);
            register_keybindings(cx);
        });
        let mut st = CompanionState::new(ThemeId::SwitchboardObsidian, false);
        assert!(
            (st.ui_scale - config::DEFAULT_UI_SCALE).abs() < f32::EPSILON,
            "default UI scale should be crisp 0.78 precision HUD"
        );
        assert_eq!(st.canvas_fps, 120);
        st.apply_snapshot(
            populated_snapshot(),
            Vec::new(),
            SnapshotSyncMode::InitialConnect,
            1000,
            100,
        );

        let mut view_holder: Option<Entity<CompanionView>> = None;
        let handle = cx.open_window(Size::new(px(360.0), px(680.0)), |window, cx| {
            let view = cx.new(|cx| {
                CompanionView::new(
                    st,
                    CompanionClient::new("/nonexistent/broker.sock".into()),
                    None,
                    None,
                    window,
                    cx,
                )
            });
            view_holder = Some(view.clone());
            gpui_kit::base::Root::new(view, window, cx)
        });
        let view = view_holder.expect("view captured");
        cx.update_window(handle.into(), |_, window, cx| {
            window.render_frame(cx);
            // Astra M2: Focus Composer first, then open GUI Preferences modal via header gear
            // button -> Composer MUST lose focus immediately!
            view.update(cx, |this, cx| {
                this.composer_input
                    .update(cx, |inp, cx| inp.focus(window, cx));
            });
            window.render_frame(cx);
            assert!(
                view.read(cx)
                    .composer_input
                    .read(cx)
                    .focus_handle(cx)
                    .is_focused(window),
                "precondition: composer_input is focused before opening Preferences"
            );
            window.click("btn-open-settings", cx);
            window.render_frame(cx);
            assert!(view.read(cx).state.settings_open);
            assert!(
                gpui_kit::base::active_focus_trap(window, cx).is_some(),
                "Astra R6 M2: Preferences modal MUST install an active GPUI focus trap"
            );
            assert!(
                !view
                    .read(cx)
                    .composer_input
                    .read(cx)
                    .focus_handle(cx)
                    .is_focused(window),
                "Astra M2: opening Preferences MUST move focus off background composer_input"
            );
            assert!(window.find("btn-scale-preset-100").visible());
            assert!(window.find("btn-fps-120").visible());

            // `.occlude()` on settings modal blocks clicks from reaching `btn-cycle-theme` underneath!
            let theme_before = view.read(cx).state.theme;
            window.click("btn-cycle-theme", cx);
            window.render_frame(cx);
            assert_eq!(view.read(cx).state.theme, theme_before);

            // Clicking `100%` scale preset updates live `ui_scale` immediately!
            window.click("btn-scale-preset-100", cx);
            window.render_frame(cx);
            assert!((view.read(cx).state.ui_scale - 1.0).abs() < f32::EPSILON);

            // Seed installed font list (headless TestTextSystem returns empty list) and verify
            // full UI font picker flow: curated preset -> theme switch preserves font -> browser
            // auto-focuses filter input & picks non-curated font -> Reset Defaults -> close restores focus!
            view.update(cx, |this, cx| {
                this.available_fonts = Some(vec![
                    "Avenir Next".to_string(),
                    "DIN Alternate".to_string(),
                    "GeistMono Nerd Font".to_string(),
                    "Menlo".to_string(),
                    "Optima".to_string(),
                ]);
                cx.notify();
            });
            window.render_frame(cx);
            assert!(window.find("btn-font-system").visible());
            assert!(window.find("btn-font-preset-0").visible());
            assert!(window.find("btn-toggle-font-browser").visible());

            // Pick first curated preset ("Avenir Next") -> updates state AND gpui-kit Theme.
            window.click("btn-font-preset-0", cx);
            window.render_frame(cx);
            assert_eq!(
                view.read(cx).state.ui_font_family.as_deref(),
                Some("Avenir Next")
            );
            assert_eq!(
                gpui_kit::component::Theme::global(cx).font_family.as_ref(),
                "Avenir Next"
            );

            // Switching visual theme MUST preserve the user's selected UI font!
            view.update(cx, |this, cx| {
                this.set_theme(ThemeId::DraftingVellum, cx);
            });
            window.render_frame(cx);
            assert_eq!(
                gpui_kit::component::Theme::global(cx).font_family.as_ref(),
                "Avenir Next",
                "theme switch must preserve chosen UI font family"
            );

            // Astra M2: Opening All Fonts browser MUST focus `font_filter_input`!
            window.click("btn-toggle-font-browser", cx);
            window.render_frame(cx);
            assert!(
                view.read(cx)
                    .font_filter_input
                    .read(cx)
                    .focus_handle(cx)
                    .is_focused(window),
                "Astra M2: expanding All Fonts browser MUST focus font_filter_input"
            );
            view.update(cx, |this, cx| {
                this.font_filter_query = "optima".to_string();
                cx.notify();
            });
            window.render_frame(cx);
            assert!(window.find("btn-font-item-0").visible());
            window.click("btn-font-item-0", cx);
            window.render_frame(cx);
            assert_eq!(
                view.read(cx).state.ui_font_family.as_deref(),
                Some("Optima")
            );
            assert_eq!(
                gpui_kit::component::Theme::global(cx).font_family.as_ref(),
                "Optima"
            );
            assert!(window.find("btn-font-active-custom").visible());

            // Reset Defaults restores System UI font AND 0.78 scale!
            window.click("btn-settings-reset", cx);
            window.render_frame(cx);
            assert_eq!(view.read(cx).state.ui_font_family, None);
            assert_eq!(
                gpui_kit::component::Theme::global(cx).font_family.as_ref(),
                config::SYSTEM_UI_FONT_FAMILY
            );
            assert!((view.read(cx).state.ui_scale - config::DEFAULT_UI_SCALE).abs() < f32::EPSILON);

            // Toggling `compact_canvas_legend` off restores optional chip row AND closing
            // Preferences restores focus back to Composer (`Astra M2`)!
            window.click("btn-toggle-compact-legend", cx);
            window.click("btn-close-settings", cx);
            window.render_frame(cx);
            assert!(!view.read(cx).state.settings_open);
            assert!(
                gpui_kit::base::active_focus_trap(window, cx).is_none(),
                "Astra R6 M2: closing Preferences MUST release the active GPUI focus trap"
            );
            assert!(
                view.read(cx)
                    .composer_input
                    .read(cx)
                    .focus_handle(cx)
                    .is_focused(window),
                "Astra M2: closing Preferences must restore prior composer focus"
            );
            assert!(window.find("canvas-node-conv-alpha").visible());
        })
        .expect("settings modal & live scale test");

        // Astra R7/R8 M2.1: Real keystroke simulation (`cmd-k -> escape -> cmd-k -> escape`)
        // AND confirmation modal open + `escape` dismissal MUST capture and restore prior
        // Composer focus so keyboard shortcuts keep reaching Companion without manual refocus!
        cx.simulate_keystrokes(handle.into(), "cmd-k");
        cx.update_window(handle.into(), |_, window, cx| {
            window.render_frame(cx);
            assert!(
                view.read(cx).state.palette_open,
                "Astra R8 M2.1: real keybinding `cmd-k` must open Command Palette"
            );
            assert!(gpui_kit::base::active_focus_trap(window, cx).is_some());
        })
        .expect("verify first cmd-k opened palette");
        cx.simulate_keystrokes(handle.into(), "escape");
        cx.update_window(handle.into(), |_, window, cx| {
            window.render_frame(cx);
            assert!(!view.read(cx).state.palette_open);
            assert!(gpui_kit::base::active_focus_trap(window, cx).is_none());
            assert!(
                view.read(cx)
                    .composer_input
                    .read(cx)
                    .focus_handle(cx)
                    .is_focused(window),
                "Astra R8 M2.1: real keybinding `escape` on Palette must restore Composer focus"
            );
        })
        .expect("verify escape restored focus");
        cx.simulate_keystrokes(handle.into(), "cmd-k");
        cx.update_window(handle.into(), |_, window, cx| {
            window.render_frame(cx);
            assert!(
                view.read(cx).state.palette_open,
                "Astra R8 M2.1: second `cmd-k` immediately after `escape` MUST open Command Palette"
            );
        })
        .expect("verify second cmd-k opened palette");
        cx.simulate_keystrokes(handle.into(), "escape");
        cx.update_window(handle.into(), |_, window, cx| {
            window.render_frame(cx);
            assert!(!view.read(cx).state.palette_open);
            // Open confirmation modal while Composer is focused -> render captures Composer focus
            // and moves focus into confirmation trap; dismissing via `escape` restores Composer!
            view.update(cx, |this, cx| {
                this.state.active_confirmation_detail =
                    Some(callyard_protocol::ConfirmationDetailView {
                        confirmation_id: "cfm-focus-1".to_string(),
                        action_kind: "guardrails".to_string(),
                        binding_sha256: "aabbccdd".to_string(),
                        status: "pending".to_string(),
                        initiator_surface: "outside_terminal".to_string(),
                        approver_surface: None,
                        display_summary: "focus restoration check".to_string(),
                        display_json: Some(serde_json::json!({"complete": true})),
                        created_at: 1000,
                        expires_at: 9_999_999_999,
                    });
                this.state.modal_opened_at_ms = now_ms();
                cx.notify();
            });
            window.render_frame(cx);
            assert!(gpui_kit::base::active_focus_trap(window, cx).is_some());
            assert!(
                !view
                    .read(cx)
                    .composer_input
                    .read(cx)
                    .focus_handle(cx)
                    .is_focused(window),
                "confirmation modal must move focus off background composer_input"
            );
        })
        .expect("open confirmation modal while composer focused");
        cx.simulate_keystrokes(handle.into(), "escape");
        cx.update_window(handle.into(), |_, window, cx| {
            window.render_frame(cx);
            assert!(view.read(cx).state.active_confirmation_detail.is_none());
            assert!(gpui_kit::base::active_focus_trap(window, cx).is_none());
            assert!(
                view.read(cx)
                    .composer_input
                    .read(cx)
                    .focus_handle(cx)
                    .is_focused(window),
                "Astra R8 M2.1: dismissing confirmation modal via `escape` MUST restore prior Composer focus"
            );
        })
        .expect("verify confirmation modal escape restored composer focus");
    }

    #[gpui_kit::test]
    #[allow(clippy::unused_async)]
    async fn untrusted_and_empty_states_render_honest_recovery_actions(cx: &mut TestAppContext) {
        cx.update(|cx| {
            gpui_kit::init(cx);
            register_keybindings(cx);
        });
        // 1. Untrusted state: shows enrollment recovery and honest "Roster unavailable" (never false empty yard!).
        let mut st = CompanionState::new(ThemeId::DraftingVellum, true);
        st.set_untrusted("Companion not enrolled".to_string());

        let handle = cx.add_window(|window, cx| {
            let view = cx.new(|cx| {
                CompanionView::new(
                    st,
                    CompanionClient::new("/nonexistent/broker.sock".into()),
                    None,
                    None,
                    window,
                    cx,
                )
            });
            gpui_kit::base::Root::new(view, window, cx)
        });

        cx.update_window(handle.into(), |_, window, cx| {
            window.render_frame(cx);
            assert!(window.find("btn-copy-trust").visible());
            assert!(window.find("btn-retry-trust").visible());
            assert!(
                window.try_find("btn-copy-join").is_none(),
                "untrusted state must not show connected-empty 'Copy join command'"
            );
        })
        .expect("render untrusted recovery state");

        // 2. Connected-empty state: shows true empty yard with Copy join command.
        let mut st_empty = CompanionState::new(ThemeId::DraftingVellum, true);
        let mut empty_snap = populated_snapshot();
        empty_snap.members.clear();
        empty_snap.total_members = 0;
        empty_snap.groups.clear();
        empty_snap.total_groups = 0;
        empty_snap.pending_confirmations.clear();
        empty_snap.total_pending_confirmations = 0;
        empty_snap.attention_total_count = 0;
        st_empty.apply_snapshot(
            empty_snap,
            Vec::new(),
            SnapshotSyncMode::InitialConnect,
            1000,
            100,
        );
        let h_empty = cx.add_window(|window, cx| {
            let view = cx.new(|cx| {
                CompanionView::new(
                    st_empty,
                    CompanionClient::new("/nonexistent/broker.sock".into()),
                    None,
                    None,
                    window,
                    cx,
                )
            });
            gpui_kit::base::Root::new(view, window, cx)
        });
        cx.update_window(h_empty.into(), |_, window, cx| {
            window.render_frame(cx);
            assert!(window.find("btn-copy-join").visible());
        })
        .expect("render connected-empty yard state");
    }

    #[gpui_kit::test]
    #[allow(clippy::unused_async)]
    async fn settings_modal_at_130_scale_in_minimum_window_remains_bounded_and_scrollable(
        cx: &mut TestAppContext,
    ) {
        cx.update(|cx| {
            gpui_kit::init(cx);
            register_keybindings(cx);
        });
        let mut st = CompanionState::new(ThemeId::AmberConstellation, false);
        st.ui_scale = 1.30;
        st.settings_open = true;
        st.apply_snapshot(
            populated_snapshot(),
            Vec::new(),
            SnapshotSyncMode::InitialConnect,
            1000,
            100,
        );

        let mut view_holder: Option<Entity<CompanionView>> = None;
        let handle = cx.open_window(Size::new(px(310.0), px(640.0)), |window, cx| {
            let view = cx.new(|cx| {
                let mut v = CompanionView::new(
                    st,
                    CompanionClient::new("/nonexistent/broker.sock".into()),
                    None,
                    None,
                    window,
                    cx,
                );
                // Astra M3: seed 80 synthetic fonts including an ultra-wide family name to
                // exercise the 60-item cap, horizontal containment, and live filter narrowing!
                let mut many_fonts: Vec<String> = (0..79)
                    .map(|i| format!("Synthetic HUD Font {i:02}"))
                    .collect();
                many_fonts.push("UltraWide Long System Font Family Name Example 99".to_string());
                v.available_fonts = Some(many_fonts);
                v.font_browser_open = true;
                v
            });
            view_holder = Some(view.clone());
            gpui_kit::base::Root::new(view, window, cx)
        });
        let view = view_holder.expect("view captured");
        cx.update_window(handle.into(), |_, window, cx| {
            window.render_frame(cx);
            assert!(window.find("btn-close-settings").visible());
            assert!(window.find("btn-settings-reset").visible());
            let close_b = window.find("btn-close-settings").bounds();
            let reset_b = window.find("btn-settings-reset").bounds();
            assert!(
                f32::from(close_b.left()) >= 0.0
                    && f32::from(close_b.right()) <= 310.0
                    && f32::from(close_b.top()) >= 0.0
                    && f32::from(close_b.bottom()) <= 640.0,
                "L2/Astra M3: close button must stay inside 310x640 horizontally & vertically at 130%: {close_b:?}"
            );
            assert!(
                f32::from(reset_b.left()) >= 0.0
                    && f32::from(reset_b.right()) <= 310.0
                    && f32::from(reset_b.top()) >= 0.0
                    && f32::from(reset_b.bottom()) <= 640.0,
                "L2/Astra M3: reset button must stay inside 310x640 horizontally & vertically at 130%: {reset_b:?}"
            );
            assert!(window.find("btn-scale-preset-78").visible());
            // Verify 60-row cap enforces bounded rendering and filtering locates item #75!
            assert!(window.try_find("btn-font-item-59").is_some());
            assert!(window.try_find("btn-font-item-60").is_none());
            view.update(cx, |this, cx| {
                this.font_filter_query = "Font 75".to_string();
                cx.notify();
            });
            window.render_frame(cx);
            assert!(window.try_find("btn-font-item-0").is_some());
            assert!(window.try_find("btn-font-item-1").is_none());
            window.click("btn-font-item-0", cx);
            window.render_frame(cx);
            assert_eq!(
                view.read(cx).state.ui_font_family.as_deref(),
                Some("Synthetic HUD Font 75")
            );
        })
        .expect("settings modal 130% scale at 310x640");
    }

    #[gpui_kit::test]
    #[allow(clippy::unused_async)]
    async fn responsive_compact_narrow_wide_split_and_confirmation_modal_render(
        cx: &mut TestAppContext,
    ) {
        use callyard_protocol::ConfirmationDetailView;
        cx.update(|cx| {
            gpui_kit::init(cx);
            register_keybindings(cx);
        });

        // 1. Compact Narrow (310px): Graph becomes a dedicated tab and overflow pill appears!
        let mut st_narrow = CompanionState::new(ThemeId::AmberConstellation, false);
        let mut snap = populated_snapshot();
        snap.paused = true;
        snap.alerts_muted = true;
        snap.guardrails_mode = GuardrailMode::Yolo;
        st_narrow.apply_snapshot(
            snap,
            Vec::new(),
            SnapshotSyncMode::InitialConnect,
            1000,
            100,
        );
        let h_narrow = cx.open_window(Size::new(px(310.0), px(640.0)), |window, cx| {
            let view = cx.new(|cx| {
                CompanionView::new(
                    st_narrow,
                    CompanionClient::new("/nonexistent/broker.sock".into()),
                    None,
                    None,
                    window,
                    cx,
                )
            });
            gpui_kit::base::Root::new(view, window, cx)
        });
        cx.update_window(h_narrow.into(), |_, window, cx| {
            window.render_frame(cx);
            assert!(window.find("btn-header-overflow").visible());
            assert!(window.find("tab-graph").visible());
        })
        .expect("render 310px compact narrow");

        // 2. Wide Split (760px) with Confirmation Review Modal open in Daylight Telemetry light theme!
        let mut st_wide = CompanionState::new(ThemeId::DaylightTelemetry, true);
        st_wide.apply_snapshot(
            populated_snapshot(),
            Vec::new(),
            SnapshotSyncMode::InitialConnect,
            1000,
            100,
        );
        st_wide.active_confirmation_detail = Some(ConfirmationDetailView {
            confirmation_id: "cfm-99".to_string(),
            action_kind: "guardrails".to_string(),
            binding_sha256: "deadbeef01234567".to_string(),
            status: "pending".to_string(),
            initiator_surface: "outside_terminal".to_string(),
            approver_surface: None,
            display_summary: "set guardrails mode to yolo".to_string(),
            display_json: Some(serde_json::json!({"mode": "yolo"})),
            created_at: 1000,
            expires_at: 2000,
        });
        let h_wide = cx.open_window(Size::new(px(760.0), px(680.0)), |window, cx| {
            let view = cx.new(|cx| {
                CompanionView::new(
                    st_wide,
                    CompanionClient::new("/nonexistent/broker.sock".into()),
                    None,
                    None,
                    window,
                    cx,
                )
            });
            gpui_kit::base::Root::new(view, window, cx)
        });
        cx.update_window(h_wide.into(), |_, window, cx| {
            window.render_frame(cx);
            assert!(window.find("btn-modal-approve").visible());
            assert!(window.find("btn-modal-deny").visible());
        })
        .expect("render 760px wide split with confirmation modal");
    }

    #[gpui_kit::test]
    #[allow(clippy::unused_async, clippy::too_many_lines)]
    async fn h2_modal_and_palette_occlude_underlying_buttons_and_m1_m2_h7_safety(
        cx: &mut TestAppContext,
    ) {
        use callyard_protocol::ConfirmationDetailView;
        cx.update(|cx| {
            gpui_kit::init(cx);
            register_keybindings(cx);
        });

        // M2 + R2-Low8: Bidi overrides, isolates, invisible fillers, variation selectors, and tags are visibly escaped!
        let bidi_escaped = ui::escape_visible_controls(
            "safe\u{202E}live\u{200B}\u{034F}\u{FEFF}\u{2066}\u{180E}\u{3164}\u{FE0F}\u{E0041}end",
        );
        assert!(bidi_escaped.contains("\\u{202E}"));
        assert!(bidi_escaped.contains("\\u{200B}"));
        assert!(bidi_escaped.contains("\\u{034F}"));
        assert!(bidi_escaped.contains("\\u{FEFF}"));
        assert!(bidi_escaped.contains("\\u{2066}"));
        assert!(bidi_escaped.contains("\\u{180E}"));
        assert!(bidi_escaped.contains("\\u{3164}"));
        assert!(bidi_escaped.contains("\\u{FE0F}"));
        assert!(bidi_escaped.contains("\\u{E0041}"));
        assert!(!bidi_escaped.contains('\u{202E}'));
        assert!(!bidi_escaped.contains('\u{200B}'));
        assert!(!bidi_escaped.contains('\u{3164}'));

        // H7: Restored CompanionState with non-empty draft_text seeds composer_input on open!
        let mut st = CompanionState::new(ThemeId::SwitchboardObsidian, false);
        st.apply_snapshot(
            populated_snapshot(),
            Vec::new(),
            SnapshotSyncMode::InitialConnect,
            1000,
            100,
        );
        st.draft_text = "restored draft text".to_string();
        st.stream_search = "restored-filter".to_string();
        let opened_now = now_ms();
        st.active_confirmation_detail = Some(ConfirmationDetailView {
            confirmation_id: "cfm-99".to_string(),
            action_kind: "guardrails".to_string(),
            binding_sha256: "deadbeef01234567".to_string(),
            status: "pending".to_string(),
            initiator_surface: "outside_terminal".to_string(),
            approver_surface: None,
            display_summary: "set guardrails mode to yolo".to_string(),
            display_json: Some(serde_json::json!({"mode": "yolo", "complete": true})),
            created_at: 1000,
            expires_at: 2000,
        });
        // M1: freshly opened modal is disarmed for 400ms!
        st.modal_opened_at_ms = opened_now;
        assert!(st.is_modal_disarmed(opened_now + 100));
        assert!(!st.is_modal_disarmed(opened_now + 500));

        let mut view_holder: Option<Entity<CompanionView>> = None;
        let handle = cx.open_window(Size::new(px(360.0), px(680.0)), |window, cx| {
            let view = cx.new(|cx| {
                CompanionView::new(
                    st,
                    CompanionClient::new("/nonexistent/broker.sock".into()),
                    None,
                    None,
                    window,
                    cx,
                )
            });
            view_holder = Some(view.clone());
            gpui_kit::base::Root::new(view, window, cx)
        });
        let view = view_holder.expect("view captured");

        cx.update_window(handle.into(), |_, window, cx| {
            window.render_frame(cx);
            // H7: composer_input & search_input reflect restored draft_text/stream_search!
            assert_eq!(
                view.read(cx).composer_input.read(cx).value().as_str(),
                "restored draft text"
            );
            assert_eq!(
                view.read(cx).search_input.read(cx).value().as_str(),
                "restored-filter"
            );

            // H2: Click the exact coordinates of underlying `btn-cycle-theme` while confirmation
            // modal is open — `.occlude()` MUST block the click from reaching `btn-cycle-theme`!
            let theme_before = view.read(cx).state.theme;
            window.click("btn-cycle-theme", cx);
            window.render_frame(cx);
            assert_eq!(
                view.read(cx).state.theme,
                theme_before,
                "H2: confirmation modal .occlude() MUST block clicks from reaching underlying buttons"
            );

            // M1: When snapshot removes cfm-99, open modal immediately becomes obsolete!
            let mut snap_no_cfm = populated_snapshot();
            snap_no_cfm.pending_confirmations.clear();
            snap_no_cfm.total_pending_confirmations = 0;
            snap_no_cfm.attention_total_count = 0;
            view.update(cx, |this, cx| {
                this.state.apply_snapshot(
                    snap_no_cfm,
                    Vec::new(),
                    SnapshotSyncMode::Reconcile,
                    opened_now + 600,
                    120,
                );
                cx.notify();
            });
            assert!(view.read(cx).state.modal_obsolete);

            // H2 (palette): Close confirmation modal, open Command Palette — `.occlude()` MUST also
            // block clicks on `btn-cycle-theme` underneath!
            view.update(cx, |this, cx| {
                this.state.active_confirmation_detail = None;
                this.state.modal_obsolete = false;
                this.state.palette_open = true;
                cx.notify();
            });
            window.render_frame(cx);
            window.click("btn-cycle-theme", cx);
            window.render_frame(cx);
            assert_eq!(
                view.read(cx).state.theme,
                theme_before,
                "H2: command palette .occlude() MUST block clicks from reaching underlying buttons"
            );

            // Positive control: once overlays close, clicking `btn-cycle-theme` works AND M5
            // confirms Composer `btn-send-mail` is strictly inside the 360x680 viewport!
            view.update(cx, |this, cx| {
                this.state.palette_open = false;
                cx.notify();
            });
            window.render_frame(cx);
            window.click("btn-cycle-theme", cx);
            window.render_frame(cx);
            assert_ne!(
                view.read(cx).state.theme,
                theme_before,
                "positive control: unobstructed click on btn-cycle-theme must cycle theme"
            );
            let send_bounds = window.find("btn-send-mail").bounds();
            assert!(
                f32::from(send_bounds.bottom()) <= 680.0 && f32::from(send_bounds.top()) >= 0.0,
                "M5: btn-send-mail must be strictly inside 360x680 viewport, got {send_bounds:?}"
            );

            // R2-High2: Editing the draft while `uncertain_op_id` is set clears `composer_error`
            // but MUST keep `btn-check-op-status` visible so the Composer can never lock up!
            view.update(cx, |this, cx| {
                this.state
                    .mark_send_uncertain("cmp-uncertain-42".to_string(), "timeout".to_string());
                this.state.composer_error = None;
                cx.notify();
            });
            window.render_frame(cx);
            assert!(
                window.find("btn-check-op-status").visible(),
                "R2-High2: btn-check-op-status MUST stay visible whenever uncertain_op_id is set"
            );
        })
        .expect("verify H2, H7, M1, M2, M5, R2-High2");
    }

    #[gpui_kit::test]
    fn m11_m12_responsive_tab_normalization_and_400ms_disarm_both_sides(cx: &mut TestAppContext) {
        cx.update(gpui_kit::init);
        let mut st = CompanionState::new(ThemeId::SwitchboardObsidian, false);
        let ts = now_ms();
        // Apply freshly arrived confirmation WITHOUT backdating so BOTH sides of 400ms disarm are verified (`M12`)!
        st.apply_snapshot(
            populated_snapshot(),
            Vec::new(),
            SnapshotSyncMode::InitialConnect,
            ts,
            100,
        );
        // Set Graph tab while leaving compact mode (360px window) -> render must normalize `Graph -> Roster` (`M11`)!
        st.active_tab = state::ActiveTab::Graph;

        let mut view_holder: Option<Entity<CompanionView>> = None;
        let handle = cx.open_window(Size::new(px(360.0), px(680.0)), |window, cx| {
            let view = cx.new(|cx| {
                CompanionView::new(
                    st,
                    CompanionClient::new("/nonexistent/test.sock".into()),
                    None,
                    None,
                    window,
                    cx,
                )
            });
            view_holder = Some(view.clone());
            gpui_kit::base::Root::new(view, window, cx)
        });
        let view = view_holder.expect("view initialized");
        cx.update_window(handle.into(), |_, window, cx| {
            window.render_frame(cx);
            // M11: ActiveTab::Graph normalized to Roster at 360px (no duplicate canvas)!
            assert_eq!(
                view.read(cx).state.active_tab,
                state::ActiveTab::Roster,
                "M11: rendering at 360px must normalize ActiveTab::Graph to Roster"
            );
            // M12 (Side 1): Immediately after arrival (< 400ms), confirmation row is disarmed!
            assert!(
                view.read(cx).state.attention_rows[0].is_disarmed(ts + 50),
                "M12: confirmation row must be disarmed before 400ms"
            );
            // M12 (Side 2): After 450ms, confirmation row is armed!
            assert!(
                !view.read(cx).state.attention_rows[0].is_disarmed(ts + 450),
                "M12: confirmation row must arm after 400ms"
            );
            // M11: `inspect_message` from Roster switches narrow active_tab to Stream so Inspector is visible!
            view.update(cx, |this, cx| {
                this.inspect_message("k7q", cx);
            });
            assert_eq!(
                view.read(cx).state.active_tab,
                state::ActiveTab::Stream,
                "M11: inspect_message must switch single-column pane to Stream"
            );
        })
        .expect("m11 + m12 test");
    }

    #[gpui_kit::test]
    #[allow(clippy::unused_async, clippy::too_many_lines)]
    async fn r3_m8_h3_modal_z_order_revoke_disarm_and_composer_type_lock(cx: &mut TestAppContext) {
        use callyard_protocol::ConfirmationDetailView;
        cx.update(|cx| {
            gpui_kit::init(cx);
            register_keybindings(cx);
        });
        let mut st = CompanionState::new(ThemeId::SwitchboardObsidian, false);
        let opened_now = now_ms();
        st.apply_snapshot(
            populated_snapshot(),
            Vec::new(),
            SnapshotSyncMode::InitialConnect,
            opened_now,
            100,
        );
        // Open BOTH settings and a freshly-opened confirmed modal: modal MUST render LAST (on top)
        // and `btn-modal-revoke` must be disabled while inside its 400ms disarm window (`M8`).
        st.settings_open = true;
        st.active_confirmation_detail = Some(ConfirmationDetailView {
            confirmation_id: "cfm-99".to_string(),
            action_kind: "guardrails".to_string(),
            binding_sha256: "deadbeef01234567".to_string(),
            status: "confirmed".to_string(),
            initiator_surface: "outside_terminal".to_string(),
            approver_surface: Some("companion".to_string()),
            display_summary: "set guardrails mode to yolo".to_string(),
            display_json: Some(serde_json::json!({"mode": "yolo", "complete": true})),
            created_at: 1000,
            expires_at: 9_999_999_999,
        });
        st.modal_opened_at_ms = opened_now;
        // H3 + Astra H1: Start an in-flight Composer submit; Info/Request type buttons MUST NOT
        // clear op_id, AND editing the draft before retrying MUST refuse to reuse op_id or
        // overwrite `submitted_op`!
        st.target_tokens = vec!["@alpha".to_string()];
        st.recipient_preview = Some(callyard_protocol::RecipientPreviewView {
            recipients: vec!["alpha".to_string()],
            resolved: Vec::new(),
            active_count: 1,
            offline_count: 0,
            total_count: 1,
            is_broadcast: false,
            recipient_digest: "dig-locked-1".to_string(),
        });
        st.draft_text = "hold steady".to_string();
        st.begin_composer_submit(
            "cmp-locked-1".to_string(),
            "hold steady".to_string(),
            Some("dig-locked-1".to_string()),
        );

        let mut view_holder: Option<Entity<CompanionView>> = None;
        let handle = cx.open_window(Size::new(px(360.0), px(680.0)), |window, cx| {
            let view = cx.new(|cx| {
                CompanionView::new(
                    st,
                    CompanionClient::new("/nonexistent/broker.sock".into()),
                    None,
                    None,
                    window,
                    cx,
                )
            });
            view_holder = Some(view.clone());
            gpui_kit::base::Root::new(view, window, cx)
        });
        let view = view_holder.expect("view initialized");
        cx.update_window(handle.into(), |_, window, cx| {
            window.render_frame(cx);
            assert!(window.find("btn-modal-revoke").visible());
            // 1. Clicking `btn-type-info` while modal is open is blocked by `.occlude()`.
            window.click("btn-type-info", cx);
            window.render_frame(cx);
            assert_eq!(
                view.read(cx).state.pending_send_op_id.as_deref(),
                Some("cmp-locked-1")
            );
            // 2. Unobstructed test (`Opus Low-10` + `R7 M-1`): close modal & settings, clear
            //    `composer_error` (simulating a draft edit after `OpLookup(found: false)`), verify
            //    `btn-type-info` is locked AND `btn-discard-retry-op` ("New op") remains visible!
            view.update(cx, |this, cx| {
                this.state.active_confirmation_detail = None;
                this.state.settings_open = false;
                this.state.composer_sending = false;
                this.state.uncertain_op_id = None;
                this.state.composer_error = None;
                cx.notify();
            });
            window.render_frame(cx);
            window.click("btn-type-info", cx);
            window.render_frame(cx);
            assert_eq!(
                view.read(cx).state.pending_send_op_id.as_deref(),
                Some("cmp-locked-1"),
                "Astra R4 / Opus Low-10: unobstructed btn-type-info must NOT clear retry op_id while submitted_op is retained"
            );
            assert!(view.read(cx).state.submitted_op.is_some());
            assert!(
                window.find("btn-discard-retry-op").visible(),
                "R7 M-1: New op button MUST stay visible even after draft edit clears composer_error"
            );
            // Astra H1: Editing the draft and calling `submit_composer` MUST NOT overwrite
            // `submitted_op` or reuse `cmp-locked-1`!
            view.update(cx, |this, cx| {
                this.state.draft_text = "edited unsent message".to_string();
                this.submit_composer(window, cx);
            });
            window.render_frame(cx);
            assert!(
                !view.read(cx).state.composer_sending,
                "Astra H1: modified draft MUST NOT reuse pending op_id"
            );
            assert_eq!(
                view.read(cx)
                    .state
                    .submitted_op
                    .as_ref()
                    .map(|o| o.draft.as_str()),
                Some("hold steady"),
                "Astra H1: original submitted_op draft MUST remain immutable"
            );
            assert!(
                view.read(cx)
                    .state
                    .composer_error
                    .as_deref()
                    .is_some_and(|e| e.contains("New op")),
                "Astra H1: user must be instructed to revert or click New op"
            );
            // 3. Clicking "New op" explicitly releases the retry lock and allows switching to Info!
            window.click("btn-discard-retry-op", cx);
            window.render_frame(cx);
            assert!(view.read(cx).state.submitted_op.is_none());
            assert!(view.read(cx).state.pending_send_op_id.is_none());
            window.click("btn-type-info", cx);
            window.render_frame(cx);
            assert_eq!(
                view.read(cx).state.composer_mode,
                state::ComposerMode::NewMessage {
                    msg_type: callyard_protocol::MessageType::Fyi
                },
                "R7 M-1: after clicking New op, Info button must unlock and switch mode"
            );
        })
        .expect("m8 + h3 test");
    }

    #[allow(clippy::too_many_lines, clippy::unused_async)]
    #[gpui_kit::test]
    async fn m45b_docking_gpui_dock_modal_focus_trap_recovery_banner_and_split_divider(
        cx: &mut TestAppContext,
    ) {
        use std::sync::Mutex;

        cx.update(gpui_kit::init);
        cx.update(register_keybindings);

        let recorded_cmds: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let rec_clone = Arc::clone(&recorded_cmds);
        let dock_cb: ui::DockingActionCallback = Arc::new(move |cmd, _cx| {
            let tag = match cmd {
                DockUiCommand::RefreshWindowsAndTrust => "refresh".to_string(),
                DockUiCommand::Attach { window_id, .. } => format!("attach:{window_id}"),
                DockUiCommand::Detach { .. } => "detach".to_string(),
                DockUiCommand::ToggleCollapseToSliver => "sliver".to_string(),
                DockUiCommand::OpenAccessibilitySettings => "open_ax".to_string(),
                DockUiCommand::RestorePendingRecovery => "restore_rec".to_string(),
                DockUiCommand::DismissPendingRecovery => "dismiss_rec".to_string(),
                DockUiCommand::ApplyLayout { layout_id } => format!("apply:{layout_id}"),
                DockUiCommand::UpdateGlobalHotkey { raw } => format!("hk:{raw}"),
                _ => "other".to_string(),
            };
            rec_clone.lock().expect("lock").push(tag);
        });

        let mut st = CompanionState::new(ThemeId::SwitchboardObsidian, false);
        st.apply_snapshot(
            populated_snapshot(),
            vec!["groups_v1".into()],
            SnapshotSyncMode::InitialConnect,
            10_000,
            1500,
        );
        st.dock_status.trust = docking::AccessibilityTrust::StaleGrant {
            last_trusted_stamp: "old-build".to_string(),
            current_stamp: "new-build".to_string(),
        };
        st.attachable_windows = vec![docking::AttachableWindow {
            window_id: 701,
            pid: 4200,
            pid_start_time: 1000,
            bundle_id: "com.cmuxterm.app".to_string(),
            app_name: "cmux".to_string(),
            title: "callyard".to_string(),
            frame: ScreenRect::new(0.0, 38.0, 1200.0, 800.0),
            display_id: 1,
            is_terminal_host: true,
            is_fullscreen: false,
            is_minimized: false,
            is_onscreen: true,
        }];
        st.saved_layouts = vec![SavedLayout {
            id: "dev-pair".to_string(),
            name: "Dev Pair".to_string(),
            slots: Vec::new(),
            companion_side: DockMode::DockedLeft,
            companion_width: 380.0,
            dock_target_app_id: Some("com.cmuxterm.app".to_string()),
            dock_target_slot_index: Some(0),
            hotkey: Some("ctrl+opt+1".to_string()),
            bound_group_id: Some("grp-be".to_string()),
        }];
        st.pending_recovery = Some((
            "cmux was manually moved; keep your layout or restore.".to_string(),
            docking::ManagedDockRecord {
                app_id: "com.cmuxterm.app".to_string(),
                pid: 4200,
                pid_start_time: 1000,
                window_id: 701,
                display_id: 1,
                side: DockMode::DockedLeft,
                original_frame: ScreenRect::new(0.0, 38.0, 1512.0, 884.0),
                last_applied_frame: ScreenRect::new(380.0, 38.0, 1132.0, 884.0),
                last_observed_frame: ScreenRect::new(380.0, 38.0, 1132.0, 884.0),
                docking_gen: 1,
                collapsed: false,
                user_repositioned: false,
            },
        ));

        let mut view_holder: Option<Entity<CompanionView>> = None;
        let handle = cx.open_window(Size::new(px(380.0), px(720.0)), |window, cx| {
            let view = cx.new(|cx| {
                CompanionView::new_with_fonts(
                    st,
                    CompanionClient::new("/nonexistent/test.sock".into()),
                    None,
                    None,
                    None,
                    Some(dock_cb),
                    Some(Vec::new()),
                    window,
                    cx,
                )
            });
            view_holder = Some(view.clone());
            gpui_kit::base::Root::new(view, window, cx)
        });
        let view = view_holder.expect("view initialized");
        cx.run_until_parked();

        // Focus composer first, then open Docking & Layouts modal and verify focus capture + StaleGrant UX!
        cx.update_window(handle.into(), |_, window, cx| {
            view.update(cx, |this, cx| {
                this.composer_input
                    .update(cx, |inp, cx| inp.focus(window, cx));
            });
            window.render_frame(cx);
            assert!(window.find("btn-restore-recovery").visible());
            assert!(window.find("btn-dismiss-recovery").visible());

            window.click("btn-dock-menu", cx);
            window.render_frame(cx);
            assert!(view.read(cx).state.dock_modal_open);
            assert!(window.find("btn-open-ax-settings").visible());
            assert!(window.find("btn-close-dock-modal").visible());
            assert!(
                view.read(cx).dock_focus_handle.contains_focused(window, cx),
                "docking modal must capture keyboard focus inside focus_trap"
            );
            // Clicking Open Accessibility Settings dispatches command cleanly.
            window.click("btn-open-ax-settings", cx);
            window.render_frame(cx);
        })
        .expect("open dock modal");

        // Real Esc keystroke closes docking modal AND restores focus to composer_input!
        cx.simulate_keystrokes(handle.into(), "escape");
        cx.run_until_parked();

        cx.update_window(handle.into(), |_, window, cx| {
            window.render_frame(cx);
            assert!(!view.read(cx).state.dock_modal_open);
            assert!(
                view.read(cx)
                    .composer_input
                    .read(cx)
                    .focus_handle(cx)
                    .is_focused(window),
                "Esc from docking modal must restore focus back to composer_input"
            );

            // Transition to Trusted + DockedLeft and verify 4px split-divider + collapse-to-sliver!
            view.update(cx, |this, cx| {
                this.state.dock_status.trust = docking::AccessibilityTrust::Trusted;
                this.state.dock_status.mode = DockMode::DockedLeft;
                this.state.dock_status.attached_window_id = Some(701);
                this.state.dock_status.attached_host_label = Some("cmux — callyard".to_string());
                cx.notify();
            });
            window.render_frame(cx);
            assert!(window.find("btn-collapse-sliver").visible());
            window.click("btn-collapse-sliver", cx);
            window.render_frame(cx);
        })
        .expect("docked controls");

        let cmds = recorded_cmds.lock().expect("lock").clone();
        assert!(cmds.contains(&"refresh".to_string()));
        assert!(cmds.contains(&"open_ax".to_string()));
        assert!(cmds.contains(&"sliver".to_string()));
    }

    #[allow(clippy::unused_async)]
    #[gpui_kit::test]
    async fn m45b_docking_gpui_sliver_view_renders_attention_beacon_and_real_traffic_ticks(
        cx: &mut TestAppContext,
    ) {
        cx.update(gpui_kit::init);
        let mut st = CompanionState::new(ThemeId::SwitchboardObsidian, false);
        st.apply_snapshot(
            populated_snapshot(),
            vec!["groups_v1".into()],
            SnapshotSyncMode::InitialConnect,
            now_ms(),
            wall_secs(),
        );
        // Active pulse produces non-zero traffic tick while quiet state has zero fake ticks!
        let quiet_sliver = SliverView::from_state(&CompanionState::default());
        assert_eq!(quiet_sliver.traffic_ticks, [0u8; 8]);
        assert_eq!(quiet_sliver.attention_count, 0);

        st.traffic_pulses.push(state::TrafficPulse {
            id: "ev-live".to_string(),
            from_conv_id: Some("conv-alpha".to_string()),
            to_conv_ids: vec!["conv-beta".to_string()],
            is_group_wave: false,
            kind: state::TrafficKind::Request,
            started_at_ms: now_ms(),
            duration_ms: 350,
            short_id: Some("k7q".to_string()),
            alert_id: None,
        });
        let live_sliver = SliverView::from_state(&st);
        assert_eq!(live_sliver.attention_count, 1);
        assert!(live_sliver.has_urgent);
        assert!(
            live_sliver.traffic_ticks[0] > 0,
            "real traffic pulse must illuminate sliver traffic tick"
        );

        let handle = cx.open_window(Size::new(px(14.0), px(420.0)), |window, cx| {
            let v = cx.new(|_| live_sliver);
            gpui_kit::base::Root::new(v, window, cx)
        });
        cx.run_until_parked();
        cx.update_window(handle.into(), |_, window, cx| {
            window.render_frame(cx);
        })
        .expect("sliver render");
    }

    /// C1 + H2 regression test: wires the REAL `handle_dock_ui_command` + `CompanionAppState`
    /// global inside a GPUI window, proving:
    /// 1. Opening the Docking modal (`btn-dock-menu` -> `RefreshWindowsAndTrust` -> `view.update`)
    ///    NEVER panics with a re-entrant entity borrow (`C1`) and spawns ZERO duplicate windows.
    /// 2. `RaiseFocusedWindow` from inside `CompanionView` NEVER panics (`C1`).
    /// 3. Dragging `#dock-split-divider` past `viewport.width` (`380 -> 460`) via `on_drag_move`
    ///    and releasing outside via `on_mouse_up_out` widens and commits cleanly (`H2`).
    #[allow(clippy::unused_async, clippy::too_many_lines)]
    #[gpui_kit::test]
    async fn m45b_docking_gpui_real_dock_handler_no_reentrant_panic_and_drag_widen(
        cx: &mut TestAppContext,
    ) {
        cx.update(|cx| {
            gpui_kit::init(cx);
            register_keybindings(cx);
            let client = CompanionClient::new("/nonexistent/test.sock".into());
            let (sh, _) = spawn_daemon_stream(client.clone());
            sh.shutdown();
            let (hotkeys, _) = GlobalHotkeyManager::init(Some("ctrl+opt+space"), &[]);
            let init_state = CompanionState::new(ThemeId::SwitchboardObsidian, false);
            let vm = init_state.to_tray_view_model(true, false);
            cx.set_global(CompanionAppState {
                tray: None,
                vm,
                docking: Box::new(docking::FloatingNoopBackend::new(
                    docking::AccessibilityTrust::Denied,
                )),
                daemon_lifecycle: Arc::new(panel_macos::PlatformDaemonLifecycle),
                lifecycle_gen: 0,
                last_frontmost_pid: None,
                auto_paired_for_nonempty_yard: false,
                auto_pair_in_flight: false,
                auto_pair_generation: 0,
                user_cleared_host_pair: false,
                hotkeys,
                displays: vec![DisplayInfo::fallback_primary()],
                stream_handle: Arc::new(sh),
                client,
                sidebar_window: None,
                sidebar_view: None,
                sidebar_opening: false,
                sliver_window: None,
                sliver_view: None,
                sliver_opening: false,
                pending_confirmation_detail_id: None,
                pending_open_preferences: false,
                pending_open_dock_modal: false,
                pending_sidebar_rect: None,
                cached_fonts: None,
                last_state: init_state,
                config_override_path: None,
            });
        });

        let real_cb: ui::DockingActionCallback = Arc::new(handle_dock_ui_command);
        let view_slot: Arc<std::sync::Mutex<Option<Entity<CompanionView>>>> =
            Arc::new(std::sync::Mutex::new(None));
        let view_slot_c = Arc::clone(&view_slot);
        let handle = cx.open_window(Size::new(px(380.0), px(640.0)), move |window, cx| {
            let mut st = CompanionState::new(ThemeId::SwitchboardObsidian, false);
            st.dock_status.mode = DockMode::DockedLeft;
            st.dock_status.trust = docking::AccessibilityTrust::Trusted;
            let v = cx.new(|cx| {
                CompanionView::new_with_fonts(
                    st,
                    CompanionClient::new("/nonexistent/test.sock".into()),
                    None,
                    None,
                    None,
                    Some(real_cb),
                    None,
                    window,
                    cx,
                )
            });
            *view_slot_c.lock().expect("slot") = Some(v.clone());
            gpui_kit::base::Root::new(v, window, cx)
        });
        let view_entity = view_slot.lock().expect("slot").clone().expect("view");
        cx.update(|cx| {
            let st = cx.global_mut::<CompanionAppState>();
            st.sidebar_window = Some(handle.into());
            st.sidebar_view = Some(view_entity.clone());
        });
        cx.run_until_parked();

        // 1. Trigger `open_dock_modal` (dispatches `RefreshWindowsAndTrust` -> `sync_dock_state_to_ui`
        //    -> `view.update`) AND `RaiseFocusedWindow` — MUST NOT panic!
        cx.update_window(handle.into(), |_, window, cx| {
            view_entity.update(cx, |this, cx| {
                this.open_dock_modal(window, cx);
                this.emit_dock_action(
                    DockUiCommand::RaiseFocusedWindow {
                        member_name: "alpha".to_string(),
                        outcome: "selected_window_not_raised".to_string(),
                        detail: "detached tmux".to_string(),
                        resume_cmd: Some("tmux attach".to_string()),
                        hint: None,
                    },
                    cx,
                );
            });
            window.render_frame(cx);
        })
        .expect("real dock handler open modal & raise");
        cx.run_until_parked();

        // Verify ZERO duplicate windows were spawned and notice preserved warning detail!
        cx.update(|cx| {
            assert_eq!(cx.windows().len(), 1, "must not spawn duplicate window");
            let notice = view_entity
                .read(cx)
                .state
                .notice
                .as_ref()
                .expect("notice set by real RaiseFocusedWindow");
            assert_eq!(notice.level, NoticeLevel::Warning);
            assert!(notice.message.contains("detached tmux"));
        });

        // 2. Verify H2 widening past viewport edge (`380 -> 460`) + `on_mouse_up_out` commit!
        let drag_widths: Arc<std::sync::Mutex<Vec<(f64, bool)>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let dw_c = Arc::clone(&drag_widths);
        cx.update_window(handle.into(), |_, window, cx| {
            view_entity.update(cx, |this, cx| {
                this.close_dock_modal(window, cx);
                this.state.dock_status.mode = DockMode::DockedLeft;
                this.on_dock_action = Some(Arc::new(move |cmd, _| {
                    if let DockUiCommand::SplitResizeDrag {
                        desired_width,
                        commit,
                    } = cmd
                    {
                        dw_c.lock().expect("dw").push((desired_width, commit));
                    }
                }));
            });
            window.render_frame(cx);
            // Simulate mouse-down on `#dock-split-divider` at right edge (x=378), initiate drag
            // past GPUI's drag threshold (x=386), drag BEYOND viewport width (x=460 > 380!), and
            // release outside window (`on_mouse_up_out`)!
            let start_pt = gpui_kit::Point::new(px(378.0), px(300.0));
            let initiate_pt = gpui_kit::Point::new(px(386.0), px(300.0));
            let beyond_pt = gpui_kit::Point::new(px(460.0), px(300.0));
            window.dispatch_event(
                gpui_kit::PlatformInput::MouseDown(gpui_kit::MouseDownEvent {
                    button: gpui_kit::MouseButton::Left,
                    position: start_pt,
                    modifiers: gpui_kit::Modifiers::default(),
                    click_count: 1,
                    first_mouse: false,
                }),
                cx,
            );
            window.dispatch_event(
                gpui_kit::PlatformInput::MouseMove(gpui_kit::MouseMoveEvent {
                    position: initiate_pt,
                    pressed_button: Some(gpui_kit::MouseButton::Left),
                    modifiers: gpui_kit::Modifiers::default(),
                }),
                cx,
            );
            window.dispatch_event(
                gpui_kit::PlatformInput::MouseMove(gpui_kit::MouseMoveEvent {
                    position: beyond_pt,
                    pressed_button: Some(gpui_kit::MouseButton::Left),
                    modifiers: gpui_kit::Modifiers::default(),
                }),
                cx,
            );
            window.dispatch_event(
                gpui_kit::PlatformInput::MouseUp(gpui_kit::MouseUpEvent {
                    button: gpui_kit::MouseButton::Left,
                    position: beyond_pt,
                    modifiers: gpui_kit::Modifiers::default(),
                    click_count: 1,
                }),
                cx,
            );
        })
        .expect("split divider drag widen beyond viewport");
        cx.run_until_parked();

        let recorded = drag_widths.lock().expect("dw").clone();
        assert!(
            recorded
                .iter()
                .any(|(w, commit)| (*w - 460.0).abs() < 1.0 && *commit),
            "widening drag past viewport edge must reach 460px and commit on mouse-up-out; got {recorded:?}"
        );
    }

    /// Mock docked backend with controllable failure switches for `R2-H1`, `R2-H2`, `R2-L2`,
    /// `R2-L-a`, `R3-B`, `R3-E`, and `R3-L2` regression coverage.
    #[allow(clippy::struct_excessive_bools)]
    struct MockDockedFailingBackend {
        status: docking::DockStatus,
        fail_expand: bool,
        fail_collapse: bool,
        fail_detach: bool,
        fail_restore: bool,
        attach_clean_rollback: bool,
        expand_calls: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl WindowDockingBackend for MockDockedFailingBackend {
        fn status(&self) -> docking::DockStatus {
            self.status.clone()
        }

        fn accessibility_trust(&self) -> docking::AccessibilityTrust {
            self.status.trust.clone()
        }

        fn refresh_trust(
            &mut self,
            _last_trusted_stamp: Option<&str>,
        ) -> docking::AccessibilityTrust {
            self.status.trust.clone()
        }

        fn update_displays(&mut self, _displays: Vec<DisplayInfo>) {}

        fn enumerate_windows(&mut self) -> Vec<docking::AttachableWindow> {
            Vec::new()
        }

        fn attach(
            &mut self,
            window_id: u32,
            side: DockMode,
            _desired_sidebar_width: f64,
            _recovery_hint: Option<&docking::ManagedDockRecord>,
            before_shrink: &mut dyn FnMut(&docking::ManagedDockRecord) -> Result<(), String>,
        ) -> Result<docking::DockedGeometryPlan, docking::AttachError> {
            // R3-L8: Actually invoke `before_shrink` so `R3-B` attach-failure record preservation
            // and clean-rollback cleanup are directly exercised!
            let staged = docking::ManagedDockRecord {
                app_id: "com.apple.Terminal".to_string(),
                pid: 5000 + window_id,
                pid_start_time: 1000,
                window_id,
                display_id: 1,
                side,
                original_frame: ScreenRect::new(0.0, 38.0, 1400.0, 820.0),
                last_applied_frame: ScreenRect::new(380.0, 38.0, 1020.0, 820.0),
                last_observed_frame: ScreenRect::new(380.0, 38.0, 1020.0, 820.0),
                docking_gen: 9,
                collapsed: false,
                user_repositioned: false,
            };
            before_shrink(&staged).map_err(docking::AttachError::clean)?;
            if self.attach_clean_rollback {
                Err(docking::AttachError::clean(
                    "simulated attach failure with verified rollback",
                ))
            } else {
                Err(docking::AttachError::unverified(
                    "simulated attach timeout with unverified rollback",
                ))
            }
        }

        fn request_split_resize(
            &mut self,
            _desired_sidebar_width: f64,
        ) -> Result<docking::DockedGeometryPlan, String> {
            Err("simulated resize failure".to_string())
        }

        fn set_collapsed(
            &mut self,
            collapsed: bool,
            _before_shrink: &mut dyn FnMut(&docking::ManagedDockRecord) -> Result<(), String>,
        ) -> Result<ScreenRect, String> {
            if !collapsed {
                self.expand_calls
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if self.fail_expand {
                    return Err("simulated Accessibility revoked during expand".to_string());
                }
            } else if self.fail_collapse {
                return Err("simulated AX write failure during collapse".to_string());
            }
            self.status.collapsed_to_sliver = collapsed;
            Ok(ScreenRect::new(0.0, 38.0, 380.0, 800.0))
        }

        fn detach_and_restore(&mut self, _restore_frame: bool) -> Result<RestoreOutcome, String> {
            self.status.mode = DockMode::Floating;
            self.status.attached_window_id = None;
            self.status.collapsed_to_sliver = false;
            if self.fail_detach {
                return Err("simulated AX restore failure on detach".to_string());
            }
            Ok(RestoreOutcome::Restored)
        }

        fn restore_managed_record(
            &mut self,
            _record: &docking::ManagedDockRecord,
            _force: bool,
        ) -> Result<RestoreOutcome, String> {
            if self.fail_restore {
                return Err("simulated AX timeout during Restore".to_string());
            }
            Ok(RestoreOutcome::Restored)
        }

        fn apply_layout(
            &mut self,
            _layout: &SavedLayout,
        ) -> Result<docking::LayoutApplyPlan, String> {
            Err("simulated layout failure".to_string())
        }

        fn raise_host_window(
            &mut self,
            _hint: &callyard_protocol::FocusedWindowHint,
        ) -> OsRaiseOutcome {
            OsRaiseOutcome::NoGuiWindow {
                reason: "mock".to_string(),
            }
        }

        fn drain_events(&mut self) -> Vec<DockEvent> {
            Vec::new()
        }

        fn open_accessibility_settings(&self) -> Result<(), String> {
            Ok(())
        }
    }

    /// Regression test covering Round 2 High 1 (no infinite recursion on failed expand),
    /// Low 2 (failed collapse keeps sidebar expanded), High 2 (failed detach & failed restore
    /// preserve on-disk `managed_dock` and `pending_recovery`), and Low-a (dismissed notice does
    /// not resurrect on dock state sync).
    #[allow(clippy::unused_async, clippy::too_many_lines)]
    #[gpui_kit::test]
    async fn m45b_docking_gpui_failing_backend_no_recursion_and_preserves_state(
        cx: &mut TestAppContext,
    ) {
        let tmp_cfg = env::temp_dir().join(format!(
            "callyard-m45b-fail-backend-{}-{}.json",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        let seed_record = docking::ManagedDockRecord {
            app_id: "com.apple.Terminal".to_string(),
            pid: 5000,
            pid_start_time: 1000,
            window_id: 701,
            display_id: 1,
            side: DockMode::DockedLeft,
            original_frame: ScreenRect::new(0.0, 38.0, 1400.0, 820.0),
            last_applied_frame: ScreenRect::new(380.0, 38.0, 1020.0, 820.0),
            last_observed_frame: ScreenRect::new(380.0, 38.0, 1020.0, 820.0),
            docking_gen: 4,
            collapsed: false,
            user_repositioned: false,
        };
        let seed_cfg = CompanionConfig {
            managed_dock: Some(seed_record.clone()),
            ..CompanionConfig::default()
        };
        seed_cfg.save_to_path(&tmp_cfg).expect("seed temp cfg");

        let expand_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let expand_calls_c = Arc::clone(&expand_calls);
        let tmp_cfg_c = tmp_cfg.clone();

        cx.update(move |cx| {
            gpui_kit::init(cx);
            register_keybindings(cx);
            let client = CompanionClient::new("/nonexistent/test.sock".into());
            let (sh, _) = spawn_daemon_stream(client.clone());
            sh.shutdown();
            let (hotkeys, _) = GlobalHotkeyManager::init(Some("ctrl+opt+space"), &[]);
            let init_state = CompanionState::new(ThemeId::SwitchboardObsidian, false);
            let vm = init_state.to_tray_view_model(false, true);
            let backend = MockDockedFailingBackend {
                status: docking::DockStatus {
                    mode: DockMode::DockedLeft,
                    attached_window_id: Some(701),
                    attached_pid: Some(5000),
                    attached_host_label: Some("Terminal".to_string()),
                    attached_host_frame: Some(ScreenRect::new(380.0, 38.0, 1020.0, 820.0)),
                    companion_frame: Some(ScreenRect::new(0.0, 38.0, 380.0, 820.0)),
                    display_id: Some(1),
                    collapsed_to_sliver: true,
                    suspended: None,
                    supports_magnetic_docking: true,
                    trust: docking::AccessibilityTrust::Trusted,
                    docking_gen: 4,
                },
                fail_expand: true,
                fail_collapse: true,
                fail_detach: true,
                fail_restore: true,
                attach_clean_rollback: false,
                expand_calls: expand_calls_c,
            };
            cx.set_global(CompanionAppState {
                tray: None,
                vm,
                docking: Box::new(backend),
                daemon_lifecycle: Arc::new(panel_macos::PlatformDaemonLifecycle),
                lifecycle_gen: 0,
                last_frontmost_pid: None,
                auto_paired_for_nonempty_yard: false,
                auto_pair_in_flight: false,
                auto_pair_generation: 0,
                user_cleared_host_pair: false,
                hotkeys,
                displays: vec![DisplayInfo::fallback_primary()],
                stream_handle: Arc::new(sh),
                client,
                sidebar_window: None,
                sidebar_view: None,
                sidebar_opening: false,
                sliver_window: None,
                sliver_view: None,
                sliver_opening: false,
                pending_confirmation_detail_id: None,
                pending_open_preferences: false,
                pending_open_dock_modal: false,
                pending_sidebar_rect: None,
                cached_fonts: None,
                last_state: init_state,
                config_override_path: Some(tmp_cfg_c),
            });
        });

        // 1. R2-H1: Failed expand while docked & collapsed MUST NOT recurse infinitely!
        cx.update(|cx| {
            open_or_show_sidebar_window(cx, true);
        });
        cx.run_until_parked();
        assert_eq!(
            expand_calls.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "failed expand must invoke set_collapsed(false) exactly once with zero recursion"
        );
        cx.update(|cx| {
            let st = cx.global::<CompanionAppState>();
            assert!(
                st.sidebar_window.is_none(),
                "failed expand must NOT open sidebar while collapsed"
            );
            assert!(
                st.sliver_window.is_some(),
                "failed expand must keep sliver window available"
            );
            assert_eq!(
                st.last_state.notice.as_ref().map(|n| n.level),
                Some(NoticeLevel::Warning)
            );
        });

        // 2. R2-L2: Switch to expanded sidebar and trigger failing collapse — sidebar MUST stay
        //    open and sliver MUST stay closed!
        let view_slot: Arc<std::sync::Mutex<Option<Entity<CompanionView>>>> =
            Arc::new(std::sync::Mutex::new(None));
        let view_slot_c = Arc::clone(&view_slot);
        let handle = cx.open_window(Size::new(px(380.0), px(640.0)), move |window, cx| {
            let mut st = CompanionState::new(ThemeId::SwitchboardObsidian, false);
            st.dock_status.mode = DockMode::DockedLeft;
            st.dock_status.trust = docking::AccessibilityTrust::Trusted;
            let v = cx.new(|cx| {
                CompanionView::new_with_fonts(
                    st,
                    CompanionClient::new("/nonexistent/test.sock".into()),
                    None,
                    Some(Arc::new(sync_tray_from_state)),
                    None,
                    Some(Arc::new(handle_dock_ui_command)),
                    None,
                    window,
                    cx,
                )
            });
            *view_slot_c.lock().expect("slot") = Some(v.clone());
            gpui_kit::base::Root::new(v, window, cx)
        });
        let view_entity = view_slot.lock().expect("slot").clone().expect("view");
        cx.update(|cx| {
            close_sliver_window(cx);
            let st = cx.global_mut::<CompanionAppState>();
            st.sidebar_window = Some(handle.into());
            st.sidebar_view = Some(view_entity.clone());
            st.docking = Box::new(MockDockedFailingBackend {
                status: docking::DockStatus {
                    mode: DockMode::DockedLeft,
                    attached_window_id: Some(701),
                    attached_pid: Some(5000),
                    attached_host_label: Some("Terminal".to_string()),
                    attached_host_frame: Some(ScreenRect::new(380.0, 38.0, 1020.0, 820.0)),
                    companion_frame: Some(ScreenRect::new(0.0, 38.0, 380.0, 820.0)),
                    display_id: Some(1),
                    collapsed_to_sliver: false,
                    suspended: None,
                    supports_magnetic_docking: true,
                    trust: docking::AccessibilityTrust::Trusted,
                    docking_gen: 4,
                },
                fail_expand: true,
                fail_collapse: true,
                fail_detach: true,
                fail_restore: true,
                attach_clean_rollback: false,
                expand_calls: Arc::clone(&expand_calls),
            });
        });
        cx.run_until_parked();

        cx.update(|cx| {
            handle_dock_ui_command(DockUiCommand::ToggleCollapseToSliver, cx);
        });
        cx.run_until_parked();
        cx.update(|cx| {
            let st = cx.global::<CompanionAppState>();
            assert!(
                st.sidebar_window.is_some(),
                "R2-L2: failed collapse must keep sidebar expanded"
            );
            assert!(
                st.sliver_window.is_none(),
                "R2-L2: failed collapse must NOT open sliver"
            );
        });

        // 3. R2-H2: Failed detach MUST preserve on-disk `managed_dock` AND set `pending_recovery`!
        cx.update(|cx| {
            handle_dock_ui_command(
                DockUiCommand::Detach {
                    restore_frame: true,
                },
                cx,
            );
        });
        cx.run_until_parked();
        let disk_after_detach = CompanionConfig::load_from_path(&tmp_cfg);
        assert_eq!(
            disk_after_detach.managed_dock,
            Some(seed_record.clone()),
            "R2-H2: failed detach must NOT delete managed_dock from disk"
        );
        cx.update(|cx| {
            assert!(
                cx.global::<CompanionAppState>()
                    .last_state
                    .pending_recovery
                    .is_some(),
                "R2-H2: failed detach must surface pending_recovery banner"
            );
        });

        // 4. R2-H2: Failed RestorePendingRecovery MUST also preserve `pending_recovery` & disk!
        cx.update(|cx| {
            handle_dock_ui_command(DockUiCommand::RestorePendingRecovery, cx);
        });
        cx.run_until_parked();
        assert_eq!(
            CompanionConfig::load_from_path(&tmp_cfg).managed_dock,
            Some(seed_record.clone()),
            "R2-H2: failed restore must preserve on-disk managed_dock"
        );

        // 5. R2-L-a: Dismissing notice MUST NOT resurrect on subsequent `sync_dock_state_to_ui`!
        cx.update_window(handle.into(), |_, window, cx| {
            window.render_frame(cx);
            window.click("btn-dismiss-notice", cx);
            window.render_frame(cx);
        })
        .expect("dismiss notice");
        cx.run_until_parked();
        cx.update(|cx| {
            sync_dock_state_to_ui(cx);
            assert!(
                view_entity.read(cx).state.notice.is_none(),
                "R2-L-a: dismissed notice must NOT come back after dock state sync"
            );
        });

        // 6. R3-E: Dismissing pending_recovery for window A (701) while `managed_dock` on disk
        //    belongs to live window B (702) MUST NOT delete window B's live dock record!
        let live_b_record = docking::ManagedDockRecord {
            window_id: 702,
            pid: 6000,
            ..seed_record.clone()
        };
        CompanionConfig {
            managed_dock: Some(live_b_record.clone()),
            ..CompanionConfig::default()
        }
        .save_to_path(&tmp_cfg)
        .expect("save live B");
        cx.update(|cx| {
            handle_dock_ui_command(DockUiCommand::DismissPendingRecovery, cx);
        });
        cx.run_until_parked();
        assert_eq!(
            CompanionConfig::load_from_path(&tmp_cfg).managed_dock,
            Some(live_b_record),
            "R3-E: dismissing recovery for window A must NOT delete window B's live record"
        );

        // 7. R3-B + R3-L8: Attach failure with unverified rollback PRESERVES staged `managed_dock`
        //    and populates `pending_recovery`; clean rollback CLEARS staged `managed_dock`!
        CompanionConfig::default()
            .save_to_path(&tmp_cfg)
            .expect("clear tmp cfg");
        cx.update(|cx| {
            let st = cx.global_mut::<CompanionAppState>();
            st.last_state.pending_recovery = None;
            st.docking = Box::new(MockDockedFailingBackend {
                status: docking::DockStatus {
                    mode: DockMode::Floating,
                    supports_magnetic_docking: true,
                    trust: docking::AccessibilityTrust::Trusted,
                    ..docking::DockStatus::default()
                },
                fail_expand: true,
                fail_collapse: true,
                fail_detach: true,
                fail_restore: true,
                attach_clean_rollback: false,
                expand_calls: Arc::clone(&expand_calls),
            });
            handle_dock_ui_command(
                DockUiCommand::Attach {
                    window_id: 888,
                    side: DockMode::DockedLeft,
                    desired_width: Some(380.0),
                },
                cx,
            );
        });
        cx.run_until_parked();
        assert_eq!(
            CompanionConfig::load_from_path(&tmp_cfg)
                .managed_dock
                .as_ref()
                .map(|r| r.window_id),
            Some(888),
            "R3-B: unverified attach failure must preserve staged managed_dock on disk"
        );
        cx.update(|cx| {
            assert!(
                cx.global::<CompanionAppState>()
                    .last_state
                    .pending_recovery
                    .is_some(),
                "R3-B: unverified attach failure must surface pending_recovery banner"
            );
        });

        // Clean rollback clears staged record without creating a false recovery banner!
        CompanionConfig::default()
            .save_to_path(&tmp_cfg)
            .expect("clear tmp cfg 2");
        cx.update(|cx| {
            let st = cx.global_mut::<CompanionAppState>();
            st.last_state.pending_recovery = None;
            st.docking = Box::new(MockDockedFailingBackend {
                status: docking::DockStatus {
                    mode: DockMode::Floating,
                    supports_magnetic_docking: true,
                    trust: docking::AccessibilityTrust::Trusted,
                    ..docking::DockStatus::default()
                },
                fail_expand: true,
                fail_collapse: true,
                fail_detach: true,
                fail_restore: true,
                attach_clean_rollback: true,
                expand_calls: Arc::clone(&expand_calls),
            });
            handle_dock_ui_command(
                DockUiCommand::Attach {
                    window_id: 889,
                    side: DockMode::DockedLeft,
                    desired_width: Some(380.0),
                },
                cx,
            );
        });
        cx.run_until_parked();
        assert_eq!(
            CompanionConfig::load_from_path(&tmp_cfg).managed_dock,
            None,
            "R3-B: clean attach rollback must clear staged managed_dock"
        );
        cx.update(|cx| {
            assert!(
                cx.global::<CompanionAppState>()
                    .last_state
                    .pending_recovery
                    .is_none(),
                "R3-B: clean attach rollback must not show false recovery banner"
            );
        });

        // 8. R4-M2: Clean attach failure (to A itself OR to a different window B) when an older
        //    pending-recovery record for A is already on disk MUST restore A on disk (never delete A)!
        CompanionConfig {
            managed_dock: Some(seed_record.clone()),
            ..CompanionConfig::default()
        }
        .save_to_path(&tmp_cfg)
        .expect("seed recovery A");
        cx.update(|cx| {
            let st = cx.global_mut::<CompanionAppState>();
            st.last_state.pending_recovery =
                Some(("pending recovery A".to_string(), seed_record.clone()));
            st.docking = Box::new(MockDockedFailingBackend {
                status: docking::DockStatus {
                    mode: DockMode::Floating,
                    supports_magnetic_docking: true,
                    trust: docking::AccessibilityTrust::Trusted,
                    ..docking::DockStatus::default()
                },
                fail_expand: true,
                fail_collapse: true,
                fail_detach: true,
                fail_restore: true,
                attach_clean_rollback: true,
                expand_calls: Arc::clone(&expand_calls),
            });
            // Clean attach failure targeting A (701) itself -> A must survive on disk!
            handle_dock_ui_command(
                DockUiCommand::Attach {
                    window_id: seed_record.window_id,
                    side: DockMode::DockedLeft,
                    desired_width: Some(380.0),
                },
                cx,
            );
        });
        cx.run_until_parked();
        assert_eq!(
            CompanionConfig::load_from_path(&tmp_cfg).managed_dock,
            Some(seed_record.clone()),
            "R4-M2: clean attach failure on A must preserve pre-existing recovery record for A"
        );
        cx.update(|cx| {
            // Clean attach failure targeting different window B (999) -> A must STILL survive!
            handle_dock_ui_command(
                DockUiCommand::Attach {
                    window_id: 999,
                    side: DockMode::DockedLeft,
                    desired_width: Some(380.0),
                },
                cx,
            );
        });
        cx.run_until_parked();
        assert_eq!(
            CompanionConfig::load_from_path(&tmp_cfg).managed_dock,
            Some(seed_record.clone()),
            "R4-M2: clean attach failure on B must restore pre-existing recovery record for A"
        );

        // 9. Claude H1: Detach timeout followed by retry MUST preserve `managed_dock` on disk
        //    (never clearing recovery record while host is still shrunk!).
        #[allow(clippy::items_after_statements)]
        struct DetachTimeoutThenRetryBackend {
            status: docking::DockStatus,
            detach_calls: usize,
        }
        #[allow(clippy::items_after_statements)]
        impl docking::WindowDockingBackend for DetachTimeoutThenRetryBackend {
            fn status(&self) -> docking::DockStatus {
                self.status.clone()
            }
            fn accessibility_trust(&self) -> docking::AccessibilityTrust {
                docking::AccessibilityTrust::Trusted
            }
            fn refresh_trust(&mut self, _: Option<&str>) -> docking::AccessibilityTrust {
                docking::AccessibilityTrust::Trusted
            }
            fn update_displays(&mut self, _: Vec<DisplayInfo>) {}
            fn enumerate_windows(&mut self) -> Vec<docking::AttachableWindow> {
                Vec::new()
            }
            fn attach(
                &mut self,
                _: u32,
                _: DockMode,
                _: f64,
                _: Option<&docking::ManagedDockRecord>,
                _: &mut dyn FnMut(&docking::ManagedDockRecord) -> Result<(), String>,
            ) -> Result<docking::DockedGeometryPlan, docking::AttachError> {
                Err(docking::AttachError::clean("unused".to_string()))
            }
            fn request_split_resize(
                &mut self,
                _: f64,
            ) -> Result<docking::DockedGeometryPlan, String> {
                Err("unused".to_string())
            }
            fn set_collapsed(
                &mut self,
                _: bool,
                _: &mut dyn FnMut(&docking::ManagedDockRecord) -> Result<(), String>,
            ) -> Result<ScreenRect, String> {
                Err("unused".to_string())
            }
            fn detach_and_restore(
                &mut self,
                _restore_frame: bool,
            ) -> Result<RestoreOutcome, String> {
                self.detach_calls += 1;
                if self.detach_calls == 1 {
                    // Simulate first detach timing out while staying docked!
                    Err("Timed out detaching docked host; recovery record preserved.".to_string())
                } else {
                    // Retry must NOT return fake `Ok(WindowGone)` if restore still fails!
                    Err("Detach retry restore failed; recovery record preserved.".to_string())
                }
            }
            fn restore_managed_record(
                &mut self,
                _: &docking::ManagedDockRecord,
                _: bool,
            ) -> Result<RestoreOutcome, String> {
                Err("unused".to_string())
            }
            fn apply_layout(
                &mut self,
                _: &SavedLayout,
            ) -> Result<docking::LayoutApplyPlan, String> {
                Err("unused".to_string())
            }
            fn raise_host_window(
                &mut self,
                _: &callyard_protocol::FocusedWindowHint,
            ) -> docking::OsRaiseOutcome {
                docking::OsRaiseOutcome::NoGuiWindow {
                    reason: "unused".to_string(),
                }
            }
            fn drain_events(&mut self) -> Vec<DockEvent> {
                Vec::new()
            }
            fn open_accessibility_settings(&self) -> Result<(), String> {
                Ok(())
            }
        }
        CompanionConfig {
            managed_dock: Some(seed_record.clone()),
            ..CompanionConfig::default()
        }
        .save_to_path(&tmp_cfg)
        .expect("seed recovery for detach timeout");
        cx.update(|cx| {
            let st = cx.global_mut::<CompanionAppState>();
            st.docking = Box::new(DetachTimeoutThenRetryBackend {
                status: docking::DockStatus {
                    mode: DockMode::DockedLeft,
                    attached_window_id: Some(seed_record.window_id),
                    supports_magnetic_docking: true,
                    trust: docking::AccessibilityTrust::Trusted,
                    ..docking::DockStatus::default()
                },
                detach_calls: 0,
            });
            handle_dock_ui_command(
                DockUiCommand::Detach {
                    restore_frame: true,
                },
                cx,
            );
            handle_dock_ui_command(
                DockUiCommand::Detach {
                    restore_frame: true,
                },
                cx,
            );
        });
        cx.run_until_parked();
        assert_eq!(
            CompanionConfig::load_from_path(&tmp_cfg).managed_dock,
            Some(seed_record.clone()),
            "Claude H1: detach timeout followed by failed retry must preserve managed_dock on disk"
        );

        // 10. R2-M1 + R2-L2: Detaching while host is full-screen (`DeferredNotRestorableNow`)
        //     MUST preserve `managed_dock` on disk & surface `pending_recovery`, while a later
        //     definitive `Restored` detach clears both `managed_dock` AND `pending_recovery`!
        #[allow(clippy::items_after_statements)]
        struct FullscreenDetachBackend {
            status: docking::DockStatus,
            outcome: RestoreOutcome,
        }
        #[allow(clippy::items_after_statements)]
        impl docking::WindowDockingBackend for FullscreenDetachBackend {
            fn status(&self) -> docking::DockStatus {
                self.status.clone()
            }
            fn accessibility_trust(&self) -> docking::AccessibilityTrust {
                docking::AccessibilityTrust::Trusted
            }
            fn refresh_trust(&mut self, _: Option<&str>) -> docking::AccessibilityTrust {
                docking::AccessibilityTrust::Trusted
            }
            fn update_displays(&mut self, _: Vec<DisplayInfo>) {}
            fn enumerate_windows(&mut self) -> Vec<docking::AttachableWindow> {
                Vec::new()
            }
            fn attach(
                &mut self,
                _: u32,
                _: DockMode,
                _: f64,
                _: Option<&docking::ManagedDockRecord>,
                _: &mut dyn FnMut(&docking::ManagedDockRecord) -> Result<(), String>,
            ) -> Result<docking::DockedGeometryPlan, docking::AttachError> {
                Err(docking::AttachError::clean("unused".to_string()))
            }
            fn request_split_resize(
                &mut self,
                _: f64,
            ) -> Result<docking::DockedGeometryPlan, String> {
                Err("unused".to_string())
            }
            fn set_collapsed(
                &mut self,
                _: bool,
                _: &mut dyn FnMut(&docking::ManagedDockRecord) -> Result<(), String>,
            ) -> Result<ScreenRect, String> {
                Err("unused".to_string())
            }
            fn detach_and_restore(&mut self, _: bool) -> Result<RestoreOutcome, String> {
                self.status.mode = DockMode::Floating;
                Ok(self.outcome)
            }
            fn restore_managed_record(
                &mut self,
                _: &docking::ManagedDockRecord,
                _: bool,
            ) -> Result<RestoreOutcome, String> {
                Ok(self.outcome)
            }
            fn apply_layout(
                &mut self,
                _: &SavedLayout,
            ) -> Result<docking::LayoutApplyPlan, String> {
                Err("unused".to_string())
            }
            fn raise_host_window(
                &mut self,
                _: &callyard_protocol::FocusedWindowHint,
            ) -> docking::OsRaiseOutcome {
                docking::OsRaiseOutcome::NoGuiWindow {
                    reason: "unused".to_string(),
                }
            }
            fn drain_events(&mut self) -> Vec<DockEvent> {
                Vec::new()
            }
            fn open_accessibility_settings(&self) -> Result<(), String> {
                Ok(())
            }
        }
        cx.update(|cx| {
            let st = cx.global_mut::<CompanionAppState>();
            st.last_state.pending_recovery = None;
            st.docking = Box::new(FullscreenDetachBackend {
                status: docking::DockStatus {
                    mode: DockMode::DockedLeft,
                    attached_window_id: Some(seed_record.window_id),
                    supports_magnetic_docking: true,
                    trust: docking::AccessibilityTrust::Trusted,
                    ..docking::DockStatus::default()
                },
                outcome: RestoreOutcome::DeferredNotRestorableNow,
            });
            handle_dock_ui_command(
                DockUiCommand::Detach {
                    restore_frame: true,
                },
                cx,
            );
            assert!(
                cx.global::<CompanionAppState>()
                    .last_state
                    .pending_recovery
                    .is_some(),
                "R2-M1: DeferredNotRestorableNow detach must surface pending_recovery banner"
            );
        });
        cx.run_until_parked();
        assert_eq!(
            CompanionConfig::load_from_path(&tmp_cfg).managed_dock,
            Some(seed_record.clone()),
            "R2-M1: detaching while host is full-screen must preserve managed_dock on disk"
        );
        cx.update(|cx| {
            let st = cx.global_mut::<CompanionAppState>();
            st.docking = Box::new(FullscreenDetachBackend {
                status: docking::DockStatus {
                    mode: DockMode::DockedLeft,
                    attached_window_id: Some(seed_record.window_id),
                    supports_magnetic_docking: true,
                    trust: docking::AccessibilityTrust::Trusted,
                    ..docking::DockStatus::default()
                },
                outcome: RestoreOutcome::Restored,
            });
            handle_dock_ui_command(
                DockUiCommand::Detach {
                    restore_frame: true,
                },
                cx,
            );
            assert!(
                cx.global::<CompanionAppState>()
                    .last_state
                    .pending_recovery
                    .is_none(),
                "R2-L2: successful detach must clear stale pending_recovery banner for same window"
            );
        });
        cx.run_until_parked();
        assert_eq!(CompanionConfig::load_from_path(&tmp_cfg).managed_dock, None);

        // 11. R3-M1: Switching docks from full-screen A (701) to B (702) MUST abort before
        //     staging B, preserve A's `managed_dock` on disk, and surface A's recovery banner!
        #[allow(clippy::items_after_statements)]
        struct SwitchFromFullscreenABackend {
            status: docking::DockStatus,
        }
        #[allow(clippy::items_after_statements)]
        impl docking::WindowDockingBackend for SwitchFromFullscreenABackend {
            fn status(&self) -> docking::DockStatus {
                self.status.clone()
            }
            fn accessibility_trust(&self) -> docking::AccessibilityTrust {
                docking::AccessibilityTrust::Trusted
            }
            fn refresh_trust(&mut self, _: Option<&str>) -> docking::AccessibilityTrust {
                docking::AccessibilityTrust::Trusted
            }
            fn update_displays(&mut self, _: Vec<DisplayInfo>) {}
            fn enumerate_windows(&mut self) -> Vec<docking::AttachableWindow> {
                Vec::new()
            }
            fn attach(
                &mut self,
                window_id: u32,
                _: DockMode,
                _: f64,
                _: Option<&docking::ManagedDockRecord>,
                _before_shrink: &mut dyn FnMut(&docking::ManagedDockRecord) -> Result<(), String>,
            ) -> Result<docking::DockedGeometryPlan, docking::AttachError> {
                if self
                    .status
                    .attached_window_id
                    .is_some_and(|w| w != window_id)
                {
                    // Simulate MacOsDockingBackend::attach receiving DeferredNotRestorableNow
                    // when detaching previous full-screen host A before staging B!
                    self.status.mode = DockMode::Floating;
                    self.status.attached_window_id = None;
                    return Err(docking::AttachError::unverified(
                        "Previous docked host is full-screen or hidden; detached while preserving its recovery record."
                            .to_string(),
                    ));
                }
                Err(docking::AttachError::clean("unused".to_string()))
            }
            fn request_split_resize(
                &mut self,
                _: f64,
            ) -> Result<docking::DockedGeometryPlan, String> {
                Err("unused".to_string())
            }
            fn set_collapsed(
                &mut self,
                collapsed: bool,
                _: &mut dyn FnMut(&docking::ManagedDockRecord) -> Result<(), String>,
            ) -> Result<ScreenRect, String> {
                self.status.collapsed_to_sliver = collapsed;
                Ok(ScreenRect::new(0.0, 38.0, 380.0, 800.0))
            }
            fn detach_and_restore(&mut self, _: bool) -> Result<RestoreOutcome, String> {
                self.status.mode = DockMode::Floating;
                self.status.attached_window_id = None;
                Ok(RestoreOutcome::Restored)
            }
            fn restore_managed_record(
                &mut self,
                _: &docking::ManagedDockRecord,
                _: bool,
            ) -> Result<RestoreOutcome, String> {
                Ok(RestoreOutcome::Restored)
            }
            fn apply_layout(
                &mut self,
                _: &SavedLayout,
            ) -> Result<docking::LayoutApplyPlan, String> {
                Err("unused".to_string())
            }
            fn raise_host_window(
                &mut self,
                _: &callyard_protocol::FocusedWindowHint,
            ) -> docking::OsRaiseOutcome {
                docking::OsRaiseOutcome::NoGuiWindow {
                    reason: "unused".to_string(),
                }
            }
            fn drain_events(&mut self) -> Vec<DockEvent> {
                Vec::new()
            }
            fn open_accessibility_settings(&self) -> Result<(), String> {
                Ok(())
            }
        }
        CompanionConfig {
            managed_dock: Some(seed_record.clone()),
            ..CompanionConfig::default()
        }
        .save_to_path(&tmp_cfg)
        .expect("seed A for R3-M1");
        cx.update(|cx| {
            let st = cx.global_mut::<CompanionAppState>();
            st.last_state.pending_recovery = None;
            st.docking = Box::new(SwitchFromFullscreenABackend {
                status: docking::DockStatus {
                    mode: DockMode::DockedLeft,
                    attached_window_id: Some(seed_record.window_id),
                    supports_magnetic_docking: true,
                    trust: docking::AccessibilityTrust::Trusted,
                    ..docking::DockStatus::default()
                },
            });
            handle_dock_ui_command(
                DockUiCommand::Attach {
                    window_id: 702,
                    side: DockMode::DockedLeft,
                    desired_width: Some(380.0),
                },
                cx,
            );
            assert_eq!(
                cx.global::<CompanionAppState>()
                    .last_state
                    .pending_recovery
                    .as_ref()
                    .map(|(_, r)| r.window_id),
                Some(seed_record.window_id),
                "R3-M1: switching from full-screen A to B must surface A's recovery banner"
            );
        });
        cx.run_until_parked();
        assert_eq!(
            CompanionConfig::load_from_path(&tmp_cfg).managed_dock,
            Some(seed_record.clone()),
            "R3-M1: switching from full-screen A to B must preserve A's managed_dock on disk"
        );

        // 12. R3-M2: Collapsing, expanding, and detaching window B (702) MUST NOT erase A's
        //     (701) preserved recovery banner!
        cx.update(|cx| {
            let st = cx.global_mut::<CompanionAppState>();
            st.docking = Box::new(SwitchFromFullscreenABackend {
                status: docking::DockStatus {
                    mode: DockMode::DockedLeft,
                    attached_window_id: Some(702),
                    collapsed_to_sliver: false,
                    supports_magnetic_docking: true,
                    trust: docking::AccessibilityTrust::Trusted,
                    ..docking::DockStatus::default()
                },
            });
            handle_dock_ui_command(DockUiCommand::ToggleCollapseToSliver, cx);
            assert_eq!(
                cx.global::<CompanionAppState>()
                    .last_state
                    .pending_recovery
                    .as_ref()
                    .map(|(_, r)| r.window_id),
                Some(seed_record.window_id),
                "R3-M2: collapsing B must NOT clear A's recovery banner"
            );
            handle_dock_ui_command(DockUiCommand::ToggleCollapseToSliver, cx);
            assert_eq!(
                cx.global::<CompanionAppState>()
                    .last_state
                    .pending_recovery
                    .as_ref()
                    .map(|(_, r)| r.window_id),
                Some(seed_record.window_id),
                "R3-M2: expanding B must NOT clear A's recovery banner"
            );
            handle_dock_ui_command(
                DockUiCommand::Detach {
                    restore_frame: true,
                },
                cx,
            );
            assert_eq!(
                cx.global::<CompanionAppState>()
                    .last_state
                    .pending_recovery
                    .as_ref()
                    .map(|(_, r)| r.window_id),
                Some(seed_record.window_id),
                "R3-M2: detaching B must NOT clear A's recovery banner"
            );
        });
        cx.run_until_parked();

        let _ = std::fs::remove_file(&tmp_cfg);
    }

    #[gpui_kit::test]
    #[allow(clippy::unused_async, clippy::too_many_lines)]
    async fn composer_at_mention_keystrokes_return_to_send_and_ui_ux_self_audit(
        cx: &mut TestAppContext,
    ) {
        cx.update(|cx| {
            gpui_kit::init(cx);
            register_keybindings(cx);
        });

        let mut st = CompanionState::new(ThemeId::SwitchboardObsidian, false);
        st.apply_snapshot(
            populated_snapshot(),
            vec!["groups_v1".into()],
            SnapshotSyncMode::InitialConnect,
            1000,
            100,
        );
        // Open an OperatorReply in the Inspector Drawer to verify both `/ui-ux self-audit`
        // controls AND that Esc dismisses an active `@` mention without closing the Inspector!
        st.active_tab = crate::state::ActiveTab::Stream;
        st.inspected = Some(crate::state::InspectedDetail::OperatorReply(
            callyard_protocol::OperatorMailboxEntryView {
                msg_id: "msg-r7x".to_string(),
                short_id: "r7x".to_string(),
                parent_msg_id: Some("msg-m2p".to_string()),
                parent_short_id: Some("m2p".to_string()),
                sender_name: "alpha".to_string(),
                sender_conv_id: Some("conv-alpha".to_string()),
                sender_epoch: Some(1),
                body_preview: "Long operator reply preview that should wrap cleanly inside the scrollable inspector drawer.".to_string(),
                received_at: 1020,
                read_at: None,
                dismissed_at: None,
            },
        ));

        let mut view_holder: Option<Entity<CompanionView>> = None;
        let handle = cx.open_window(Size::new(px(360.0), px(720.0)), |window, cx| {
            let view = cx.new(|cx| {
                CompanionView::new(
                    st,
                    CompanionClient::new("/nonexistent/broker.sock".into()),
                    None,
                    None,
                    window,
                    cx,
                )
            });
            view_holder = Some(view.clone());
            gpui_kit::base::Root::new(view, window, cx)
        });
        let view = view_holder.expect("view initialized");

        // 1. Verify `/ui-ux self-audit` OperatorReply inspector controls exist & are visible.
        cx.update_window(handle.into(), |_, window, cx| {
            window.render_frame(cx);
            assert!(
                window.find("btn-close-inspector-reply").visible(),
                "OperatorReply inspector must render an explicit close button"
            );
            assert!(
                window.find("btn-inspector-reply-op").visible(),
                "OperatorReply inspector must render a direct Reply action"
            );
            // Focus the Composer input, then type `@` via real text input simulation.
            view.update(cx, |v, cx| {
                v.composer_input.update(cx, |inp, cx| {
                    inp.focus(window, cx);
                });
            });
            window.render_frame(cx);
        })
        .expect("render initial and focus composer");
        cx.simulate_input(handle.into(), "@");
        cx.run_until_parked();
        cx.update_window(handle.into(), |_, window, cx| {
            window.render_frame(cx);
            assert_eq!(view.read(cx).state.active_mention_query(), Some(""));
            assert!(
                window.find("mention-cand-0").visible(),
                "Astra L2: typing `@` in Composer must render accessible `#mention-cand-0` Button"
            );
            let cands = view.read(cx).state.mention_candidates();
            assert!(
                cands.len() >= 2,
                "typing `@` in Composer must populate ranked mention candidates"
            );
            assert_eq!(cands[0].token, "@alpha");
            assert_eq!(view.read(cx).state.mention_selected_idx, 0);
        })
        .expect("render initial mention popup");

        // 2. Real GPUI `down` / `up` / `tab` keystrokes (`Astra M1`):
        //    `down` moves selection to index 1, `up` back to 0, `tab` accepts `@alpha` and
        //    MUST keep keyboard focus inside `composer_input` (never tabbing focus away)!
        cx.simulate_keystrokes(handle.into(), "down");
        cx.update_window(handle.into(), |_, window, cx| {
            window.render_frame(cx);
            assert_eq!(
                view.read(cx).state.mention_selected_idx,
                1,
                "Down key in ComposerMentionOpen context must advance mention selection"
            );
        })
        .expect("down keystroke");

        cx.simulate_keystrokes(handle.into(), "up");
        cx.update_window(handle.into(), |_, window, cx| {
            window.render_frame(cx);
            assert_eq!(
                view.read(cx).state.mention_selected_idx,
                0,
                "Up key in ComposerMentionOpen context must move mention selection back to 0"
            );
        })
        .expect("up keystroke");

        cx.simulate_keystrokes(handle.into(), "tab");
        cx.update_window(handle.into(), |_, window, cx| {
            window.render_frame(cx);
            let v = view.read(cx);
            assert_eq!(
                v.state.target_tokens,
                vec!["@alpha".to_string()],
                "Tab in ComposerMentionOpen context must accept the highlighted candidate"
            );
            assert_eq!(v.state.draft_text, "");
            assert!(
                v.composer_input
                    .read(cx)
                    .focus_handle(cx)
                    .is_focused(window),
                "Tab acceptance must keep keyboard focus in Composer input"
            );
            assert!(
                window.find("btn-clear-targets").visible(),
                "Clear recipients button must be visible once a target is selected"
            );
        })
        .expect("tab accept keystroke");

        // Let the offline `/nonexistent/broker.sock` preview attempt from Tab-accept settle
        // before seeding a synthetic resolved preview for steps 3–5.
        cx.run_until_parked();

        // 3. Astra H1: While `@alpha` is selected with a resolved preview, typing `@typo` +
        //    pressing `enter` MUST NOT send `@typo` to `@alpha`!
        cx.update_window(handle.into(), |_, window, cx| {
            view.update(cx, |v, cx| {
                v.state.preview_failed = false;
                v.state.composer_error = None;
                v.state.recipient_preview = Some(callyard_protocol::RecipientPreviewView {
                    recipients: vec!["@alpha".to_string()],
                    resolved: vec![callyard_protocol::ResolvedRecipientSummary {
                        conversation_id: "conv-alpha".to_string(),
                        name: "alpha".to_string(),
                        membership_epoch: 1,
                        status: "active".to_string(),
                    }],
                    active_count: 1,
                    offline_count: 0,
                    total_count: 1,
                    is_broadcast: false,
                    recipient_digest: "dg-alpha".to_string(),
                });
                v.composer_input.update(cx, |inp, cx| {
                    inp.focus(window, cx);
                });
            });
            window.render_frame(cx);
        })
        .expect("seed preview for typo");
        cx.simulate_input(handle.into(), "@typo");
        cx.run_until_parked();
        cx.update_window(handle.into(), |_, window, cx| {
            window.render_frame(cx);
        })
        .expect("render typo frame");

        cx.simulate_keystrokes(handle.into(), "enter");
        cx.update_window(handle.into(), |_, window, cx| {
            window.render_frame(cx);
            let v = view.read(cx);
            assert!(
                v.state.submitted_op.is_none(),
                "Astra H1: Return on unresolved `@typo` must NOT submit to previous `@alpha` target!"
            );
            assert!(
                v.state
                    .composer_error
                    .as_deref()
                    .is_some_and(|e| e.contains("@typo")),
                "Unresolved `@typo` must show a clear inline error"
            );
        })
        .expect("enter blocked on typo");

        // 4a. Astra H3: Pressing `escape` while focus is in Stream search (NOT Composer)
        //     must NOT authorize literal delivery of `@typo` in Composer!
        cx.update_window(handle.into(), |_, window, cx| {
            view.update(cx, |v, cx| {
                v.search_input.update(cx, |inp, cx| inp.focus(window, cx));
            });
            window.render_frame(cx);
        })
        .expect("focus search input");
        cx.simulate_keystrokes(handle.into(), "escape");
        cx.update_window(handle.into(), |_, window, cx| {
            window.render_frame(cx);
            assert_eq!(
                view.read(cx).state.mention_dismissed_query,
                None,
                "Astra H3: Esc from Stream search must NOT dismiss Composer's unresolved `@typo`"
            );
            // Re-open Inspector and return focus to Composer for step 4b.
            view.update(cx, |v, cx| {
                v.state.inspected = Some(crate::state::InspectedDetail::OperatorReply(
                    callyard_protocol::OperatorMailboxEntryView {
                        msg_id: "msg-r7x".to_string(),
                        short_id: "r7x".to_string(),
                        parent_msg_id: Some("msg-m2p".to_string()),
                        parent_short_id: Some("m2p".to_string()),
                        sender_name: "alpha".to_string(),
                        sender_conv_id: Some("conv-alpha".to_string()),
                        sender_epoch: Some(1),
                        body_preview: "Long operator reply preview that should wrap cleanly inside the scrollable inspector drawer.".to_string(),
                        received_at: 1020,
                        read_at: None,
                        dismissed_at: None,
                    },
                ));
                v.composer_input.update(cx, |inp, cx| inp.focus(window, cx));
            });
            window.render_frame(cx);
        })
        .expect("re-focus composer");

        // 4b. Astra M1: Pressing `escape` while Composer is focused & `@typo` is active MUST
        //     dismiss the mention guard WITHOUT closing the open Inspector Drawer!
        cx.simulate_keystrokes(handle.into(), "escape");
        cx.update_window(handle.into(), |_, window, cx| {
            window.render_frame(cx);
            let v = view.read(cx);
            assert_eq!(
                v.state.mention_dismissed_query.as_deref(),
                Some("typo"),
                "Escape must dismiss the active mention query"
            );
            assert!(
                v.state.inspected.is_some(),
                "Astra M1: Escape dismissing a Composer mention must NOT close the Inspector Drawer"
            );
        })
        .expect("escape dismisses mention only");

        // 4c. Astra M3: Return MUST NOT submit while an inline group dialog is open!
        cx.update_window(handle.into(), |_, window, cx| {
            view.update(cx, |v, cx| {
                v.state.draft_text.clear();
                v.composer_input.update(cx, |inp, cx| {
                    inp.set_value("", window, cx);
                    inp.focus(window, cx);
                });
                v.state.group_dialog = Some(crate::state::GroupDialogMode::Create {
                    parent_group_id: None,
                    parent_name: None,
                });
            });
            window.render_frame(cx);
        })
        .expect("open group dialog");
        cx.simulate_input(handle.into(), "blocked by group dialog");
        cx.run_until_parked();
        cx.simulate_keystrokes(handle.into(), "enter");
        cx.update_window(handle.into(), |_, window, cx| {
            window.render_frame(cx);
            assert!(
                view.read(cx).state.submitted_op.is_none(),
                "Astra M3: Return must NOT submit Composer while inline group dialog is open"
            );
            view.update(cx, |v, _| v.state.group_dialog = None);
            window.render_frame(cx);
        })
        .expect("close group dialog");

        // 5. Return to send: clearing `@typo` and typing a normal message when a valid recipient
        //    preview is resolved and pressing `enter` MUST submit the Composer (`submitted_op`)!
        cx.update_window(handle.into(), |_, window, cx| {
            view.update(cx, |v, cx| {
                v.state.draft_text.clear();
                v.composer_input.update(cx, |inp, cx| {
                    inp.set_value("", window, cx);
                    inp.focus(window, cx);
                });
            });
            window.render_frame(cx);
        })
        .expect("clear draft");
        cx.simulate_input(handle.into(), "hello via return key");
        cx.run_until_parked();
        cx.update_window(handle.into(), |_, window, cx| {
            window.render_frame(cx);
        })
        .expect("render message frame");

        cx.simulate_keystrokes(handle.into(), "enter");
        cx.update_window(handle.into(), |_, window, cx| {
            window.render_frame(cx);
            let v = view.read(cx);
            let sub = v
                .state
                .submitted_op
                .as_ref()
                .expect("Return key with valid target + preview must submit Composer");
            assert_eq!(sub.draft, "hello via return key");
            assert_eq!(sub.target_tokens, vec!["@alpha".to_string()]);
        })
        .expect("return submits composer");

        // 6. Verify `/ui-ux self-audit` OperatorReply inspector buttons actually work end-to-end:
        //    clicking `btn-inspector-reply-op` primes ReplyTo mode, and `btn-close-inspector-reply`
        //    closes the Inspector Drawer cleanly.
        cx.run_until_parked();
        cx.update_window(handle.into(), |_, window, cx| {
            view.update(cx, |v, _| v.state.clear_composer_op_tracking());
            window.render_frame(cx);
            window.click("btn-inspector-reply-op", cx);
            window.render_frame(cx);
            assert!(
                matches!(
                    view.read(cx).state.composer_mode,
                    crate::state::ComposerMode::ReplyTo { ref short_id, .. } if short_id == "r7x"
                ),
                "OperatorReply Reply button must switch Composer into ReplyTo #r7x"
            );
            window.click("btn-close-inspector-reply", cx);
            window.render_frame(cx);
            assert!(
                view.read(cx).state.inspected.is_none(),
                "OperatorReply close button must dismiss the Inspector Drawer"
            );
        })
        .expect("operator reply inspector actions");
    }

    #[gpui_kit::test]
    #[allow(clippy::unused_async, clippy::too_many_lines)]
    async fn companion_full_daemon_lifecycle_start_restart_stop_and_quit_stop(
        cx: &mut TestAppContext,
    ) {
        use std::sync::Mutex;

        struct MockDaemonLifecycle {
            state: Mutex<DaemonLaunchdState>,
            fail_stop_msg: Mutex<Option<String>>,
            starts: Mutex<usize>,
            restarts: Mutex<usize>,
            stops: Mutex<usize>,
        }

        impl panel_macos::DaemonLifecycleBackend for MockDaemonLifecycle {
            fn probe_status(&self) -> DaemonLaunchdState {
                self.state.lock().expect("lock").clone()
            }
            fn start_daemon(
                &self,
                _broker_sock: &std::path::Path,
            ) -> Result<DaemonLaunchdState, String> {
                *self.starts.lock().expect("lock") += 1;
                let next = DaemonLaunchdState::Running { pid: Some(4242) };
                *self.state.lock().expect("lock") = next.clone();
                Ok(next)
            }
            fn restart_daemon(
                &self,
                _broker_sock: &std::path::Path,
            ) -> Result<DaemonLaunchdState, String> {
                *self.restarts.lock().expect("lock") += 1;
                let next = DaemonLaunchdState::Running { pid: Some(5353) };
                *self.state.lock().expect("lock") = next.clone();
                Ok(next)
            }
            fn stop_daemon(
                &self,
                _broker_sock: &std::path::Path,
            ) -> Result<DaemonLaunchdState, String> {
                *self.stops.lock().expect("lock") += 1;
                if let Some(ref err) = *self.fail_stop_msg.lock().expect("lock") {
                    return Err(err.clone());
                }
                let next = DaemonLaunchdState::Stopped;
                *self.state.lock().expect("lock") = next.clone();
                Ok(next)
            }
        }

        cx.update(|cx| {
            gpui_kit::init(cx);
            register_keybindings(cx);
        });

        let mock_lc = Arc::new(MockDaemonLifecycle {
            state: Mutex::new(DaemonLaunchdState::NotInstalled),
            fail_stop_msg: Mutex::new(None),
            starts: Mutex::new(0),
            restarts: Mutex::new(0),
            stops: Mutex::new(0),
        });

        let mut init_state = CompanionState::new(ThemeId::SwitchboardObsidian, false);
        init_state.set_offline("connect failed".to_string());
        init_state.daemon_launchd_state = DaemonLaunchdState::NotInstalled;

        let client = CompanionClient::new("/nonexistent/lifecycle.sock".into());
        let (sh, _rx) = spawn_daemon_stream(client.clone());
        sh.shutdown();
        let vm = init_state.to_tray_view_model(true, false);

        cx.update(|cx| {
            let (hotkeys, _) = GlobalHotkeyManager::init(None, &[]);
            cx.set_global(CompanionAppState {
                tray: None,
                vm,
                docking: Box::new(docking::FloatingNoopBackend::new(
                    docking::AccessibilityTrust::Denied,
                )),
                daemon_lifecycle: Arc::clone(&mock_lc)
                    as Arc<dyn panel_macos::DaemonLifecycleBackend>,
                lifecycle_gen: 0,
                last_frontmost_pid: None,
                auto_paired_for_nonempty_yard: false,
                auto_pair_in_flight: false,
                auto_pair_generation: 0,
                user_cleared_host_pair: false,
                hotkeys,
                displays: vec![DisplayInfo::fallback_primary()],
                stream_handle: Arc::new(sh),
                client: client.clone(),
                sidebar_window: None,
                sidebar_view: None,
                sidebar_opening: false,
                sliver_window: None,
                sliver_view: None,
                sliver_opening: false,
                pending_confirmation_detail_id: None,
                pending_open_preferences: false,
                pending_open_dock_modal: false,
                pending_sidebar_rect: None,
                cached_fonts: None,
                last_state: init_state.clone(),
                config_override_path: None,
            });
        });

        let real_cb: ui::DockingActionCallback = Arc::new(handle_dock_ui_command);
        let mut view_holder: Option<Entity<CompanionView>> = None;
        let handle = cx.open_window(Size::new(px(390.0), px(720.0)), |window, cx| {
            let view = cx.new(|cx| {
                CompanionView::new_with_fonts(
                    init_state,
                    client.clone(),
                    Some(Arc::clone(&cx.global::<CompanionAppState>().stream_handle)),
                    None,
                    None,
                    Some(real_cb),
                    Some(vec!["Menlo".to_string()]),
                    window,
                    cx,
                )
            });
            view_holder = Some(view.clone());
            gpui_kit::base::Root::new(view, window, cx)
        });
        let view = view_holder.expect("view initialized");
        cx.update(|cx| {
            let st = cx.global_mut::<CompanionAppState>();
            st.sidebar_window = Some(handle.into());
            st.sidebar_view = Some(view.clone());
        });

        // 1. NotInstalled offline banner renders `Copy install command`, NOT `Start Daemon`.
        cx.update_window(handle.into(), |_, window, cx| {
            window.render_frame(cx);
            assert!(
                window.find("btn-copy-install-cmd").visible(),
                "NotInstalled state must guide user with Copy install command"
            );
            assert!(
                !window
                    .try_find("btn-start-daemon")
                    .is_some_and(|n| n.visible()),
                "NotInstalled state must not show Start Daemon"
            );
        })
        .expect("not installed banner");

        // 2. Installed & Stopped offline banner shows `Start Daemon`; clicking it starts daemon!
        *mock_lc.state.lock().expect("lock") = DaemonLaunchdState::Stopped;
        cx.update(|cx| {
            cx.global_mut::<CompanionAppState>()
                .last_state
                .daemon_launchd_state = DaemonLaunchdState::Stopped;
            sync_daemon_lifecycle_state_to_ui(cx);
        });
        cx.update_window(handle.into(), |_, window, cx| {
            window.render_frame(cx);
            assert!(
                window.find("btn-start-daemon").visible(),
                "Stopped LaunchAgent offline banner must show Start Daemon"
            );
            window.click("btn-start-daemon", cx);
            window.render_frame(cx);
        })
        .expect("click start daemon");
        cx.run_until_parked();
        cx.update(|cx| {
            assert_eq!(*mock_lc.starts.lock().expect("lock"), 1);
            let v = view.read(cx);
            assert_eq!(
                v.state.daemon_launchd_state,
                DaemonLaunchdState::Running { pid: Some(4242) }
            );
            assert!(v.state.daemon_lifecycle_busy.is_none());
            assert!(
                v.state
                    .notice
                    .as_ref()
                    .is_some_and(|n| n.message.contains("started (pid 4242)"))
            );
        });

        // 3. Preferences modal shows `Restart`, `Stop Daemon`, and Window & Host App behavior toggles!
        cx.update_window(handle.into(), |_, window, cx| {
            view.update(cx, |v, cx| v.open_settings(window, cx));
            window.render_frame(cx);
            assert!(window.find("btn-settings-restart-daemon").visible());
            assert!(window.find("btn-settings-stop-daemon").visible());
            assert!(window.find("btn-settings-always-on-top").visible());
            assert!(window.find("btn-settings-surface-host").visible());
            assert!(window.find("btn-settings-auto-pair").visible());
            assert!(!view.read(cx).state.always_on_top);
            assert!(view.read(cx).state.surface_with_host_app);
            assert!(view.read(cx).state.auto_pair_on_first_join);
            window.click("btn-settings-always-on-top", cx);
            window.click("btn-settings-restart-daemon", cx);
            window.render_frame(cx);
        })
        .expect("click restart & always-on-top in settings");
        cx.run_until_parked();
        cx.update(|cx| {
            assert!(
                view.read(cx).state.always_on_top,
                "toggling Always on Top in Preferences must update live state"
            );
            assert_eq!(*mock_lc.restarts.lock().expect("lock"), 1);
            assert_eq!(
                view.read(cx).state.daemon_launchd_state,
                DaemonLaunchdState::Running { pid: Some(5353) }
            );
        });

        cx.update_window(handle.into(), |_, window, cx| {
            window.render_frame(cx);
            window.click("btn-settings-stop-daemon", cx);
            window.render_frame(cx);
        })
        .expect("click stop in settings");
        cx.run_until_parked();
        cx.update(|cx| {
            assert_eq!(*mock_lc.stops.lock().expect("lock"), 1);
            let v = view.read(cx);
            assert_eq!(v.state.daemon_launchd_state, DaemonLaunchdState::Stopped);
            assert!(
                v.state
                    .notice
                    .as_ref()
                    .is_some_and(|n| n.message.contains("stopped"))
            );
        });

        // 4. Failed QuitAndStopDaemon (e.g., unmanaged terminal daemon) MUST NOT silently quit
        //    and MUST surface an honest Error notice!
        *mock_lc.state.lock().expect("lock") = DaemonLaunchdState::Running { pid: Some(5353) };
        *mock_lc.fail_stop_msg.lock().expect("lock") =
            Some("Daemon is running outside launchd — stop it in your terminal.".to_string());
        cx.update(|cx| {
            cx.global_mut::<CompanionAppState>()
                .last_state
                .daemon_launchd_state = DaemonLaunchdState::Running { pid: Some(5353) };
            sync_daemon_lifecycle_state_to_ui(cx);
            handle_dock_ui_command(DockUiCommand::QuitAndStopDaemon, cx);
        });
        cx.run_until_parked();
        cx.update(|cx| {
            let v = view.read(cx);
            assert!(v.state.daemon_lifecycle_busy.is_none());
            let notice = v
                .state
                .notice
                .as_ref()
                .expect("failed QuitAndStopDaemon must surface error notice");
            assert_eq!(notice.level, NoticeLevel::Error);
            assert!(notice.message.contains("outside launchd"));
            assert_eq!(
                v.state.daemon_launchd_state,
                DaemonLaunchdState::Running { pid: Some(5353) }
            );
        });

        // 5. Astra H3: When Companion is Untrusted/Revoked, destructive lifecycle actions
        //    (`StopDaemon`, `RestartDaemon`, `QuitAndStopDaemon`) MUST be rejected centrally
        //    without invoking the backend!
        let stops_before_revoke = *mock_lc.stops.lock().expect("lock");
        cx.update(|cx| {
            let st = cx.global_mut::<CompanionAppState>();
            st.last_state.set_untrusted("companion revoked".to_string());
            if let Some(ref view) = st.sidebar_view {
                let v = view.clone();
                v.update(cx, |this, cx| {
                    this.state.set_untrusted("companion revoked".to_string());
                    cx.notify();
                });
            }
            handle_dock_ui_command(DockUiCommand::StopDaemon, cx);
        });
        cx.run_until_parked();
        cx.update(|cx| {
            assert_eq!(
                *mock_lc.stops.lock().expect("lock"),
                stops_before_revoke,
                "Astra H3: revoked Companion MUST NOT invoke stop_daemon backend"
            );
            let notice = view
                .read(cx)
                .state
                .notice
                .as_ref()
                .expect("revoked stop must surface error notice");
            assert_eq!(notice.level, NoticeLevel::Error);
            assert!(notice.message.contains("untrusted or revoked"));
        });
    }

    #[test]
    fn frontmost_surface_tracks_accessory_transitions_and_suppresses_during_confirmation_modal() {
        let paired = PairedHostApp {
            pid: Some(100),
            bundle_id: Some("com.cmuxterm.app".to_string()),
            app_name: "cmux".to_string(),
            source: PairedHostSource::AutoFirstJoin {
                member_name: "alpha".to_string(),
            },
        };
        let cmux = panel_macos::FrontmostApp {
            pid: 100,
            bundle_id: "com.cmuxterm.app".to_string(),
            name: "cmux".to_string(),
            is_regular: true,
        };
        let companion_accessory = panel_macos::FrontmostApp {
            pid: 200,
            bundle_id: "dev.callyard.companion".to_string(),
            name: "CallyardCompanion".to_string(),
            is_regular: false,
        };
        let spotlight_accessory = panel_macos::FrontmostApp {
            pid: 300,
            bundle_id: "com.apple.Spotlight".to_string(),
            name: "Spotlight".to_string(),
            is_regular: false,
        };
        let chrome = panel_macos::FrontmostApp {
            pid: 400,
            bundle_id: "com.google.Chrome".to_string(),
            name: "Google Chrome".to_string(),
            is_regular: true,
        };

        let mut last_pid = None;
        // Initial switch to cmux -> raises once.
        assert!(evaluate_frontmost_surface_transition(
            &mut last_pid,
            Some(&cmux),
            200,
            Some(&paired),
            false
        ));
        // Staying on cmux -> does NOT repeatedly raise.
        assert!(!evaluate_frontmost_surface_transition(
            &mut last_pid,
            Some(&cmux),
            200,
            Some(&paired),
            false
        ));
        // M6: Switch to Companion in Accessory policy -> updates last_pid, does not raise.
        assert!(!evaluate_frontmost_surface_transition(
            &mut last_pid,
            Some(&companion_accessory),
            200,
            Some(&paired),
            false
        ));
        assert_eq!(last_pid, Some(200));
        // Returning to cmux after Accessory Companion -> MUST raise!
        assert!(evaluate_frontmost_surface_transition(
            &mut last_pid,
            Some(&cmux),
            200,
            Some(&paired),
            false
        ));
        // M6: Switch to Spotlight (Accessory) -> back to cmux -> MUST raise!
        assert!(!evaluate_frontmost_surface_transition(
            &mut last_pid,
            Some(&spotlight_accessory),
            200,
            Some(&paired),
            false
        ));
        assert!(evaluate_frontmost_surface_transition(
            &mut last_pid,
            Some(&cmux),
            200,
            Some(&paired),
            false
        ));
        // Switch to unrelated Chrome -> does NOT raise.
        assert!(!evaluate_frontmost_surface_transition(
            &mut last_pid,
            Some(&chrome),
            200,
            Some(&paired),
            false
        ));
        // H2: Returning to cmux while a confirmation modal is open MUST suppress automatic raising!
        assert!(!evaluate_frontmost_surface_transition(
            &mut last_pid,
            Some(&cmux),
            200,
            Some(&paired),
            true
        ));
    }

    #[test]
    fn select_unambiguous_auto_dock_window_handles_exact_title_single_and_ambiguous_multi_window() {
        let mk = |wid: u32, pid: u32, title: &str, fs: bool, min: bool, on: bool| {
            docking::AttachableWindow {
                window_id: wid,
                pid,
                pid_start_time: 10,
                bundle_id: "com.cmuxterm.app".to_string(),
                app_name: "cmux".to_string(),
                title: title.to_string(),
                frame: docking::ScreenRect::new(0.0, 0.0, 1200.0, 800.0),
                display_id: 1,
                is_terminal_host: true,
                is_fullscreen: fs,
                is_minimized: min,
                is_onscreen: on,
            }
        };
        let empty_hint = callyard_protocol::FocusedWindowHint {
            bundle_id: None,
            app_pid: None,
            window_id: None,
            title: None,
            root_pid: Some(400),
            tmux_client_pid: None,
        };

        // Single eligible window -> auto-docks cleanly.
        let one_win = vec![
            mk(10, 100, "main", false, false, true),
            mk(11, 100, "minimized", false, true, true),
            mk(12, 100, "fullscreen", true, false, true),
            mk(13, 100, "other-space", false, false, false),
            mk(99, 999, "wrong-pid", false, false, true),
        ];
        assert_eq!(
            select_unambiguous_auto_dock_window(100, &empty_hint, &one_win),
            Some(10)
        );

        // M1: Multiple eligible windows for same app with non-numeric/absent window_id & no title
        // -> MUST refuse to guess an unrelated window!
        let two_wins = vec![
            mk(10, 100, "work-a", false, false, true),
            mk(20, 100, "work-b", false, false, true),
        ];
        let non_numeric_hint = callyard_protocol::FocusedWindowHint {
            window_id: Some("term_abc".to_string()),
            ..empty_hint.clone()
        };
        assert_eq!(
            select_unambiguous_auto_dock_window(100, &non_numeric_hint, &two_wins),
            None
        );

        // Exact unique title disambiguates between multiple windows.
        let title_hint = callyard_protocol::FocusedWindowHint {
            title: Some("work-b".to_string()),
            ..empty_hint.clone()
        };
        assert_eq!(
            select_unambiguous_auto_dock_window(100, &title_hint, &two_wins),
            Some(20)
        );

        // Duplicate titles stay ambiguous -> None.
        let dup_titles = vec![
            mk(10, 100, "zsh", false, false, true),
            mk(20, 100, "zsh", false, false, true),
        ];
        let dup_hint = callyard_protocol::FocusedWindowHint {
            title: Some("zsh".to_string()),
            ..empty_hint.clone()
        };
        assert_eq!(
            select_unambiguous_auto_dock_window(100, &dup_hint, &dup_titles),
            None
        );

        // Exact numeric CGWindowID picks that window (only if PID also matches!).
        let wid_hint = callyard_protocol::FocusedWindowHint {
            window_id: Some("20".to_string()),
            ..empty_hint
        };
        assert_eq!(
            select_unambiguous_auto_dock_window(100, &wid_hint, &two_wins),
            Some(20)
        );
        assert_eq!(
            select_unambiguous_auto_dock_window(999, &wid_hint, &two_wins),
            None
        );
    }

    #[gpui_kit::test]
    #[allow(clippy::too_many_lines)]
    fn auto_pair_stale_resolution_yard_turnover_pending_recovery_and_reset_defaults(
        cx: &mut gpui_kit::TestAppContext,
    ) {
        cx.update(|cx| {
            gpui_kit::init(cx);
            register_keybindings(cx);
        });

        let cfg_path = std::env::temp_dir().join(format!(
            "callyard-autopair-test-{}-{}.json",
            std::process::id(),
            now_ms()
        ));
        let cfg = CompanionConfig::default();
        cfg.save_to_path(&cfg_path).expect("save cfg");

        let mk_member = |name: &str, conv: &str, epoch: i64, att_gen: i64, root_pid: u32| {
            let mut m = populated_snapshot().members[0].clone();
            m.name = name.to_string();
            m.conversation_id = conv.to_string();
            m.native_session_id = conv.to_string();
            m.membership_epoch = epoch;
            m.attachment_gen = att_gen;
            m.host_window_hint = Some(callyard_protocol::FocusedWindowHint {
                bundle_id: None,
                app_pid: None,
                window_id: Some("10".to_string()),
                title: Some("dev".to_string()),
                root_pid: Some(root_pid),
                tmux_client_pid: None,
            });
            m
        };

        let mk_snap = |members: Vec<MemberSummary>| {
            let mut s = populated_snapshot();
            s.total_members = members.len();
            s.members = members;
            s.pending_confirmations.clear();
            s.total_pending_confirmations = 0;
            s.recent_alerts.clear();
            s.operator_mailbox.clear();
            s
        };

        let client = CompanionClient::new("/nonexistent/autopair.sock".into());
        let (sh, _rx) = spawn_daemon_stream(client.clone());
        sh.shutdown();

        let mut init_state = CompanionState::new(ThemeId::SwitchboardObsidian, false);
        init_state.apply_config(&cfg, 1_000);
        init_state.apply_snapshot(
            mk_snap(vec![mk_member("alpha", "conv-1", 1, 1, 400)]),
            vec![],
            client::SnapshotSyncMode::InitialConnect,
            1_000,
            100,
        );
        // Seed an armed confirmation modal + confirmation row to verify H2 re-arming!
        init_state.modal_opened_at_ms = 100;
        init_state.active_confirmation_detail = Some(callyard_protocol::ConfirmationDetailView {
            confirmation_id: "cfm-1".to_string(),
            action_kind: "join_proposal".to_string(),
            binding_sha256: "deadbeef".to_string(),
            status: "pending".to_string(),
            initiator_surface: "agent_session".to_string(),
            approver_surface: None,
            display_summary: "Approve join".to_string(),
            display_json: Some(serde_json::json!({"complete": true})),
            created_at: 90,
            expires_at: 9_999_999_999,
        });
        init_state.attention_rows.push(state::AttentionRow {
            key: "cfm:cfm-1".to_string(),
            title: "join_proposal".to_string(),
            subtitle: "Approve join".to_string(),
            badge: "PENDING".to_string(),
            is_urgent: false,
            first_seen_ms: 100,
            obsolete: false,
            kind: state::AttentionKind::Confirmation(callyard_protocol::ConfirmationSummaryView {
                confirmation_id: "cfm-1".to_string(),
                action_kind: "join_proposal".to_string(),
                binding_sha256: "deadbeef".to_string(),
                status: "pending".to_string(),
                initiator_surface: "agent_session".to_string(),
                approver_surface: None,
                summary_preview: "Approve join".to_string(),
                has_full_detail: true,
                created_at: 90,
                expires_at: 9_999_999_999,
            }),
        });

        let vm = init_state.to_tray_view_model(false, false);

        cx.update(|cx| {
            let (hotkeys, _) = GlobalHotkeyManager::init(None, &[]);
            cx.set_global(CompanionAppState {
                tray: None,
                vm,
                docking: Box::new(docking::FloatingNoopBackend::new(
                    docking::AccessibilityTrust::Trusted,
                )),
                daemon_lifecycle: Arc::new(panel_macos::PlatformDaemonLifecycle),
                lifecycle_gen: 0,
                last_frontmost_pid: None,
                auto_paired_for_nonempty_yard: false,
                auto_pair_in_flight: false,
                auto_pair_generation: 0,
                user_cleared_host_pair: false,
                hotkeys,
                displays: vec![DisplayInfo::fallback_primary()],
                stream_handle: Arc::new(sh),
                client: client.clone(),
                sidebar_window: None,
                sidebar_view: None,
                sidebar_opening: false,
                sliver_window: None,
                sliver_view: None,
                sliver_opening: false,
                pending_confirmation_detail_id: None,
                pending_open_preferences: false,
                pending_open_dock_modal: false,
                pending_sidebar_rect: None,
                cached_fonts: None,
                last_state: init_state.clone(),
                config_override_path: Some(cfg_path.clone()),
            });
        });

        let real_cb: ui::DockingActionCallback = Arc::new(handle_dock_ui_command);
        let mut view_holder: Option<Entity<CompanionView>> = None;
        let handle = cx.open_window(Size::new(px(390.0), px(720.0)), |window, cx| {
            let view = cx.new(|cx| {
                CompanionView::new_with_fonts(
                    init_state.clone(),
                    client.clone(),
                    None,
                    None,
                    None,
                    Some(real_cb),
                    None,
                    window,
                    cx,
                )
            });
            view_holder = Some(view.clone());
            gpui_kit::base::Root::new(view, window, cx)
        });
        let view = view_holder.expect("view initialized");
        cx.update(|cx| {
            let st = cx.global_mut::<CompanionAppState>();
            st.sidebar_window = Some(handle.into());
            st.sidebar_view = Some(view.clone());
        });

        let cmux_app = docking::RunningGuiApp {
            pid: 100,
            bundle_id: "com.cmuxterm.app".to_string(),
            name: "cmux".to_string(),
        };

        // 1. H2: `rearm_confirmation_disarm_timers` refreshes modal & confirmation row timestamps.
        cx.update(|cx| {
            assert!(has_open_confirmation_modal(cx));
            rearm_confirmation_disarm_timers(cx);
            let v = view.read(cx);
            assert!(v.state.modal_opened_at_ms > 100);
            assert!(v.state.attention_rows[0].first_seen_ms > 100);
        });

        // 2. M2: Stale async resolution rejected when epoch/attachment_gen changes mid-flight!
        cx.update(|cx| {
            let cand = pick_auto_pair_candidate(cx).expect("pick candidate");
            cx.global_mut::<CompanionAppState>()
                .last_state
                .apply_snapshot(
                    mk_snap(vec![mk_member("alpha", "conv-1", 2, 1, 400)]),
                    vec![],
                    client::SnapshotSyncMode::Reconcile,
                    2_000,
                    200,
                );
            apply_auto_pair_resolution(&cand, Some(cmux_app.clone()), cx);
            assert!(
                cx.global::<CompanionAppState>()
                    .last_state
                    .paired_host
                    .is_none(),
                "M2: stale resolution from epoch 1 must be ignored once member is on epoch 2"
            );
        });

        // 3. M5: Pending recovery record blocks auto-dock while still setting zero-TCC AutoFirstJoin!
        cx.update(|cx| {
            cx.global_mut::<CompanionAppState>()
                .last_state
                .pending_recovery = Some((
                "recovery pending".to_string(),
                docking::ManagedDockRecord {
                    app_id: "com.apple.Terminal".to_string(),
                    pid: 55,
                    pid_start_time: 1,
                    window_id: 99,
                    display_id: 1,
                    side: DockMode::DockedRight,
                    original_frame: docking::ScreenRect::new(0.0, 0.0, 1000.0, 700.0),
                    last_applied_frame: docking::ScreenRect::new(0.0, 0.0, 700.0, 700.0),
                    last_observed_frame: docking::ScreenRect::new(0.0, 0.0, 700.0, 700.0),
                    docking_gen: 1,
                    collapsed: false,
                    user_repositioned: false,
                },
            ));
            let cand = pick_auto_pair_candidate(cx).expect("pick candidate with pending recovery");
            apply_auto_pair_resolution(&cand, Some(cmux_app.clone()), cx);
            let st = cx.global::<CompanionAppState>();
            assert!(
                matches!(
                    st.last_state.paired_host.as_ref().map(|p| &p.source),
                    Some(PairedHostSource::AutoFirstJoin { .. })
                ),
                "M5: zero-TCC AutoFirstJoin still succeeds with pending recovery"
            );
            assert!(
                st.last_state.pending_recovery.is_some(),
                "M5: pending crash recovery MUST NOT be cleared/overwritten by auto-pair"
            );
        });

        // 4. M3: Yard empties (`1 -> 0`) -> clears AutoFirstJoin (in BOTH AppState & UI view!)
        //    and allows fresh first-join (`0 -> 1`).
        cx.update(|cx| {
            cx.global_mut::<CompanionAppState>()
                .last_state
                .apply_snapshot(
                    mk_snap(vec![]),
                    vec![],
                    client::SnapshotSyncMode::Reconcile,
                    3_000,
                    300,
                );
            assert!(pick_auto_pair_candidate(cx).is_none());
            let st = cx.global::<CompanionAppState>();
            assert!(
                st.last_state.paired_host.is_none(),
                "M3: empty yard must clear AutoFirstJoin pairing"
            );
            assert!(
                view.read(cx).state.paired_host.is_none(),
                "M3: empty yard must sync cleared paired_host to UI view"
            );
            assert!(!st.auto_paired_for_nonempty_yard);
            assert!(!st.user_cleared_host_pair);

            cx.global_mut::<CompanionAppState>()
                .last_state
                .apply_snapshot(
                    mk_snap(vec![mk_member("beta", "conv-2", 1, 1, 401)]),
                    vec![],
                    client::SnapshotSyncMode::Reconcile,
                    4_000,
                    400,
                );
            let cand2 = pick_auto_pair_candidate(cx).expect("second yard cycle candidate");
            assert_eq!(cand2.member_name, "beta");

            // Manual Unpair sets `user_cleared_host_pair` and invalidates in-flight resolution.
            handle_dock_ui_command(DockUiCommand::ClearPairedHost, cx);
            apply_auto_pair_resolution(&cand2, Some(cmux_app.clone()), cx);
            assert!(
                cx.global::<CompanionAppState>()
                    .last_state
                    .paired_host
                    .is_none(),
                "manual ClearPairedHost must invalidate in-flight auto-pair"
            );
        });

        // 5. L1: `Reset Defaults` propagates `always_on_top` back to `CompanionAppState`!
        cx.update(|cx| {
            handle_dock_ui_command(DockUiCommand::SetAlwaysOnTop(true), cx);
            assert!(cx.global::<CompanionAppState>().last_state.always_on_top);
        });
        cx.update_window(handle.into(), |_, window, cx| {
            view.update(cx, |v, cx| v.reset_visual_defaults(window, cx));
        })
        .expect("reset visual defaults");
        cx.update(|cx| {
            assert!(
                !cx.global::<CompanionAppState>().last_state.always_on_top,
                "L1: Reset Defaults must sync always_on_top=false back to CompanionAppState"
            );
        });
        let _ = std::fs::remove_file(&cfg_path);
    }
}
