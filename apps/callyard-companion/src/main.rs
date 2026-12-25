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
use docking::{FloatingNoopBackend, WindowDockingBackend};
use gpui_kit::prelude::*;
use gpui_kit::{
    AnyWindowHandle, App, Bounds, Entity, Focusable, Global, Size, Window, WindowBounds,
    WindowKind, WindowOptions, div, px, rgb,
};
use state::CompanionState;
use theme::ThemeId;
use tray::{NativeSystemTray, SystemTrayBackend, TrayAction, TrayViewModel};
use ui::{CompanionView, register_keybindings};

/// App-owned system tray, docking backend, stream handle, and window handles retained at `App`
/// global scope so closing the sidebar window NEVER removes the macOS menu bar icon (`N3`).
struct CompanionAppState {
    tray: Option<NativeSystemTray>,
    vm: TrayViewModel,
    _docking: Box<dyn WindowDockingBackend>,
    stream_handle: Arc<StreamHandle>,
    client: CompanionClient,
    sidebar_window: Option<AnyWindowHandle>,
    sidebar_view: Option<Entity<CompanionView>>,
    sidebar_opening: bool,
    sliver_window: Option<AnyWindowHandle>,
    pending_confirmation_detail_id: Option<String>,
    last_state: CompanionState,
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

struct SliverView {
    attention_count: usize,
    theme: ThemeId,
}

impl Render for SliverView {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        let p = self.theme.palette();
        let beacon = if self.attention_count > 0 {
            p.attention
        } else {
            p.accent
        };
        div()
            .id("callyard-sliver-rail")
            .size_full()
            .bg(rgb(p.surface))
            .border_1()
            .border_color(rgb(beacon))
            .flex()
            .flex_col()
            .items_center()
            .pt_2()
            .on_mouse_down(gpui_kit::MouseButton::Left, |_, _, cx| {
                open_or_show_sidebar_window(cx, true);
            })
            .child(div().w(px(6.0)).h(px(6.0)).rounded_full().bg(rgb(beacon)))
    }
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
}

#[allow(clippy::too_many_lines)]
fn open_or_show_sidebar_window(cx: &mut App, force_open: bool) {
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
        panel_macos::enforce_accessory_policy(cx);
        eprintln!(
            "companion_lifecycle: event=sidebar_closed via=programmatic_toggle policy={} tray_alive={tray_alive}",
            panel_macos::live_activation_policy_name().unwrap_or("unknown")
        );
        return;
    }

    let cfg = CompanionConfig::load();
    let (mut init_state, client, stream_handle) = if cx.has_global::<CompanionAppState>() {
        let st = cx.global_mut::<CompanionAppState>();
        st.sidebar_opening = true;
        (
            st.last_state.clone(),
            st.client.clone(),
            Arc::clone(&st.stream_handle),
        )
    } else {
        let client = CompanionClient::default();
        let (h, _) = spawn_daemon_stream(client.clone());
        let mut st = CompanionState::new(cfg.theme, panel_macos::os_reduce_motion_enabled());
        st.apply_config(&cfg, now_ms());
        (st, client, Arc::new(h))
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

    let task = gpui_kit::open_window(opts, cx, move |window, cx| {
        let view = cx.new(|cx| {
            CompanionView::new(
                init_state,
                client,
                Some(stream_handle),
                Some(tray_cb),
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
                    panel_macos::enforce_accessory_policy(cx);
                    eprintln!(
                        "companion_lifecycle: event=sidebar_closed via=native_should_close policy={} tray_alive={tray_alive}",
                        panel_macos::live_activation_policy_name().unwrap_or("unknown")
                    );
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
                let (latest_state, pending_cfm, tray_alive) = if cx.has_global::<CompanionAppState>() {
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
                    (Some(latest), st.pending_confirmation_detail_id.take(), tray_alive)
                } else {
                    (None, None, false)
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
                        this.state.theme.apply_gpui_theme(cx);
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
                panel_macos::configure_active_sidebar_panel_from_appkit();
                panel_macos::enforce_accessory_policy(cx);
                // Report GPUI internal input focus handle attachment and OS key-window active state
                // honestly as separate signals without overclaiming OS key focus or IME (`Opus M-1`).
                let (gpui_focus_attached, os_window_active) = handle
                    .update(cx, |_, window, cx| {
                        let attached = view_entity.update(cx, |this, cx| {
                            this.composer_input.update(cx, |inp, cx| inp.focus(window, cx));
                            this.composer_input.read(cx).focus_handle(cx).is_focused(window)
                        });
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

fn toggle_sliver_window(cx: &mut App) {
    let existing = if cx.has_global::<CompanionAppState>() {
        cx.global_mut::<CompanionAppState>().sliver_window.take()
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

    let (attn, theme) = if cx.has_global::<CompanionAppState>() {
        let st = cx.global::<CompanionAppState>();
        (st.last_state.attention_total_count(), st.last_state.theme)
    } else {
        (0, ThemeId::default())
    };
    let bounds = Bounds::new(
        gpui_kit::Point::new(px(16.0), px(120.0)),
        Size::new(px(14.0), px(420.0)),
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
                st.vm.sliver_visible = false;
                let vm = st.vm.clone();
                if let Some(t) = st.tray.as_mut() {
                    t.update(&vm);
                }
            }
            true
        });
        cx.new(|_| SliverView {
            attention_count: attn,
            theme,
        })
    });
    cx.spawn(async move |cx| {
        if let Ok((handle, _)) = task.await {
            cx.update(|cx| {
                let panel_cfg = panel_macos::configure_active_sliver_panel_from_appkit();
                let tray_alive = if cx.has_global::<CompanionAppState>() {
                    let st = cx.global_mut::<CompanionAppState>();
                    st.sliver_window = Some(handle);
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
                panel_macos::enforce_accessory_policy(cx);
                eprintln!(
                    "companion_lifecycle: event=sliver_opened panel={} policy={} tray_alive={tray_alive}",
                    panel_cfg.as_deref().unwrap_or("unconfigured"),
                    panel_macos::live_activation_policy_name().unwrap_or("unknown")
                );
            });
        }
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
        open_or_show_sidebar_window(cx, true);
    });
    app.run(|cx: &mut App| {
        panel_macos::enforce_accessory_policy(cx);
        gpui_kit::init(cx);
        register_keybindings(cx);

        let cfg = CompanionConfig::load();
        cfg.theme.apply_gpui_theme(cx);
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
        let initial_vm = init_state.to_tray_view_model(true, false);

        let (tray_opt, tray_rx_opt) = match NativeSystemTray::init(initial_vm.clone()) {
            Ok((t, rx)) => (Some(t), Some(rx)),
            Err(err) => {
                eprintln!("callyard-companion: tray init error: {err}");
                (None, None)
            }
        };

        cx.set_global(CompanionAppState {
            tray: tray_opt,
            vm: initial_vm,
            _docking: Box::new(FloatingNoopBackend::default()),
            stream_handle: Arc::clone(&stream_handle),
            client,
            sidebar_window: None,
            sidebar_view: None,
            sidebar_opening: false,
            sliver_window: None,
            pending_confirmation_detail_id: None,
            last_state: init_state,
        });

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
                        }
                    });
                }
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
                            TrayAction::ToggleSliver => toggle_sliver_window(cx),
                            TrayAction::OpenPreferences => {
                                let existing_view = if cx.has_global::<CompanionAppState>() {
                                    cx.global_mut::<CompanionAppState>()
                                        .last_state
                                        .settings_open = true;
                                    cx.global::<CompanionAppState>().sidebar_view.clone()
                                } else {
                                    None
                                };
                                open_or_show_sidebar_window(cx, true);
                                if let Some(view) = existing_view {
                                    view.update(cx, |this, cx| {
                                        this.state.settings_open = true;
                                        cx.notify();
                                    });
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
                            TrayAction::SetTheme(theme) => {
                                if cx.has_global::<CompanionAppState>() {
                                    if let Some(view) =
                                        cx.global::<CompanionAppState>().sidebar_view.clone()
                                    {
                                        view.update(cx, |this, cx| this.set_theme(theme, cx));
                                    } else {
                                        theme.apply_gpui_theme(cx);
                                        let mut cfg = CompanionConfig::load();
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
                            TrayAction::ReconnectDaemon => {
                                if cx.has_global::<CompanionAppState>() {
                                    cx.global::<CompanionAppState>()
                                        .stream_handle
                                        .request_reconnect();
                                }
                            }
                            TrayAction::QuitCompanion => {
                                if cx.has_global::<CompanionAppState>() {
                                    cx.global::<CompanionAppState>().stream_handle.shutdown();
                                }
                                cx.quit();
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
            toggle_sliver_window(cx);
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
    #[allow(clippy::unused_async)]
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
            // Open GUI Preferences modal via header gear button!
            window.click("btn-open-settings", cx);
            window.render_frame(cx);
            assert!(view.read(cx).state.settings_open);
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

            // Toggling `compact_canvas_legend` off restores optional chip row!
            window.click("btn-toggle-compact-legend", cx);
            window.click("btn-close-settings", cx);
            window.render_frame(cx);
            assert!(!view.read(cx).state.settings_open);
            assert!(window.find("canvas-node-conv-alpha").visible());
        })
        .expect("settings modal & live scale test");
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

        let handle = cx.open_window(Size::new(px(310.0), px(640.0)), |window, cx| {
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
            assert!(window.find("btn-close-settings").visible());
            assert!(window.find("btn-settings-reset").visible());
            let close_b = window.find("btn-close-settings").bounds();
            let reset_b = window.find("btn-settings-reset").bounds();
            assert!(
                f32::from(close_b.top()) >= 0.0 && f32::from(close_b.bottom()) <= 640.0,
                "L2: close button must stay inside 310x640 viewport even at 130% scale: {close_b:?}"
            );
            assert!(
                f32::from(reset_b.top()) >= 0.0 && f32::from(reset_b.bottom()) <= 640.0,
                "L2: reset button must stay inside 310x640 viewport even at 130% scale: {reset_b:?}"
            );
            assert!(window.find("btn-scale-preset-78").visible());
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
    #[allow(clippy::unused_async)]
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
        // H3: Start an in-flight Composer submit; Info/Request type buttons MUST NOT clear op_id!
        st.begin_composer_submit("cmp-locked-1".to_string(), "hold steady".to_string());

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
}
