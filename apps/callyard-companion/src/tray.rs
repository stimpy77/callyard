//! Cross-platform OS menu bar / system tray abstraction (`ADR-0012` §3 & §5, `SIDEBAR_DESIGN_SPEC.md` §3).
//!
//! Security & reliability invariants:
//! - On macOS, `TrayIcon` MUST be created on the main thread inside GPUI's `run` callback and
//!   retained at application scope (`CompanionAppState` GPUI `Global`) so closing windows never
//!   removes the menu bar icon (`N3`).
//! - Clicking a pending confirmation in the `Attention` submenu NEVER performs a blind 1-click
//!   approve; it raises the Sidebar and opens full untruncated `GetConfirmationDetail` (`ADR-0012` §5)!
//! - Menu callbacks post strictly to an `mpsc` channel and never mutate an open menu directly.

use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};

use callyard_protocol::GuardrailMode;
use tray_icon::menu::{
    CheckMenuItem, Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem, Submenu,
};
use tray_icon::{Icon, TrayIcon, TrayIconBuilder};

use crate::docking::DockMode;
use crate::state::DaemonLaunchdState;
use crate::theme::ThemeId;

/// Brief summary of an `Attention` item mirrored into the menu bar submenu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrayAttentionEntry {
    pub id: String,
    pub label: String,
    pub is_confirmation: bool,
}

/// Brief summary of a saved Vorssaint-plus layout mirrored into the OS menu bar (`M4.5b-04`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrayLayoutEntry {
    pub id: String,
    pub label: String,
}

/// Actions triggered from the OS menu bar / system tray submenu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrayAction {
    ToggleSidebar,
    ToggleSliver,
    OpenPreferences,
    OpenDockingModal,
    OpenAccessibilitySettings,
    DetachDock,
    ApplyLayout(String),
    OpenAttentionItem { id: String, is_confirmation: bool },
    TogglePause,
    ToggleMute,
    ToggleShowInDock,
    SetTheme(ThemeId),
    StartDaemon,
    RestartDaemon,
    StopDaemon,
    ReconnectDaemon,
    CopyDiagnostics,
    QuitCompanion,
    QuitAndStopDaemon,
}

/// Snapshot of state reflected in the OS menu bar icon & submenu.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrayViewModel {
    pub attention_count: usize,
    pub top_attention: Vec<TrayAttentionEntry>,
    pub daemon_connected: bool,
    pub untrusted: bool,
    pub launchd_state: DaemonLaunchdState,
    pub lifecycle_busy: Option<String>,
    pub member_count: usize,
    pub paused: bool,
    pub alerts_muted: bool,
    pub guardrails_mode: GuardrailMode,
    pub theme: ThemeId,
    pub sidebar_visible: bool,
    pub sliver_visible: bool,
    pub show_in_dock: bool,
    pub global_hotkey_label: Option<String>,
    pub dock_mode: DockMode,
    pub dock_host_label: Option<String>,
    pub accessibility_trusted: bool,
    pub saved_layouts: Vec<TrayLayoutEntry>,
}

impl Default for TrayViewModel {
    fn default() -> Self {
        Self {
            attention_count: 0,
            top_attention: Vec::new(),
            daemon_connected: false,
            untrusted: false,
            launchd_state: DaemonLaunchdState::Unknown,
            lifecycle_busy: None,
            member_count: 0,
            paused: false,
            alerts_muted: false,
            guardrails_mode: GuardrailMode::Standard,
            theme: ThemeId::default(),
            sidebar_visible: true,
            sliver_visible: false,
            show_in_dock: false,
            global_hotkey_label: Some("⌃⌥Space".to_string()),
            dock_mode: DockMode::Floating,
            dock_host_label: None,
            accessibility_trusted: false,
            saved_layouts: Vec::new(),
        }
    }
}

/// Cross-platform system tray contract (`macOS` now, `Linux` KSNI & `Windows` in `M7`).
pub trait SystemTrayBackend {
    fn update(&mut self, vm: &TrayViewModel);
}

const MENU_ID_TOGGLE_SIDEBAR: &str = "callyard.tray.toggle_sidebar";
const MENU_ID_TOGGLE_SLIVER: &str = "callyard.tray.toggle_sliver";
const MENU_ID_PREFERENCES: &str = "callyard.tray.preferences";
const MENU_ID_DOCKING_MODAL: &str = "callyard.tray.docking_modal";
const MENU_ID_OPEN_ACCESSIBILITY: &str = "callyard.tray.open_accessibility";
const MENU_ID_DETACH_DOCK: &str = "callyard.tray.detach_dock";
const MENU_ID_TOGGLE_PAUSE: &str = "callyard.tray.toggle_pause";
const MENU_ID_TOGGLE_MUTE: &str = "callyard.tray.toggle_mute";
const MENU_ID_SHOW_IN_DOCK: &str = "callyard.tray.show_in_dock";
const MENU_ID_START_DAEMON: &str = "callyard.tray.daemon.start";
const MENU_ID_RESTART_DAEMON: &str = "callyard.tray.daemon.restart";
const MENU_ID_STOP_DAEMON: &str = "callyard.tray.daemon.stop";
const MENU_ID_RECONNECT: &str = "callyard.tray.reconnect";
const MENU_ID_COPY_DOCTOR: &str = "callyard.tray.copy_doctor";
const MENU_ID_QUIT: &str = "callyard.tray.quit";
const MENU_ID_QUIT_AND_STOP: &str = "callyard.tray.quit_and_stop";
const MENU_PREFIX_THEME: &str = "callyard.tray.theme.";
const MENU_PREFIX_LAYOUT: &str = "callyard.tray.layout.";
const MENU_PREFIX_ATTN_CFM: &str = "callyard.tray.attn.cfm.";
const MENU_PREFIX_ATTN_OTHER: &str = "callyard.tray.attn.item.";

/// Generates a crisp 36×36 (`18x18@2x` monochrome template) switchboard glyph in RGBA.
/// macOS template images use the alpha channel only, adapting automatically to dark/light menu bars.
pub fn render_template_glyph_rgba(dimmed: bool) -> (Vec<u8>, u32, u32) {
    const SIZE: usize = 36;
    let mut rgba = vec![0u8; SIZE * SIZE * 4];
    let scale = if dimmed { 120u8 } else { 255u8 };

    let set_px = |buf: &mut [u8], x: usize, y: usize, alpha: u8| {
        if x < SIZE && y < SIZE {
            let i = (y * SIZE + x) * 4;
            let eff = u8::try_from((u16::from(alpha) * u16::from(scale)) / 255).unwrap_or(alpha);
            buf[i] = 0;
            buf[i + 1] = 0;
            buf[i + 2] = 0;
            buf[i + 3] = buf[i + 3].max(eff);
        }
    };

    // Switchboard rounded housing frame.
    for y in 4..32 {
        for x in 4..32 {
            let on_border = (x == 4 || x == 5 || x == 30 || x == 31)
                || (y == 4 || y == 5 || y == 30 || y == 31);
            let corner = (x <= 5 || x >= 30) && (y <= 5 || y >= 30);
            if on_border && !corner {
                set_px(&mut rgba, x, y, 240);
            }
        }
    }

    // Two patch-jack circles (top-left and bottom-right) + connecting bus.
    for y in 0..SIZE {
        for x in 0..SIZE {
            let dx1 = x.cast_signed() - 12;
            let dy1 = y.cast_signed() - 13;
            let d1 = dx1 * dx1 + dy1 * dy1;
            if (9..=22).contains(&d1) {
                set_px(&mut rgba, x, y, 255);
            }
            let dx2 = x.cast_signed() - 24;
            let dy2 = y.cast_signed() - 23;
            let d2 = dx2 * dx2 + dy2 * dy2;
            if (9..=22).contains(&d2) {
                set_px(&mut rgba, x, y, 255);
            }
        }
    }
    for t in 0..=16 {
        let x = 14 + (t * 8) / 16;
        let y = 15 + (t * 6) / 16;
        for oy in 0..2 {
            for ox in 0..2 {
                set_px(&mut rgba, x + ox, y + oy, 240);
            }
        }
    }

    (
        rgba,
        u32::try_from(SIZE).unwrap_or(36),
        u32::try_from(SIZE).unwrap_or(36),
    )
}

fn theme_menu_id(theme: ThemeId) -> &'static str {
    match theme {
        ThemeId::SwitchboardObsidian => "callyard.tray.theme.obsidian",
        ThemeId::DraftingVellum => "callyard.tray.theme.vellum",
        ThemeId::AmberConstellation => "callyard.tray.theme.amber",
        ThemeId::DaylightTelemetry => "callyard.tray.theme.daylight",
    }
}

fn parse_theme_menu_id(id: &str) -> Option<ThemeId> {
    match id {
        "callyard.tray.theme.obsidian" => Some(ThemeId::SwitchboardObsidian),
        "callyard.tray.theme.vellum" => Some(ThemeId::DraftingVellum),
        "callyard.tray.theme.amber" => Some(ThemeId::AmberConstellation),
        "callyard.tray.theme.daylight" => Some(ThemeId::DaylightTelemetry),
        _ => None,
    }
}

#[allow(clippy::too_many_lines)]
fn build_menu(vm: &TrayViewModel) -> Menu {
    let menu = Menu::new();
    let base_toggle = if vm.sidebar_visible {
        "Hide Sidebar"
    } else {
        "Show Sidebar"
    };
    let toggle_label = match vm.global_hotkey_label.as_deref() {
        Some(hk) if !hk.is_empty() => format!("{base_toggle} ({hk})"),
        _ => base_toggle.to_string(),
    };
    let sliver_label = if vm.dock_mode.is_docked() {
        if vm.sliver_visible && !vm.sidebar_visible {
            "Expand Docked Sidebar"
        } else {
            "Collapse to Edge Sliver"
        }
    } else if vm.sliver_visible {
        "Hide Edge Sliver"
    } else {
        "Show Edge Sliver"
    };

    let item_toggle = MenuItem::with_id(
        MenuId::new(MENU_ID_TOGGLE_SIDEBAR),
        toggle_label,
        true,
        None,
    );
    let item_sliver =
        MenuItem::with_id(MenuId::new(MENU_ID_TOGGLE_SLIVER), sliver_label, true, None);
    let _ = menu.append(&item_toggle);
    let _ = menu.append(&item_sliver);
    let _ = menu.append(&PredefinedMenuItem::separator());

    // Docking & Vorssaint-plus Layouts submenu (`M4.5b`).
    let dock_sub = Submenu::new("Docking & Layouts", true);
    let dock_status_label = match (vm.dock_mode, vm.dock_host_label.as_deref()) {
        (DockMode::Floating, _) => "Mode: Floating".to_string(),
        (mode, Some(host)) => format!("{}: {host}", mode.label()),
        (mode, None) => format!("Mode: {}", mode.label()),
    };
    let _ = dock_sub.append(&MenuItem::new(dock_status_label, false, None));
    if !vm.accessibility_trusted {
        let _ = dock_sub.append(&MenuItem::with_id(
            MenuId::new(MENU_ID_OPEN_ACCESSIBILITY),
            "Grant Accessibility Permission…",
            true,
            None,
        ));
    }
    if vm.dock_mode.is_docked() {
        let _ = dock_sub.append(&MenuItem::with_id(
            MenuId::new(MENU_ID_DETACH_DOCK),
            "Detach to Floating (Restore Host)",
            true,
            None,
        ));
    }
    let _ = dock_sub.append(&MenuItem::with_id(
        MenuId::new(MENU_ID_DOCKING_MODAL),
        "Docking & Layouts…",
        true,
        None,
    ));
    if !vm.saved_layouts.is_empty() {
        let _ = dock_sub.append(&PredefinedMenuItem::separator());
        for lay in vm.saved_layouts.iter().take(10) {
            let _ = dock_sub.append(&MenuItem::with_id(
                MenuId::new(format!("{MENU_PREFIX_LAYOUT}{}", lay.id)),
                format!("Apply: {}", lay.label),
                vm.accessibility_trusted,
                None,
            ));
        }
    }
    let _ = menu.append(&dock_sub);
    let _ = menu.append(&PredefinedMenuItem::separator());

    // `Attention (N)` submenu: clicking any confirmation ALWAYS opens full detail in Sidebar
    // rather than performing a blind 1-click approval (`ADR-0012` §5). When disconnected or
    // untrusted, NEVER claim "All Clear" or show stale entries (`Astra M2`)!
    let attn_title = if vm.untrusted {
        "Attention (Unavailable — Untrusted)".to_string()
    } else if !vm.daemon_connected {
        "Attention (Unavailable — Offline)".to_string()
    } else if vm.attention_count > 0 {
        format!("Attention ({})", vm.attention_count)
    } else {
        "Attention (0 — All Clear)".to_string()
    };
    if !vm.daemon_connected || vm.top_attention.is_empty() {
        let item = MenuItem::new(attn_title, false, None);
        let _ = menu.append(&item);
    } else {
        let attn_sub = Submenu::new(attn_title, true);
        for entry in vm.top_attention.iter().take(6) {
            let prefix = if entry.is_confirmation {
                MENU_PREFIX_ATTN_CFM
            } else {
                MENU_PREFIX_ATTN_OTHER
            };
            let label = if entry.is_confirmation {
                format!("Review: {}", entry.label)
            } else {
                entry.label.clone()
            };
            let item = MenuItem::with_id(
                MenuId::new(format!("{prefix}{}", entry.id)),
                label,
                true,
                None,
            );
            let _ = attn_sub.append(&item);
        }
        let _ = menu.append(&attn_sub);
    }
    let _ = menu.append(&PredefinedMenuItem::separator());

    // Yard Controls submenu (Pause/Resume, Mute/Unmute, read-only Guardrails status).
    let yard_sub = Submenu::new("Yard Controls", vm.daemon_connected);
    let pause_item = MenuItem::with_id(
        MenuId::new(MENU_ID_TOGGLE_PAUSE),
        if vm.paused {
            "Resume Yard Delivery"
        } else {
            "Pause Yard Delivery"
        },
        vm.daemon_connected,
        None,
    );
    let mute_item = MenuItem::with_id(
        MenuId::new(MENU_ID_TOGGLE_MUTE),
        if vm.alerts_muted {
            "Unmute Human Alerts"
        } else {
            "Mute Human Alerts"
        },
        vm.daemon_connected,
        None,
    );
    let guardrails_item = MenuItem::new(
        format!(
            "Guardrails: {} (terminal-only)",
            vm.guardrails_mode.as_str().to_uppercase()
        ),
        false,
        None,
    );
    let _ = yard_sub.append(&pause_item);
    let _ = yard_sub.append(&mute_item);
    let _ = yard_sub.append(&PredefinedMenuItem::separator());
    let _ = yard_sub.append(&guardrails_item);
    let _ = menu.append(&yard_sub);

    // Theme submenu.
    let theme_sub = Submenu::new("Theme", true);
    for t in ThemeId::ALL {
        let item = CheckMenuItem::with_id(
            MenuId::new(theme_menu_id(t)),
            t.label(),
            true,
            t == vm.theme,
            None,
        );
        let _ = theme_sub.append(&item);
    }
    let _ = menu.append(&theme_sub);
    let item_dock_icon = CheckMenuItem::with_id(
        MenuId::new(MENU_ID_SHOW_IN_DOCK),
        "Show in Dock",
        true,
        vm.show_in_dock,
        None,
    );
    let _ = menu.append(&item_dock_icon);
    let item_prefs = MenuItem::with_id(
        MenuId::new(MENU_ID_PREFERENCES),
        "Preferences… (⌘,)",
        true,
        None,
    );
    let _ = menu.append(&item_prefs);
    let _ = menu.append(&PredefinedMenuItem::separator());

    let busy = vm.lifecycle_busy.is_some();
    let installed = vm.launchd_state.is_installed();
    let launchd_running = vm.launchd_state.is_launchd_running();

    let status_label = if let Some(ref msg) = vm.lifecycle_busy {
        format!("Daemon: {msg}")
    } else if vm.untrusted {
        "Daemon: Untrusted — run `callyard companion trust`".to_string()
    } else if vm.daemon_connected {
        if launchd_running {
            format!("Daemon: Connected ({} members)", vm.member_count)
        } else if matches!(
            vm.launchd_state,
            DaemonLaunchdState::Stopped | DaemonLaunchdState::NotInstalled
        ) {
            format!("Daemon: Connected ({} members, unmanaged)", vm.member_count)
        } else {
            format!("Daemon: Connected ({} members)", vm.member_count)
        }
    } else {
        match vm.launchd_state {
            DaemonLaunchdState::Stopped => "Daemon: Stopped (LaunchAgent ready)".to_string(),
            DaemonLaunchdState::NotInstalled => {
                "Daemon: Not Installed — run `callyard install`".to_string()
            }
            _ => "Daemon: Offline".to_string(),
        }
    };
    let item_status = MenuItem::new(status_label, false, None);

    // Full Callyard Daemon lifecycle submenu (Start / Restart / Stop / Reconnect / Diagnostics).
    // Astra H3 + M1: Disable destructive lifecycle controls when Companion is untrusted/revoked
    // or when an unmanaged terminal daemon is connected outside launchd.
    let unmanaged_connected = vm.daemon_connected && !launchd_running;
    let can_restart = !busy && !vm.untrusted && installed && !unmanaged_connected;
    let can_stop = !busy && !vm.untrusted && launchd_running;
    let daemon_sub = Submenu::new("Daemon", true);
    let item_start_daemon = MenuItem::with_id(
        MenuId::new(MENU_ID_START_DAEMON),
        "Start Daemon",
        !busy && !vm.untrusted && !vm.daemon_connected && installed,
        None,
    );
    let item_restart_daemon = MenuItem::with_id(
        MenuId::new(MENU_ID_RESTART_DAEMON),
        "Restart Daemon",
        can_restart,
        None,
    );
    let item_stop_daemon = MenuItem::with_id(
        MenuId::new(MENU_ID_STOP_DAEMON),
        "Stop Daemon",
        can_stop,
        None,
    );
    let item_reconnect =
        MenuItem::with_id(MenuId::new(MENU_ID_RECONNECT), "Reconnect", !busy, None);
    let item_copy_doctor = MenuItem::with_id(
        MenuId::new(MENU_ID_COPY_DOCTOR),
        "Copy Diagnostics (cyrd doctor)",
        true,
        None,
    );
    let _ = daemon_sub.append(&item_start_daemon);
    let _ = daemon_sub.append(&item_restart_daemon);
    let _ = daemon_sub.append(&item_stop_daemon);
    let _ = daemon_sub.append(&PredefinedMenuItem::separator());
    let _ = daemon_sub.append(&item_reconnect);
    let _ = daemon_sub.append(&item_copy_doctor);

    // Astra M5: Keep ordinary Quit Companion ALWAYS enabled even if launchctl is busy.
    let item_quit = MenuItem::with_id(
        MenuId::new(MENU_ID_QUIT),
        "Quit Companion (Daemon keeps running)",
        true,
        None,
    );
    // Astra L3: `muda` strips single `&` mnemonics on macOS; double `&&` renders literal `&`.
    let item_quit_and_stop = MenuItem::with_id(
        MenuId::new(MENU_ID_QUIT_AND_STOP),
        "Quit Companion && Stop Daemon",
        can_stop,
        None,
    );

    let _ = menu.append(&item_status);
    let _ = menu.append(&daemon_sub);
    let _ = menu.append(&PredefinedMenuItem::separator());
    let _ = menu.append(&item_quit);
    let _ = menu.append(&item_quit_and_stop);
    menu
}

/// Native `tray-icon`-backed system tray retained at GPUI `App` scope.
pub struct NativeSystemTray {
    tray: TrayIcon,
    last_vm: TrayViewModel,
}

impl NativeSystemTray {
    /// Initializes the OS menu bar / tray icon on the main thread inside GPUI's `run` callback.
    pub fn init(initial_vm: TrayViewModel) -> Result<(Self, Receiver<TrayAction>), String> {
        let (tx, rx) = mpsc::channel();
        let tx = Mutex::new(tx);
        MenuEvent::set_event_handler(Some(Arc::new(move |ev: MenuEvent| {
            let id_str = ev.id.as_ref();
            let action = if id_str == MENU_ID_TOGGLE_SIDEBAR {
                Some(TrayAction::ToggleSidebar)
            } else if id_str == MENU_ID_TOGGLE_SLIVER {
                Some(TrayAction::ToggleSliver)
            } else if id_str == MENU_ID_PREFERENCES {
                Some(TrayAction::OpenPreferences)
            } else if id_str == MENU_ID_DOCKING_MODAL {
                Some(TrayAction::OpenDockingModal)
            } else if id_str == MENU_ID_OPEN_ACCESSIBILITY {
                Some(TrayAction::OpenAccessibilitySettings)
            } else if id_str == MENU_ID_DETACH_DOCK {
                Some(TrayAction::DetachDock)
            } else if id_str == MENU_ID_TOGGLE_PAUSE {
                Some(TrayAction::TogglePause)
            } else if id_str == MENU_ID_TOGGLE_MUTE {
                Some(TrayAction::ToggleMute)
            } else if id_str == MENU_ID_SHOW_IN_DOCK {
                Some(TrayAction::ToggleShowInDock)
            } else if id_str == MENU_ID_START_DAEMON {
                Some(TrayAction::StartDaemon)
            } else if id_str == MENU_ID_RESTART_DAEMON {
                Some(TrayAction::RestartDaemon)
            } else if id_str == MENU_ID_STOP_DAEMON {
                Some(TrayAction::StopDaemon)
            } else if id_str == MENU_ID_RECONNECT {
                Some(TrayAction::ReconnectDaemon)
            } else if id_str == MENU_ID_COPY_DOCTOR {
                Some(TrayAction::CopyDiagnostics)
            } else if id_str == MENU_ID_QUIT {
                Some(TrayAction::QuitCompanion)
            } else if id_str == MENU_ID_QUIT_AND_STOP {
                Some(TrayAction::QuitAndStopDaemon)
            } else if id_str.starts_with(MENU_PREFIX_THEME) {
                parse_theme_menu_id(id_str).map(TrayAction::SetTheme)
            } else if let Some(lid) = id_str.strip_prefix(MENU_PREFIX_LAYOUT) {
                Some(TrayAction::ApplyLayout(lid.to_string()))
            } else if let Some(cid) = id_str.strip_prefix(MENU_PREFIX_ATTN_CFM) {
                Some(TrayAction::OpenAttentionItem {
                    id: cid.to_string(),
                    is_confirmation: true,
                })
            } else {
                id_str.strip_prefix(MENU_PREFIX_ATTN_OTHER).map(|aid| {
                    TrayAction::OpenAttentionItem {
                        id: aid.to_string(),
                        is_confirmation: false,
                    }
                })
            };
            if let Some(act) = action
                && let Ok(guard) = tx.lock()
            {
                let _ = guard.send(act);
            }
        })));

        let (rgba, width, height) = render_template_glyph_rgba(!initial_vm.daemon_connected);
        let icon = Icon::from_rgba(rgba, width, height)
            .map_err(|err| format!("failed to construct tray icon: {err}"))?;
        let menu = build_menu(&initial_vm);

        let mut builder = TrayIconBuilder::new()
            .with_id("dev.callyard.companion.tray")
            .with_tooltip("Callyard Companion")
            .with_menu(Box::new(menu))
            .with_menu_on_left_click(true)
            .with_icon_templated(icon);
        if initial_vm.attention_count > 0 {
            builder = builder.with_title(format!(" {}", initial_vm.attention_count));
        }

        let tray = builder
            .build()
            .map_err(|err| format!("failed to build OS tray icon: {err}"))?;

        Ok((
            Self {
                tray,
                last_vm: initial_vm,
            },
            rx,
        ))
    }
}

impl SystemTrayBackend for NativeSystemTray {
    fn update(&mut self, vm: &TrayViewModel) {
        if &self.last_vm == vm {
            return;
        }
        let title = (vm.attention_count > 0).then(|| format!(" {}", vm.attention_count));
        self.tray.set_title(title);
        if self.last_vm.daemon_connected != vm.daemon_connected {
            let (rgba, w, h) = render_template_glyph_rgba(!vm.daemon_connected);
            if let Ok(icon) = Icon::from_rgba(rgba, w, h) {
                let _ = self.tray.set_icon_templated(Some(icon));
            }
        }
        self.tray.set_menu(Some(Box::new(build_menu(vm))));
        self.last_vm = vm.clone();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn template_glyph_has_expected_dimensions_and_nonzero_ink() {
        let (rgba, w, h) = render_template_glyph_rgba(false);
        assert_eq!((w, h), (36, 36));
        assert_eq!(rgba.len(), 36 * 36 * 4);
        let inked = rgba
            .as_chunks::<4>()
            .0
            .iter()
            .filter(|px| px[3] > 0)
            .count();
        assert!(inked > 100, "expected visible template ink, got {inked} px");
    }
}
