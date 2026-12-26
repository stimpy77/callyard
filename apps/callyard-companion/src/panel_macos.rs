//! macOS native windowing, `Reduce Motion`, `NSScreen` display geometry, `NSWorkspace` GUI
//! app enumeration, Accessibility settings jump, and `NSPanel` non-activating shim (`ADR-0012`
//! §3, `M4.5b`).

use crate::docking::{DisplayInfo, RunningGuiApp, ScreenRect};

/// Reads the OS `Reduce Motion` accessibility preference (`macOS` `NSWorkspace` or `false` fallback).
#[cfg(target_os = "macos")]
pub fn os_reduce_motion_enabled() -> bool {
    use objc2_app_kit::NSWorkspace;
    let workspace = NSWorkspace::sharedWorkspace();
    workspace.accessibilityDisplayShouldReduceMotion()
}

#[cfg(not(target_os = "macos"))]
pub fn os_reduce_motion_enabled() -> bool {
    false
}

/// Ensures the macOS application runs as an Accessory (`LSUIElement`) app without a Dock icon,
/// even after opening/closing windows (`N3`).
pub fn enforce_accessory_policy(cx: &mut gpui_kit::App) {
    cx.set_activation_policy(gpui_kit::ActivationPolicy::Accessory);
}

/// Computes and caches a stable SHA-256 stamp of the currently running Companion executable ONCE
/// at process launch so rebuilding on disk while an older app instance is running can NEVER
/// misclassify a stale Accessibility grant (`M5`, `M4.5b-01`).
pub fn current_binary_stamp() -> Option<String> {
    static CACHED_STAMP: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    CACHED_STAMP
        .get_or_init(|| {
            let exe = std::env::current_exe().ok()?;
            let bytes = std::fs::read(&exe).ok()?;
            Some(callyard_protocol::sha256_hex(&bytes))
        })
        .clone()
}

/// Opens macOS System Settings directly to Privacy & Security → Accessibility using fixed
/// `execve` arguments without blocking GPUI's main thread (zero shell interpolation, `M4.5b-01`).
#[cfg(target_os = "macos")]
pub fn open_accessibility_settings_pane() -> Result<(), String> {
    const ACCESSIBILITY_URL: &str =
        "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility";
    let mut child = std::process::Command::new("/usr/bin/open")
        .arg(ACCESSIBILITY_URL)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|e| format!("failed to launch System Settings: {e}"))?;
    // Reap child off the main thread so no zombie accumulates and UI never blocks.
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(())
}

#[cfg(not(target_os = "macos"))]
pub fn open_accessibility_settings_pane() -> Result<(), String> {
    Err("Accessibility settings jump is only available on macOS.".to_string())
}

/// Returns the live macOS `NSApplicationActivationPolicy` integer (`0=Regular`, `1=Accessory`,
/// `2=Prohibited`) directly from `AppKit` (`M12`).
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub fn live_activation_policy_name() -> Option<&'static str> {
    use objc2::MainThreadMarker;
    use objc2_app_kit::{NSApplication, NSApplicationActivationPolicy};

    let mtm = MainThreadMarker::new()?;
    let app = NSApplication::sharedApplication(mtm);
    Some(match app.activationPolicy() {
        NSApplicationActivationPolicy::Regular => "regular",
        NSApplicationActivationPolicy::Accessory => "accessory",
        NSApplicationActivationPolicy::Prohibited => "prohibited",
        _ => "unknown",
    })
}

#[cfg(not(target_os = "macos"))]
pub fn live_activation_policy_name() -> Option<&'static str> {
    None
}

/// Reads active physical displays and their exact `visibleFrame` (excluding macOS menu bar &
/// Dock) on the main thread, converting to canonical top-left global CG/AX coordinates (`M4.5b`).
#[cfg(target_os = "macos")]
#[allow(unsafe_code, clippy::too_many_lines)]
pub fn current_displays() -> Vec<DisplayInfo> {
    use objc2::MainThreadMarker;
    use objc2_app_kit::NSScreen;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CGPoint {
        x: f64,
        y: f64,
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CGSize {
        width: f64,
        height: f64,
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CGRect {
        origin: CGPoint,
        size: CGSize,
    }
    #[link(name = "CoreGraphics", kind = "framework")]
    unsafe extern "C" {
        fn CGGetActiveDisplayList(
            max_displays: u32,
            active_displays: *mut u32,
            display_count: *mut u32,
        ) -> i32;
        fn CGDisplayBounds(display: u32) -> CGRect;
    }

    let mut cg_ids = [0u32; 16];
    let mut cg_count = 0u32;
    let cg_displays: Vec<(u32, ScreenRect)> = unsafe {
        if CGGetActiveDisplayList(16, cg_ids.as_mut_ptr(), &raw mut cg_count) == 0 {
            let n = usize::try_from(cg_count).unwrap_or(0).min(16);
            cg_ids[..n]
                .iter()
                .map(|&id| {
                    let b = CGDisplayBounds(id);
                    (
                        id,
                        ScreenRect::new(b.origin.x, b.origin.y, b.size.width, b.size.height),
                    )
                })
                .collect()
        } else {
            Vec::new()
        }
    };

    let Some(mtm) = MainThreadMarker::new() else {
        if cg_displays.is_empty() {
            return vec![DisplayInfo::fallback_primary()];
        }
        return cg_displays
            .into_iter()
            .enumerate()
            .map(|(idx, (id, frame))| {
                // Conservative menu-bar inset when called off main thread.
                let visible = ScreenRect::new(
                    frame.x,
                    frame.y + 30.0,
                    frame.width,
                    (frame.height - 30.0).max(240.0),
                );
                DisplayInfo {
                    display_id: id,
                    frame,
                    visible_frame: visible,
                    is_primary: idx == 0,
                }
            })
            .collect();
    };

    let screens = NSScreen::screens(mtm);
    if screens.is_empty() {
        return vec![DisplayInfo::fallback_primary()];
    }
    let primary_h = screens.objectAtIndex(0).frame().size.height;
    let mut out = Vec::with_capacity(screens.len());
    for (idx, scr) in screens.iter().enumerate() {
        let f = scr.frame();
        let vf = scr.visibleFrame();
        let frame = ScreenRect::from_appkit(
            f.origin.x,
            f.origin.y,
            f.size.width,
            f.size.height,
            primary_h,
        );
        let visible_frame = ScreenRect::from_appkit(
            vf.origin.x,
            vf.origin.y,
            vf.size.width,
            vf.size.height,
            primary_h,
        );
        let matched_id = cg_displays
            .iter()
            .find(|(_, cg_rect)| frame.approx_eq(*cg_rect, 4.0, 4.0))
            .map_or(u32::try_from(idx + 1).unwrap_or(1), |(id, _)| *id);
        out.push(DisplayInfo {
            display_id: matched_id,
            frame,
            visible_frame,
            is_primary: idx == 0,
        });
    }
    out
}

#[cfg(not(target_os = "macos"))]
pub fn current_displays() -> Vec<DisplayInfo> {
    vec![DisplayInfo::fallback_primary()]
}

/// Returns the primary display height in points (for `AppKit` <-> top-left CG/AX conversions).
pub fn primary_display_height(displays: &[DisplayInfo]) -> f64 {
    displays
        .iter()
        .find(|d| d.is_primary)
        .or_else(|| displays.first())
        .map_or(982.0, |d| d.frame.height)
}

/// Enumerates currently running macOS regular GUI applications (`NSApplicationActivationPolicy::Regular`)
/// via `NSWorkspace` (never includes background daemons, shells, harnesses, or `tmux` servers).
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub fn running_gui_apps_snapshot() -> Vec<RunningGuiApp> {
    use objc2_app_kit::{NSApplicationActivationPolicy, NSWorkspace};

    let workspace = NSWorkspace::sharedWorkspace();
    let apps = workspace.runningApplications();
    let mut out = Vec::new();
    for app in &apps {
        if app.activationPolicy() != NSApplicationActivationPolicy::Regular {
            continue;
        }
        let pid_raw = app.processIdentifier();
        let Ok(pid) = u32::try_from(pid_raw) else {
            continue;
        };
        if pid == 0 {
            continue;
        }
        let bundle_id = app
            .bundleIdentifier()
            .map(|s| s.to_string())
            .unwrap_or_default();
        let name = app
            .localizedName()
            .map_or_else(|| bundle_id.clone(), |s| s.to_string());
        out.push(RunningGuiApp {
            pid,
            bundle_id,
            name,
        });
    }
    out
}

#[cfg(not(target_os = "macos"))]
pub fn running_gui_apps_snapshot() -> Vec<RunningGuiApp> {
    Vec::new()
}

/// Brings a running regular macOS GUI application (`pid`) to the foreground via
/// `NSRunningApplication::activateWithOptions`, returning its localized app name on success.
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub fn activate_gui_app(pid: u32) -> Option<String> {
    use objc2_app_kit::{
        NSApplicationActivationOptions, NSApplicationActivationPolicy, NSRunningApplication,
    };

    let pid_i32 = i32::try_from(pid).ok()?;
    let app = NSRunningApplication::runningApplicationWithProcessIdentifier(pid_i32)?;
    if app.activationPolicy() != NSApplicationActivationPolicy::Regular {
        return None;
    }
    let name = app
        .localizedName()
        .map_or_else(|| format!("pid:{pid}"), |s| s.to_string());
    if app.activateWithOptions(NSApplicationActivationOptions::ActivateAllWindows) {
        Some(name)
    } else {
        None
    }
}

#[cfg(not(target_os = "macos"))]
pub fn activate_gui_app(_pid: u32) -> Option<String> {
    None
}

/// Configures a GPUI `WindowKind::PopUp` (`GPUIPanel`, `NSPanel` subclass with
/// `NSWindowStyleMask::NonactivatingPanel`) so it behaves as a non-activating edge sliver at
/// floating level on the active Space rather than a global pop-up overlay (`I11`).
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub fn configure_active_sliver_panel_from_appkit() -> Option<String> {
    use objc2::MainThreadMarker;
    use objc2_app_kit::{NSApplication, NSFloatingWindowLevel, NSWindowCollectionBehavior};

    let mtm = MainThreadMarker::new()?;
    let app = NSApplication::sharedApplication(mtm);
    let windows = app.windows();
    let mut configured_class = None;
    for win in &windows {
        let class_name = win.class().name().to_string_lossy().into_owned();
        if class_name == "GPUIPanel" {
            let mask = win.styleMask();
            if mask.contains(objc2_app_kit::NSWindowStyleMask::NonactivatingPanel) {
                win.setHidesOnDeactivate(false);
                win.setLevel(NSFloatingWindowLevel);
                win.setCollectionBehavior(
                    NSWindowCollectionBehavior::MoveToActiveSpace
                        | NSWindowCollectionBehavior::FullScreenAuxiliary,
                );
                configured_class = Some(format!(
                    "class={class_name} nonactivating=true level={}",
                    win.level()
                ));
            }
        }
    }
    configured_class
}

/// Ensures the interactive floating Companion sidebar `GPUIPanel` remains visible alongside the
/// user's active terminal (`setHidesOnDeactivate(false)`) instead of disappearing whenever the
/// operator clicks back into `cmux`/`rex`/`Terminal` (`ADR-0012` §3).
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub fn configure_active_sidebar_panel_from_appkit() -> bool {
    use objc2::MainThreadMarker;
    use objc2_app_kit::{NSApplication, NSWindowCollectionBehavior, NSWindowStyleMask};

    let Some(mtm) = MainThreadMarker::new() else {
        return false;
    };
    let app = NSApplication::sharedApplication(mtm);
    let windows = app.windows();
    let mut configured = false;
    for win in &windows {
        let class_name = win.class().name().to_string_lossy().into_owned();
        if !class_name.contains("GPUIPanel") && !class_name.contains("GPUIWindow") {
            continue;
        }
        let mask = win.styleMask();
        if mask.contains(NSWindowStyleMask::NonactivatingPanel) {
            continue;
        }
        win.setHidesOnDeactivate(false);
        win.setCollectionBehavior(
            NSWindowCollectionBehavior::MoveToActiveSpace
                | NSWindowCollectionBehavior::FullScreenAuxiliary,
        );
        configured = true;
    }
    configured
}

/// Toggles native `AppKit` edge-resize (`NSWindowStyleMask::Resizable`) on Companion's interactive
/// sidebar window so macOS edge-resize hit zones never swallow `#dock-split-divider` drags while
/// docked (`H2`), while restoring normal window resizing in Floating mode.
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub fn set_sidebar_window_resizable(resizable: bool) {
    use objc2::MainThreadMarker;
    use objc2_app_kit::{NSApplication, NSWindowStyleMask};

    let Some(mtm) = MainThreadMarker::new() else {
        return;
    };
    let app = NSApplication::sharedApplication(mtm);
    for win in &app.windows() {
        let class_name = win.class().name().to_string_lossy().into_owned();
        if !class_name.contains("GPUIPanel") && !class_name.contains("GPUIWindow") {
            continue;
        }
        let mut mask = win.styleMask();
        if mask.contains(NSWindowStyleMask::NonactivatingPanel) {
            continue;
        }
        if resizable {
            mask.insert(NSWindowStyleMask::Resizable);
        } else {
            mask.remove(NSWindowStyleMask::Resizable);
        }
        win.setStyleMask(mask);
        return;
    }
}

/// Reads the live macOS pointer location in canonical top-left global desktop coordinates (`H2`).
#[cfg(target_os = "macos")]
#[allow(dead_code)]
pub fn current_mouse_location_top_left(primary_h: f64) -> Option<(f64, f64)> {
    use objc2_app_kit::NSEvent;
    let pt = NSEvent::mouseLocation();
    if pt.x.is_finite() && pt.y.is_finite() {
        Some((pt.x, primary_h - pt.y))
    } else {
        None
    }
}

/// Repositions and resizes Companion's interactive sidebar window in canonical top-left global
/// desktop coordinates (`M4.5b-02`, `M4.5b-03`).
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub fn set_sidebar_window_frame_top_left(rect: ScreenRect, primary_h: f64) -> bool {
    use objc2::MainThreadMarker;
    use objc2_app_kit::{NSApplication, NSWindowStyleMask};
    use objc2_foundation::{NSPoint, NSRect, NSSize};

    if !rect.is_valid() {
        return false;
    }
    let Some(mtm) = MainThreadMarker::new() else {
        return false;
    };
    let app = NSApplication::sharedApplication(mtm);
    let (x, y, w, h) = rect.to_appkit(primary_h);
    let target = NSRect::new(NSPoint::new(x, y), NSSize::new(w, h));
    for win in &app.windows() {
        let class_name = win.class().name().to_string_lossy().into_owned();
        if !class_name.contains("GPUIPanel") && !class_name.contains("GPUIWindow") {
            continue;
        }
        let mask = win.styleMask();
        if mask.contains(NSWindowStyleMask::NonactivatingPanel) {
            continue;
        }
        win.setFrame_display(target, true);
        return true;
    }
    false
}

/// Reads Companion's current interactive sidebar window frame in canonical top-left coordinates.
#[cfg(target_os = "macos")]
#[allow(unsafe_code, dead_code)]
pub fn get_sidebar_window_frame_top_left(primary_h: f64) -> Option<ScreenRect> {
    use objc2::MainThreadMarker;
    use objc2_app_kit::{NSApplication, NSWindowStyleMask};

    let mtm = MainThreadMarker::new()?;
    let app = NSApplication::sharedApplication(mtm);
    for win in &app.windows() {
        let class_name = win.class().name().to_string_lossy().into_owned();
        if !class_name.contains("GPUIPanel") && !class_name.contains("GPUIWindow") {
            continue;
        }
        let mask = win.styleMask();
        if mask.contains(NSWindowStyleMask::NonactivatingPanel) {
            continue;
        }
        let f = win.frame();
        return Some(ScreenRect::from_appkit(
            f.origin.x,
            f.origin.y,
            f.size.width,
            f.size.height,
            primary_h,
        ));
    }
    None
}

/// Repositions and resizes Companion's non-activating edge sliver `GPUIPanel` (`M4.5b-02`).
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub fn set_sliver_window_frame_top_left(rect: ScreenRect, primary_h: f64) -> bool {
    use objc2::MainThreadMarker;
    use objc2_app_kit::{NSApplication, NSWindowStyleMask};
    use objc2_foundation::{NSPoint, NSRect, NSSize};

    if !rect.is_valid() {
        return false;
    }
    let Some(mtm) = MainThreadMarker::new() else {
        return false;
    };
    let app = NSApplication::sharedApplication(mtm);
    let (x, y, w, h) = rect.to_appkit(primary_h);
    let target = NSRect::new(NSPoint::new(x, y), NSSize::new(w, h));
    for win in &app.windows() {
        let class_name = win.class().name().to_string_lossy().into_owned();
        if class_name == "GPUIPanel"
            && win
                .styleMask()
                .contains(NSWindowStyleMask::NonactivatingPanel)
        {
            win.setFrame_display(target, true);
            return true;
        }
    }
    false
}

/// Temporarily hides or reveals Companion's docked sidebar/sliver windows without destroying
/// GPUI state (used when an attached host enters macOS Full Screen or Stage Manager hides it).
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub fn set_docked_windows_visible(visible: bool, include_sidebar: bool, include_sliver: bool) {
    use objc2::MainThreadMarker;
    use objc2_app_kit::{NSApplication, NSWindowStyleMask};

    let Some(mtm) = MainThreadMarker::new() else {
        return;
    };
    let app = NSApplication::sharedApplication(mtm);
    for win in &app.windows() {
        let class_name = win.class().name().to_string_lossy().into_owned();
        if !class_name.contains("GPUIPanel") && !class_name.contains("GPUIWindow") {
            continue;
        }
        let is_sliver = win
            .styleMask()
            .contains(NSWindowStyleMask::NonactivatingPanel);
        if (is_sliver && !include_sliver) || (!is_sliver && !include_sidebar) {
            continue;
        }
        if visible {
            win.orderFrontRegardless();
        } else {
            win.orderOut(None);
        }
    }
}

/// Closes the active floating Companion sidebar window via native macOS `AppKit` `performClose:`,
/// driving the genuine `windowShouldClose:` delegate -> GPUI `window.on_window_should_close`
/// lifecycle path without requiring Accessibility TCC (`Astra M10 / Opus M-5`).
///
/// MUST be invoked on the main thread OUTSIDE any active GPUI `cx.update(...)` borrow so GPUI's
/// synchronous `windowShouldClose:` delegate callback can acquire `App` cleanly.
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub fn perform_native_close_sidebar_window() -> bool {
    use objc2::MainThreadMarker;
    use objc2_app_kit::{NSApplication, NSWindowStyleMask};

    let Some(mtm) = MainThreadMarker::new() else {
        return false;
    };
    let app = NSApplication::sharedApplication(mtm);
    let windows = app.windows();
    for win in &windows {
        let class_name = win.class().name().to_string_lossy().into_owned();
        if !class_name.contains("GPUIPanel") && !class_name.contains("GPUIWindow") {
            continue;
        }
        let mask = win.styleMask();
        // Skip the non-activating edge sliver `GPUIPanel`; close the interactive closable sidebar window.
        if mask.contains(NSWindowStyleMask::NonactivatingPanel)
            || !mask.contains(NSWindowStyleMask::Closable)
        {
            continue;
        }
        win.performClose(None);
        return true;
    }
    false
}

#[cfg(not(target_os = "macos"))]
pub fn configure_active_sidebar_panel_from_appkit() -> bool {
    false
}

#[cfg(not(target_os = "macos"))]
pub fn perform_native_close_sidebar_window() -> bool {
    false
}

#[cfg(not(target_os = "macos"))]
pub fn configure_active_sliver_panel_from_appkit() -> Option<String> {
    None
}

#[cfg(not(target_os = "macos"))]
pub fn set_sidebar_window_resizable(_resizable: bool) {}

#[cfg(not(target_os = "macos"))]
#[allow(dead_code)]
pub fn current_mouse_location_top_left(_primary_h: f64) -> Option<(f64, f64)> {
    None
}

#[cfg(not(target_os = "macos"))]
pub fn set_sidebar_window_frame_top_left(_rect: ScreenRect, _primary_h: f64) -> bool {
    false
}

#[cfg(not(target_os = "macos"))]
pub fn get_sidebar_window_frame_top_left(_primary_h: f64) -> Option<ScreenRect> {
    None
}

#[cfg(not(target_os = "macos"))]
pub fn set_sliver_window_frame_top_left(_rect: ScreenRect, _primary_h: f64) -> bool {
    false
}

#[cfg(not(target_os = "macos"))]
pub fn set_docked_windows_visible(_visible: bool, _include_sidebar: bool, _include_sliver: bool) {}
