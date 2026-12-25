//! macOS native windowing, `Reduce Motion`, and `NSPanel` non-activating shim (`ADR-0012` §3).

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
