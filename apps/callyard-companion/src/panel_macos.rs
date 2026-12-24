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

#[cfg(not(target_os = "macos"))]
pub fn configure_active_sliver_panel_from_appkit() -> Option<String> {
    None
}
