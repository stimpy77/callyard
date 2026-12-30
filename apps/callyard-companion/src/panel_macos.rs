//! macOS native windowing, `Reduce Motion`, `NSScreen` display geometry, `NSWorkspace` GUI
//! app enumeration, Accessibility settings jump, and `NSPanel` non-activating shim (`ADR-0012`
//! §3, `M4.5b`).

use crate::docking::{DisplayInfo, RunningGuiApp, ScreenRect};
use crate::state::DaemonLaunchdState;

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

/// Visual brightness/activity state for the optional macOS Dock icon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DockIconVisualState {
    /// Companion window is visible/active -> full-lit obsidian/amber/emerald switchboard icon.
    ActiveVisible = 1,
    /// Companion window is hidden/closed while the headless daemon is connected -> half-lit
    /// dimmed slate switchboard icon with a soft emerald background-activity dot.
    BackgroundDaemonRunning = 2,
    /// Daemon disconnected/stopped -> faint muted outline icon.
    Disconnected = 3,
}

/// Applies the user's configured activation policy (`Regular` with Dock icon vs `Accessory`
/// menubar-only).
pub fn apply_activation_policy(cx: &mut gpui_kit::App, show_in_dock: bool) {
    if show_in_dock {
        cx.set_activation_policy(gpui_kit::ActivationPolicy::Regular);
    } else {
        cx.set_activation_policy(gpui_kit::ActivationPolicy::Accessory);
    }
}

/// Ensures the macOS application runs as an Accessory (`LSUIElement`) app without a Dock icon,
/// even after opening/closing windows (`N3`).
#[allow(dead_code)]
pub fn enforce_accessory_policy(cx: &mut gpui_kit::App) {
    apply_activation_policy(cx, false);
}

/// Updates the macOS Dock icon image (`NSApp.setApplicationIconImage`) when `show_in_dock` is
/// enabled, caching the last applied state so repeated 120Hz frames incur zero redraw cost.
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub fn sync_dock_icon(state: DockIconVisualState, show_in_dock: bool) {
    use std::ffi::c_void;
    use std::sync::atomic::{AtomicU8, Ordering};

    use objc2::MainThreadMarker;
    use objc2::rc::Retained;
    use objc2::runtime::AnyObject;
    use objc2::{AnyThread, msg_send};
    use objc2_app_kit::{NSApplication, NSImage};
    use objc2_foundation::NSSize;

    static LAST_STATE: AtomicU8 = AtomicU8::new(0);
    if !show_in_dock {
        LAST_STATE.store(0, Ordering::Release);
        return;
    }
    let code = state as u8;
    if LAST_STATE.swap(code, Ordering::AcqRel) == code {
        return;
    }

    let Some(mtm) = MainThreadMarker::new() else {
        LAST_STATE.store(0, Ordering::Release);
        return;
    };

    const SIZE: usize = 128;
    let mut pixels = vec![0u8; SIZE * SIZE * 4];
    render_dock_icon_rgba(&mut pixels, SIZE, state);

    #[link(name = "CoreGraphics", kind = "framework")]
    unsafe extern "C" {
        fn CGColorSpaceCreateDeviceRGB() -> *mut c_void;
        fn CGColorSpaceRelease(space: *mut c_void);
        fn CGBitmapContextCreate(
            data: *mut c_void,
            width: usize,
            height: usize,
            bits_per_component: usize,
            bytes_per_row: usize,
            space: *mut c_void,
            bitmap_info: u32,
        ) -> *mut c_void;
        fn CGBitmapContextCreateImage(context: *mut c_void) -> *mut c_void;
        fn CGContextRelease(context: *mut c_void);
        fn CGImageRelease(image: *mut c_void);
    }

    // kCGImageAlphaPremultipliedLast (1) | kCGBitmapByteOrder32Big (4 << 12)
    const BITMAP_INFO: u32 = 1 | (4 << 12);
    unsafe {
        let space = CGColorSpaceCreateDeviceRGB();
        if space.is_null() {
            return;
        }
        let ctx = CGBitmapContextCreate(
            pixels.as_mut_ptr().cast::<c_void>(),
            SIZE,
            SIZE,
            8,
            SIZE * 4,
            space,
            BITMAP_INFO,
        );
        CGColorSpaceRelease(space);
        if ctx.is_null() {
            return;
        }
        let cg_img = CGBitmapContextCreateImage(ctx);
        CGContextRelease(ctx);
        if cg_img.is_null() {
            return;
        }
        let raw_alloc = NSImage::alloc();
        let ns_img: Option<Retained<NSImage>> = msg_send![
            raw_alloc,
            initWithCGImage: cg_img.cast::<AnyObject>(),
            size: NSSize::new(SIZE as f64, SIZE as f64)
        ];
        CGImageRelease(cg_img);
        if let Some(img) = ns_img {
            let app = NSApplication::sharedApplication(mtm);
            app.setApplicationIconImage(Some(&img));
        }
    }
}

#[cfg(not(target_os = "macos"))]
pub fn sync_dock_icon(_state: DockIconVisualState, _show_in_dock: bool) {}

/// Renders a crisp programmatic squircle switchboard icon into premultiplied RGBA8888 pixels.
#[cfg(any(target_os = "macos", test))]
#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
fn render_dock_icon_rgba(pixels: &mut [u8], size: usize, state: DockIconVisualState) {
    let fsize = size as f32;
    let cx = fsize * 0.5;
    let cy = fsize * 0.5;
    let half = fsize * 0.43;
    let radius = fsize * 0.14;

    let (alpha_scale, bg_rgb, border_rgb, hub_rgb, node_rgb, dot_rgb) = match state {
        DockIconVisualState::ActiveVisible => (
            1.0_f32,
            (22.0_f32, 24.0_f32, 30.0_f32),
            (245.0_f32, 166.0_f32, 66.0_f32),
            (245.0_f32, 166.0_f32, 66.0_f32),
            (72.0_f32, 214.0_f32, 148.0_f32),
            Some((72.0_f32, 224.0_f32, 152.0_f32)),
        ),
        DockIconVisualState::BackgroundDaemonRunning => (
            0.52_f32,
            (28.0_f32, 32.0_f32, 40.0_f32),
            (130.0_f32, 145.0_f32, 165.0_f32),
            (168.0_f32, 140.0_f32, 95.0_f32),
            (88.0_f32, 162.0_f32, 130.0_f32),
            Some((72.0_f32, 224.0_f32, 152.0_f32)),
        ),
        DockIconVisualState::Disconnected => (
            0.38_f32,
            (26.0_f32, 28.0_f32, 32.0_f32),
            (110.0_f32, 114.0_f32, 122.0_f32),
            (120.0_f32, 124.0_f32, 132.0_f32),
            (100.0_f32, 104.0_f32, 112.0_f32),
            None,
        ),
    };

    let nodes = [
        (cx - fsize * 0.19, cy - fsize * 0.14),
        (cx + fsize * 0.19, cy - fsize * 0.14),
        (cx - fsize * 0.17, cy + fsize * 0.18),
        (cx + fsize * 0.17, cy + fsize * 0.18),
    ];

    for y in 0..size {
        for x in 0..size {
            let fx = x as f32 + 0.5;
            let fy = y as f32 + 0.5;
            let dx = (fx - cx).abs() - (half - radius);
            let dy = (fy - cy).abs() - (half - radius);
            let sdf = dx.max(0.0).hypot(dy.max(0.0)) + dx.max(dy).min(0.0) - radius;
            if sdf > 1.5 {
                continue;
            }
            let edge_cov = (1.0 - ((sdf + 0.5).clamp(0.0, 1.5) / 1.5)).clamp(0.0, 1.0);
            let mut red = bg_rgb.0;
            let mut green = bg_rgb.1;
            let mut blue = bg_rgb.2;
            let mut alpha = edge_cov * alpha_scale;

            // Crisp border stroke around squircle.
            if sdf > -3.5 && sdf < 0.8 {
                red = border_rgb.0;
                green = border_rgb.1;
                blue = border_rgb.2;
            }

            // Spokes from central operator hub to 4 peer nodes.
            for (nx, ny) in nodes {
                let vx = nx - cx;
                let vy = ny - cy;
                let len2 = vx * vx + vy * vy;
                let t = (((fx - cx) * vx + (fy - cy) * vy) / len2).clamp(0.0, 1.0);
                let line_x = cx + vx * t;
                let line_y = cy + vy * t;
                let d_line = (fx - line_x).hypot(fy - line_y);
                if d_line < 2.2 {
                    red = (red * 0.35 + node_rgb.0 * 0.65).min(255.0);
                    green = (green * 0.35 + node_rgb.1 * 0.65).min(255.0);
                    blue = (blue * 0.35 + node_rgb.2 * 0.65).min(255.0);
                }
            }

            // Central operator hub ring + core.
            let d_hub = (fx - cx).hypot(fy - cy);
            if d_hub < 12.5 {
                if d_hub > 8.5 || d_hub < 5.5 {
                    red = hub_rgb.0;
                    green = hub_rgb.1;
                    blue = hub_rgb.2;
                    alpha = edge_cov * alpha_scale.max(0.75);
                }
            }

            // 4 switchboard peer nodes.
            for (nx, ny) in nodes {
                if (fx - nx).hypot(fy - ny) < 6.8 {
                    red = node_rgb.0;
                    green = node_rgb.1;
                    blue = node_rgb.2;
                    alpha = edge_cov * alpha_scale.max(0.70);
                }
            }

            // Bottom-right bright background-daemon indicator dot (full alpha even when half-lit!).
            if let Some((dr, dg, db)) = dot_rgb {
                let bx = cx + half * 0.64;
                let by = cy + half * 0.64;
                let d_dot = (fx - bx).hypot(fy - by);
                if d_dot < 9.5 {
                    red = dr;
                    green = dg;
                    blue = db;
                    alpha = 1.0;
                }
            }

            let idx = (y * size + x) * 4;
            pixels[idx] = (red * alpha).clamp(0.0, 255.0) as u8;
            pixels[idx + 1] = (green * alpha).clamp(0.0, 255.0) as u8;
            pixels[idx + 2] = (blue * alpha).clamp(0.0, 255.0) as u8;
            pixels[idx + 3] = (alpha * 255.0).clamp(0.0, 255.0) as u8;
        }
    }
}

/// Returns `true` when the interactive Companion sidebar window is genuinely visible on screen
/// (not hidden via macOS `Cmd+H` and not minimized into the Dock).
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub fn is_sidebar_window_actually_visible() -> bool {
    use objc2::MainThreadMarker;
    use objc2_app_kit::{NSApplication, NSWindowStyleMask};

    let Some(mtm) = MainThreadMarker::new() else {
        return false;
    };
    let app = NSApplication::sharedApplication(mtm);
    if app.isHidden() {
        return false;
    }
    for win in &app.windows() {
        let class_name = win.class().name().to_string_lossy().into_owned();
        if !class_name.contains("GPUIPanel") && !class_name.contains("GPUIWindow") {
            continue;
        }
        let mask = win.styleMask();
        if mask.contains(NSWindowStyleMask::NonactivatingPanel) {
            continue;
        }
        if win.isVisible() && !win.isMiniaturized() {
            return true;
        }
    }
    false
}

#[cfg(not(target_os = "macos"))]
pub fn is_sidebar_window_actually_visible() -> bool {
    true
}

/// Platform-abstracted daemon lifecycle backend so Companion UI & tray can start, restart,
/// stop, and probe `dev.callyard.daemon` without touching the host `launchd` during tests.
pub trait DaemonLifecycleBackend: Send + Sync {
    fn probe_status(&self) -> DaemonLaunchdState;
    fn start_daemon(&self, broker_sock: &std::path::Path) -> Result<DaemonLaunchdState, String>;
    fn restart_daemon(&self, broker_sock: &std::path::Path) -> Result<DaemonLaunchdState, String>;
    fn stop_daemon(&self, broker_sock: &std::path::Path) -> Result<DaemonLaunchdState, String>;
}

/// Real OS daemon lifecycle controller (`launchctl` on macOS, zero shell interpolation).
pub struct PlatformDaemonLifecycle;

#[cfg(any(target_os = "macos", test))]
fn validate_launchd_label_strict(raw: Option<&str>) -> Result<String, String> {
    match raw {
        None => Ok("dev.callyard.daemon".to_string()),
        Some(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty()
                || trimmed.len() > 128
                || !trimmed.starts_with("dev.callyard.")
                || trimmed.len() <= "dev.callyard.".len()
                || trimmed.contains("..")
                || !trimmed
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
            {
                Err(format!(
                    "Invalid CALLYARD_LAUNCHD_LABEL `{trimmed}` (must start with `dev.callyard.` and contain only ASCII letters, digits, `.`, `-`, `_`)."
                ))
            } else {
                Ok(trimmed.to_string())
            }
        }
    }
}

#[cfg(any(target_os = "macos", test))]
fn parse_launchctl_pid(stdout: &str) -> Option<u32> {
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("pid =") {
            let token = rest.trim().trim_end_matches(';');
            if let Ok(pid) = token.parse::<u32>()
                && pid > 0
            {
                return Some(pid);
            }
        }
    }
    None
}

#[cfg(any(target_os = "macos", test))]
fn is_launchctl_not_found(exit_code: Option<i32>, stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    exit_code == Some(113)
        || lower.contains("could not find service")
        || lower.contains("could not find specified service")
        || lower.contains("no such process")
}

#[cfg(target_os = "macos")]
fn run_launchctl_with_timeout(
    args: &[&str],
    timeout: std::time::Duration,
) -> Result<std::process::Output, String> {
    use std::io::Read as _;

    let mut child = std::process::Command::new("/bin/launchctl")
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to spawn /bin/launchctl {}: {e}", args.join(" ")))?;

    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    let stdout_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut r) = stdout_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });
    let stderr_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut r) = stderr_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });

    let deadline = std::time::Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(format!(
                        "/bin/launchctl {} timed out after {}ms",
                        args.join(" "),
                        timeout.as_millis()
                    ));
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_handle.join();
                let _ = stderr_handle.join();
                return Err(format!("wait failed for /bin/launchctl: {e}"));
            }
        }
    };
    let stdout = stdout_handle.join().unwrap_or_default();
    let stderr = stderr_handle.join().unwrap_or_default();
    Ok(std::process::Output {
        status,
        stdout,
        stderr,
    })
}

#[cfg(target_os = "macos")]
fn launchd_target_and_plist() -> Result<(String, String, String, std::path::PathBuf), String> {
    let home =
        std::env::var("HOME").map_err(|_| "HOME environment variable is unset".to_string())?;
    let env_label = std::env::var("CALLYARD_LAUNCHD_LABEL").ok();
    let label = validate_launchd_label_strict(env_label.as_deref())?;
    let plist = std::path::PathBuf::from(home)
        .join("Library/LaunchAgents")
        .join(format!("{label}.plist"));
    // SAFETY: `geteuid` is an always-safe POSIX syscall with no preconditions.
    #[allow(unsafe_code)]
    let uid = unsafe { libc::geteuid() };
    let domain = format!("gui/{uid}");
    let target = format!("{domain}/{label}");
    Ok((label, domain, target, plist))
}

#[cfg(target_os = "macos")]
fn query_launchctl_loaded(target: &str) -> Result<(bool, Option<u32>), String> {
    let out = run_launchctl_with_timeout(&["print", target], std::time::Duration::from_secs(4))?;
    if out.status.success() {
        let stdout = String::from_utf8_lossy(&out.stdout);
        Ok((true, parse_launchctl_pid(&stdout)))
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr);
        if is_launchctl_not_found(out.status.code(), &stderr) {
            Ok((false, None))
        } else {
            Err(format!(
                "launchctl print {target} failed (exit={:?}): {}",
                out.status.code(),
                stderr.trim()
            ))
        }
    }
}

#[cfg(target_os = "macos")]
fn wait_for_launchd_running(
    target: &str,
    broker_sock: &std::path::Path,
    previous_pid: Option<u32>,
) -> Result<DaemonLaunchdState, String> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(3500);
    while std::time::Instant::now() < deadline {
        if let Ok((true, Some(pid))) = query_launchctl_loaded(target) {
            let pid_fresh = previous_pid.is_none_or(|prev| prev != pid);
            if pid_fresh && std::os::unix::net::UnixStream::connect(broker_sock).is_ok() {
                return Ok(DaemonLaunchdState::Running { pid: Some(pid) });
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(80));
    }
    Err(format!(
        "LaunchAgent `{target}` did not reach a live, reachable daemon within 3.5s"
    ))
}

#[cfg(target_os = "macos")]
impl DaemonLifecycleBackend for PlatformDaemonLifecycle {
    fn probe_status(&self) -> DaemonLaunchdState {
        let Ok((_, _, target, plist)) = launchd_target_and_plist() else {
            return DaemonLaunchdState::Unknown;
        };
        let plist_exists = plist.is_file();
        match query_launchctl_loaded(&target) {
            Ok((true, pid)) => DaemonLaunchdState::Running { pid },
            Ok((false, _)) => {
                if plist_exists {
                    DaemonLaunchdState::Stopped
                } else {
                    DaemonLaunchdState::NotInstalled
                }
            }
            Err(_) => {
                if plist_exists {
                    DaemonLaunchdState::Unknown
                } else {
                    DaemonLaunchdState::NotInstalled
                }
            }
        }
    }

    fn start_daemon(&self, broker_sock: &std::path::Path) -> Result<DaemonLaunchdState, String> {
        let (label, domain, target, plist) = launchd_target_and_plist()?;
        if !plist.is_file() {
            return Err(format!(
                "LaunchAgent `{label}` is not installed ({}) — run `callyard install` in a terminal first.",
                plist.display()
            ));
        }
        let (loaded, pid) = query_launchctl_loaded(&target)?;
        if !loaded {
            // Astra M1: Never bootstrap a second competing daemon if an unmanaged broker is already listening!
            if std::os::unix::net::UnixStream::connect(broker_sock).is_ok() {
                return Err(
                    "A daemon is already running outside launchd — stop it in that terminal before starting via LaunchAgent."
                        .to_string(),
                );
            }
            let plist_str = plist.to_string_lossy().into_owned();
            let out = run_launchctl_with_timeout(
                &["bootstrap", &domain, &plist_str],
                std::time::Duration::from_secs(4),
            )?;
            if !out.status.success() {
                let (now_loaded, _) = query_launchctl_loaded(&target)?;
                if !now_loaded {
                    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                    return Err(format!("launchctl bootstrap failed: {stderr}"));
                }
                let kick = run_launchctl_with_timeout(
                    &["kickstart", &target],
                    std::time::Duration::from_secs(4),
                )?;
                if !kick.status.success() {
                    let stderr = String::from_utf8_lossy(&kick.stderr).trim().to_string();
                    return Err(format!("launchctl kickstart failed: {stderr}"));
                }
            }
        } else if pid.is_none() || std::os::unix::net::UnixStream::connect(broker_sock).is_err() {
            let out = run_launchctl_with_timeout(
                &["kickstart", &target],
                std::time::Duration::from_secs(4),
            )?;
            if !out.status.success() {
                let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                return Err(format!("launchctl kickstart failed: {stderr}"));
            }
        } else {
            return Ok(DaemonLaunchdState::Running { pid });
        }
        wait_for_launchd_running(&target, broker_sock, None)
    }

    fn restart_daemon(&self, broker_sock: &std::path::Path) -> Result<DaemonLaunchdState, String> {
        let (_, _, target, _) = launchd_target_and_plist()?;
        let (loaded, prev_pid) = query_launchctl_loaded(&target)?;
        if !loaded {
            if std::os::unix::net::UnixStream::connect(broker_sock).is_ok() {
                return Err(
                    "Daemon is running outside launchd (started manually in a terminal) — restart it in that terminal."
                        .to_string(),
                );
            }
            return self.start_daemon(broker_sock);
        }
        let out = run_launchctl_with_timeout(
            &["kickstart", "-k", &target],
            std::time::Duration::from_secs(4),
        )?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(format!("launchctl kickstart -k failed: {stderr}"));
        }
        wait_for_launchd_running(&target, broker_sock, prev_pid)
    }

    fn stop_daemon(&self, broker_sock: &std::path::Path) -> Result<DaemonLaunchdState, String> {
        let (label, _, target, plist) = launchd_target_and_plist()?;
        let plist_exists = plist.is_file();
        let (loaded, _) = query_launchctl_loaded(&target)?;
        if !loaded {
            if std::os::unix::net::UnixStream::connect(broker_sock).is_ok() {
                return Err(
                    "Daemon is running outside launchd (started manually in a terminal) — stop it with Ctrl-C in that terminal."
                        .to_string(),
                );
            }
            return Ok(if plist_exists {
                DaemonLaunchdState::Stopped
            } else {
                DaemonLaunchdState::NotInstalled
            });
        }
        let bootout_out =
            run_launchctl_with_timeout(&["bootout", &target], std::time::Duration::from_secs(4))?;
        let bootout_stderr = String::from_utf8_lossy(&bootout_out.stderr)
            .trim()
            .to_string();
        if !bootout_out.status.success()
            && !is_launchctl_not_found(bootout_out.status.code(), &bootout_stderr)
        {
            return Err(format!(
                "launchctl bootout `{label}` failed (exit={:?}): {bootout_stderr}",
                bootout_out.status.code()
            ));
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        while std::time::Instant::now() < deadline {
            let unloaded = matches!(query_launchctl_loaded(&target), Ok((false, _)));
            let sock_closed = std::os::unix::net::UnixStream::connect(broker_sock).is_err();
            if unloaded && sock_closed {
                return Ok(if plist_exists {
                    DaemonLaunchdState::Stopped
                } else {
                    DaemonLaunchdState::NotInstalled
                });
            }
            std::thread::sleep(std::time::Duration::from_millis(80));
        }
        Err(format!(
            "LaunchAgent `{label}` or broker socket did not stop cleanly within 3s (stderr: {bootout_stderr})"
        ))
    }
}

#[cfg(not(target_os = "macos"))]
impl DaemonLifecycleBackend for PlatformDaemonLifecycle {
    fn probe_status(&self) -> DaemonLaunchdState {
        DaemonLaunchdState::Unsupported
    }
    fn start_daemon(&self, _broker_sock: &std::path::Path) -> Result<DaemonLaunchdState, String> {
        Err(
            "In-app daemon lifecycle control is currently supported on macOS LaunchAgents only."
                .to_string(),
        )
    }
    fn restart_daemon(&self, _broker_sock: &std::path::Path) -> Result<DaemonLaunchdState, String> {
        Err(
            "In-app daemon lifecycle control is currently supported on macOS LaunchAgents only."
                .to_string(),
        )
    }
    fn stop_daemon(&self, _broker_sock: &std::path::Path) -> Result<DaemonLaunchdState, String> {
        Err(
            "In-app daemon lifecycle control is currently supported on macOS LaunchAgents only."
                .to_string(),
        )
    }
}

/// Best-effort background kickstart of an already-installed `LaunchAgent` (honoring
/// `CALLYARD_LAUNCHD_LABEL`, defaulting to `dev.callyard.daemon`) when Companion launches or
/// reopens while `broker.sock` is not yet reachable.
#[cfg(target_os = "macos")]
#[allow(dead_code)]
pub fn kickstart_daemon_if_installed(broker_sock: std::path::PathBuf) {
    std::thread::spawn(move || {
        if std::os::unix::net::UnixStream::connect(&broker_sock).is_ok() {
            return;
        }
        let Ok(home) = std::env::var("HOME") else {
            return;
        };
        let label = std::env::var("CALLYARD_LAUNCHD_LABEL")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| {
                !s.is_empty()
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
            })
            .unwrap_or_else(|| "dev.callyard.daemon".to_string());
        let plist = std::path::PathBuf::from(home)
            .join("Library/LaunchAgents")
            .join(format!("{label}.plist"));
        if !plist.is_file() {
            return;
        }
        // SAFETY: `geteuid` is an always-safe POSIX syscall with no preconditions.
        #[allow(unsafe_code)]
        let uid = unsafe { libc::geteuid() };
        let domain = format!("gui/{uid}");
        let target = format!("{domain}/{label}");
        match std::process::Command::new("/bin/launchctl")
            .args(["bootstrap", &domain, &plist.to_string_lossy()])
            .stdin(std::process::Stdio::null())
            .output()
        {
            Ok(out) if !out.status.success() => {
                // Already bootstrapped returns non-zero; proceed to kickstart.
                let kick = std::process::Command::new("/bin/launchctl")
                    .args(["kickstart", &target])
                    .stdin(std::process::Stdio::null())
                    .output();
                if let Ok(ko) = kick
                    && !ko.status.success()
                {
                    eprintln!(
                        "callyard-companion: daemon kickstart {target} failed: {}",
                        String::from_utf8_lossy(&ko.stderr).trim()
                    );
                }
            }
            Err(err) => {
                eprintln!("callyard-companion: launchctl bootstrap failed: {err}");
            }
            Ok(_) => {}
        }
    });
}

#[cfg(not(target_os = "macos"))]
pub fn kickstart_daemon_if_installed(_broker_sock: std::path::PathBuf) {}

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

/// Snapshot of the currently frontmost macOS application (including `Accessory` / `Prohibited`
/// apps such as Companion itself or Spotlight so host -> accessory -> host activation transitions
/// are never missed, `M6`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrontmostApp {
    pub pid: u32,
    pub bundle_id: String,
    pub name: String,
    pub is_regular: bool,
}

/// Returns the currently frontmost macOS application (`NSWorkspace.frontmostApplication`)
/// without requiring Accessibility or Screen Recording permissions.
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub fn frontmost_app() -> Option<FrontmostApp> {
    use objc2_app_kit::{NSApplicationActivationPolicy, NSWorkspace};

    let app = NSWorkspace::sharedWorkspace().frontmostApplication()?;
    let pid = u32::try_from(app.processIdentifier()).ok()?;
    if pid == 0 {
        return None;
    }
    let is_regular = app.activationPolicy() == NSApplicationActivationPolicy::Regular;
    let bundle_id = app
        .bundleIdentifier()
        .map(|s| s.to_string())
        .unwrap_or_default();
    let name = app
        .localizedName()
        .map_or_else(|| bundle_id.clone(), |s| s.to_string());
    Some(FrontmostApp {
        pid,
        bundle_id,
        name,
        is_regular,
    })
}

#[cfg(not(target_os = "macos"))]
pub fn frontmost_app() -> Option<FrontmostApp> {
    None
}

/// Returns `true` when Companion's interactive sidebar window is currently minimized in the Dock.
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub fn is_sidebar_window_minimized() -> bool {
    use objc2::MainThreadMarker;
    use objc2_app_kit::{NSApplication, NSWindowStyleMask};

    let Some(mtm) = MainThreadMarker::new() else {
        return false;
    };
    let app = NSApplication::sharedApplication(mtm);
    for win in &app.windows() {
        let class_name = win.class().name().to_string_lossy().into_owned();
        if !class_name.contains("GPUIPanel") && !class_name.contains("GPUIWindow") {
            continue;
        }
        if win
            .styleMask()
            .contains(NSWindowStyleMask::NonactivatingPanel)
        {
            continue;
        }
        if win.isMiniaturized() {
            return true;
        }
    }
    false
}

#[cfg(not(target_os = "macos"))]
pub fn is_sidebar_window_minimized() -> bool {
    false
}

/// Unminimizes (deminiaturizes) Companion's interactive sidebar window and brings it to front.
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub fn restore_minimized_sidebar_window() -> bool {
    use objc2::MainThreadMarker;
    use objc2_app_kit::{NSApplication, NSWindowStyleMask};

    let Some(mtm) = MainThreadMarker::new() else {
        return false;
    };
    let app = NSApplication::sharedApplication(mtm);
    for win in &app.windows() {
        let class_name = win.class().name().to_string_lossy().into_owned();
        if !class_name.contains("GPUIPanel") && !class_name.contains("GPUIWindow") {
            continue;
        }
        if win
            .styleMask()
            .contains(NSWindowStyleMask::NonactivatingPanel)
        {
            continue;
        }
        if win.isMiniaturized() {
            win.deminiaturize(None);
            win.makeKeyAndOrderFront(None);
            #[allow(deprecated)]
            app.activateIgnoringOtherApps(true);
            return true;
        }
    }
    false
}

#[cfg(not(target_os = "macos"))]
pub fn restore_minimized_sidebar_window() -> bool {
    false
}

/// Raises Companion's visible, non-minimized sidebar window to the front WITHOUT activating
/// Companion or stealing keyboard focus from the paired harness app (`cmux`, `Rex`, `Terminal`).
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub fn raise_sidebar_above_without_focus() -> bool {
    use objc2::MainThreadMarker;
    use objc2_app_kit::{NSApplication, NSWindowStyleMask};

    let Some(mtm) = MainThreadMarker::new() else {
        return false;
    };
    let app = NSApplication::sharedApplication(mtm);
    for win in &app.windows() {
        let class_name = win.class().name().to_string_lossy().into_owned();
        if !class_name.contains("GPUIPanel") && !class_name.contains("GPUIWindow") {
            continue;
        }
        if win
            .styleMask()
            .contains(NSWindowStyleMask::NonactivatingPanel)
        {
            continue;
        }
        if win.isVisible() && !win.isMiniaturized() {
            win.orderFrontRegardless();
            return true;
        }
    }
    false
}

#[cfg(not(target_os = "macos"))]
pub fn raise_sidebar_above_without_focus() -> bool {
    false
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

/// Configures the interactive Companion sidebar window (`setHidesOnDeactivate(false)` so clicking
/// back into `cmux`/`rex`/`Terminal` never hides it, and normal z-order `NSNormalWindowLevel` by
/// default unless the operator explicitly opted into `always_on_top`).
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub fn configure_active_sidebar_panel_from_appkit(always_on_top: bool) -> bool {
    use objc2::MainThreadMarker;
    use objc2_app_kit::{
        NSApplication, NSFloatingWindowLevel, NSNormalWindowLevel, NSWindowCollectionBehavior,
        NSWindowStyleMask,
    };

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
        win.setLevel(if always_on_top {
            NSFloatingWindowLevel
        } else {
            NSNormalWindowLevel
        });
        let behavior = if always_on_top {
            NSWindowCollectionBehavior::MoveToActiveSpace
                | NSWindowCollectionBehavior::FullScreenAuxiliary
        } else {
            NSWindowCollectionBehavior::FullScreenAuxiliary
        };
        win.setCollectionBehavior(behavior);
        configured = true;
    }
    configured
}

/// Live-updates the sidebar window's always-on-top level without reopening the window.
pub fn set_sidebar_always_on_top(always_on_top: bool) {
    let _ = configure_active_sidebar_panel_from_appkit(always_on_top);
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
pub fn configure_active_sidebar_panel_from_appkit(_always_on_top: bool) -> bool {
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

#[cfg(test)]
mod dock_icon_tests {
    use super::{
        DockIconVisualState, is_launchctl_not_found, parse_launchctl_pid, render_dock_icon_rgba,
        validate_launchd_label_strict,
    };

    #[test]
    fn dock_icon_active_is_brighter_than_half_lit_background_state() {
        const SZ: usize = 64;
        let mut active = vec![0u8; SZ * SZ * 4];
        let mut bg = vec![0u8; SZ * SZ * 4];
        let mut off = vec![0u8; SZ * SZ * 4];
        render_dock_icon_rgba(&mut active, SZ, DockIconVisualState::ActiveVisible);
        render_dock_icon_rgba(&mut bg, SZ, DockIconVisualState::BackgroundDaemonRunning);
        render_dock_icon_rgba(&mut off, SZ, DockIconVisualState::Disconnected);

        let sum_alpha =
            |buf: &[u8]| -> u64 { buf.chunks_exact(4).map(|px| u64::from(px[3])).sum() };
        assert!(sum_alpha(&active) > sum_alpha(&bg));
        assert!(sum_alpha(&bg) > sum_alpha(&off));
    }

    #[test]
    fn launchctl_pid_and_label_validation_are_strict() {
        assert_eq!(
            parse_launchctl_pid(
                "gui/501/dev.callyard.daemon = {\n\tstate = running\n\tpid = 6707\n}"
            ),
            Some(6707)
        );
        assert_eq!(parse_launchctl_pid("\tpid = 0\n"), None);
        assert_eq!(parse_launchctl_pid("state = waiting\n"), None);
        assert_eq!(
            validate_launchd_label_strict(None).as_deref(),
            Ok("dev.callyard.daemon")
        );
        assert_eq!(
            validate_launchd_label_strict(Some("dev.callyard.custom-1")).as_deref(),
            Ok("dev.callyard.custom-1")
        );
        // Astra H1: Unrelated labels and invalid overrides MUST fail closed (never fall back)!
        assert!(validate_launchd_label_strict(Some("com.apple.Finder")).is_err());
        assert!(validate_launchd_label_strict(Some("dev.callyard.")).is_err());
        assert!(validate_launchd_label_strict(Some("../evil/label")).is_err());
        assert!(validate_launchd_label_strict(Some("   ")).is_err());
        // Astra H2: Distinguish not-found vs operational launchctl errors.
        assert!(is_launchctl_not_found(Some(113), ""));
        assert!(is_launchctl_not_found(
            Some(1),
            "Could not find service \"gui/501/dev.callyard.daemon\""
        ));
        assert!(!is_launchctl_not_found(Some(1), "Permission denied"));
    }
}
