//! Cross-platform window docking engine, geometry solver, ownership-aware crash recovery,
//! Vorssaint-plus named multi-window layouts, GUI PID resolution & hotkey validation (`ADR-0012`
//! §3/§9, `M4.5b`).
//!
//! All coordinate math uses a single canonical **top-left global desktop space** (matching
//! `CGWindowListCopyWindowInfo` and macOS `AXUIElement`, where `(0, 0)` is top-left of the
//! primary display and `+y` increases downward). `AppKit` bottom-left frames convert via
//! [`ScreenRect::from_appkit`] / [`ScreenRect::to_appkit`] using the **primary** display height.

use std::collections::{HashMap, HashSet};

use callyard_protocol::FocusedWindowHint;
use serde::{Deserialize, Serialize};

/// Minimum allowed docked sidebar width (`SIDEBAR_DESIGN_SPEC.md` §3, `M4.5b-03`).
pub const SIDEBAR_MIN_WIDTH: f64 = 300.0;
/// Maximum allowed docked sidebar width (`M4.5b-03`).
pub const SIDEBAR_MAX_WIDTH: f64 = 560.0;
/// Width of the collapsed non-activating edge sliver (`M4.5b-02`).
pub const SLIVER_WIDTH: f64 = 14.0;
/// Minimum usable width preserved for an attached host window during lockstep resize.
pub const HOST_MIN_WIDTH: f64 = 360.0;
/// Minimum usable height preserved for windows when clamping to `visibleFrame`.
pub const WINDOW_MIN_HEIGHT: f64 = 240.0;
/// Width of the interactive lockstep split-divider seam handle (`M4.5b-03`).
pub const SPLIT_DIVIDER_PX: f32 = 4.0;
/// Terminal character-cell snapping tolerance (px) for initial post-snap reconciliation and
/// pre-readback crash-staged frames (`M4.5b-02`, `Astra H5`).
pub const CELL_SNAP_SIZE_TOLERANCE_PX: f64 = 28.0;
/// Origin matching tolerance (px) for initial post-snap reconciliation & self-event suppression.
pub const CELL_SNAP_ORIGIN_TOLERANCE_PX: f64 = 8.0;
/// Tight origin tolerance (px) for ownership comparison once exact post-snap `last_observed_frame`
/// is recorded (`Astra H5` — prevents overwriting deliberate manual resizes).
pub const OWNERSHIP_OBSERVED_ORIGIN_TOLERANCE_PX: f64 = 4.0;
/// Tight size tolerance (px) for ownership comparison once exact post-snap `last_observed_frame`
/// is recorded (`Astra H5`).
pub const OWNERSHIP_OBSERVED_SIZE_TOLERANCE_PX: f64 = 4.0;
/// Default self-induced AX event suppression duration (ms) after Companion mutates host geometry.
pub const SELF_EVENT_SUPPRESSION_MS: i64 = 400;
/// Maximum number of saved Vorssaint-plus named layouts in `companion.json`.
pub const MAX_SAVED_LAYOUTS: usize = 24;
/// Maximum number of window slots per saved layout.
pub const MAX_SLOTS_PER_LAYOUT: usize = 16;
/// Default global toggle hotkey (`⌃⌥Space`, intentionally avoiding macOS Stickies `⌘⇧Y`).
pub const DEFAULT_GLOBAL_HOTKEY: &str = "ctrl+opt+space";

/// Known terminal host bundle IDs sorted first in the attachable window picker.
pub const KNOWN_TERMINAL_BUNDLE_IDS: &[&str] = &[
    "com.cmuxterm.app",
    "com.superlogical.rex",
    "com.mitchellh.ghostty",
    "com.apple.Terminal",
    "com.github.wez.wezterm",
    "com.googlecode.iterm2",
    "dev.warp.Warp-Stable",
    "io.alacritty",
    "net.kovidgoyal.kitty",
];

/// Non-GUI harness/shell/server process names that must NEVER be targeted as a GUI window PID.
const NON_GUI_PROCESS_NAMES: &[&str] = &[
    "claude", "codex", "agy", "pi", "omp", "opencode", "devin", "tmux", "zsh", "bash", "sh",
    "fish", "nu", "node", "bun", "python", "python3", "ruby", "login", "sshd", "rex", "cmux-tui",
    "acpmux",
];

/// Canonical top-left global desktop rectangle (points).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ScreenRect {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

impl ScreenRect {
    pub const fn new(x: f64, y: f64, width: f64, height: f64) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }

    pub fn is_valid(self) -> bool {
        self.x.is_finite()
            && self.y.is_finite()
            && self.width.is_finite()
            && self.height.is_finite()
            && self.width > 0.0
            && self.height > 0.0
    }

    pub fn right(self) -> f64 {
        self.x + self.width
    }

    pub fn bottom(self) -> f64 {
        self.y + self.height
    }

    pub fn center(self) -> (f64, f64) {
        (self.x + self.width * 0.5, self.y + self.height * 0.5)
    }

    pub fn intersection_area(self, other: Self) -> f64 {
        let x0 = self.x.max(other.x);
        let y0 = self.y.max(other.y);
        let x1 = self.right().min(other.right());
        let y1 = self.bottom().min(other.bottom());
        if x1 > x0 && y1 > y0 {
            (x1 - x0) * (y1 - y0)
        } else {
            0.0
        }
    }

    /// Converts an `AppKit` bottom-left rectangle into canonical top-left CG/AX coordinates
    /// using `primary_display_height` (`NSScreen.screens()[0].frame.size.height`).
    pub fn from_appkit(
        x: f64,
        appkit_y: f64,
        width: f64,
        height: f64,
        primary_display_height: f64,
    ) -> Self {
        Self {
            x,
            y: primary_display_height - (appkit_y + height),
            width,
            height,
        }
    }

    /// Converts canonical top-left CG/AX coordinates into an `AppKit` bottom-left rectangle
    /// `(x, appkit_y, width, height)` using `primary_display_height`.
    pub fn to_appkit(self, primary_display_height: f64) -> (f64, f64, f64, f64) {
        let appkit_y = primary_display_height - (self.y + self.height);
        (self.x, appkit_y, self.width, self.height)
    }

    /// Checks whether `self` matches `other` within origin and size tolerances (accounting for
    /// terminal character-cell snapping).
    pub fn approx_eq(self, other: Self, origin_tol: f64, size_tol: f64) -> bool {
        (self.x - other.x).abs() <= origin_tol
            && (self.y - other.y).abs() <= origin_tol
            && (self.width - other.width).abs() <= size_tol
            && (self.height - other.height).abs() <= size_tol
    }

    /// Clamps `self` cleanly inside `bounds` while keeping `width >= min_w` / `height >= min_h`
    /// where `bounds` permits.
    pub fn clamp_to(self, bounds: Self, min_w: f64, min_h: f64) -> Self {
        if !bounds.is_valid() {
            return self;
        }
        let w = self.width.min(bounds.width).max(min_w.min(bounds.width));
        let h = self.height.min(bounds.height).max(min_h.min(bounds.height));
        let x = self.x.clamp(bounds.x, (bounds.right() - w).max(bounds.x));
        let y = self.y.clamp(bounds.y, (bounds.bottom() - h).max(bounds.y));
        Self::new(x, y, w, h)
    }
}

/// Active physical display geometry in top-left global coordinates.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DisplayInfo {
    pub display_id: u32,
    /// Full display bounds (including menu bar & Dock).
    pub frame: ScreenRect,
    /// Usable work area excluding macOS menu bar & Dock (`NSScreen.visibleFrame`).
    pub visible_frame: ScreenRect,
    pub is_primary: bool,
}

impl DisplayInfo {
    pub fn fallback_primary() -> Self {
        Self {
            display_id: 1,
            frame: ScreenRect::new(0.0, 0.0, 1512.0, 982.0),
            visible_frame: ScreenRect::new(0.0, 38.0, 1512.0, 944.0),
            is_primary: true,
        }
    }
}

/// Resolves which display owns `rect` by largest intersection area, falling back to nearest
/// center or primary display.
pub fn find_display_for_rect(rect: ScreenRect, displays: &[DisplayInfo]) -> Option<&DisplayInfo> {
    if displays.is_empty() {
        return None;
    }
    let best_overlap = displays
        .iter()
        .max_by(|a, b| {
            rect.intersection_area(a.frame)
                .total_cmp(&rect.intersection_area(b.frame))
        })
        .filter(|d| rect.intersection_area(d.frame) > 0.0);
    if best_overlap.is_some() {
        return best_overlap;
    }
    let (cx, cy) = rect.center();
    displays.iter().min_by(|a, b| {
        let (ax, ay) = a.frame.center();
        let (bx, by) = b.frame.center();
        let da = (ax - cx).hypot(ay - cy);
        let db = (bx - cx).hypot(by - cy);
        da.total_cmp(&db)
    })
}

/// Docking placement mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DockMode {
    #[default]
    Floating,
    DockedLeft,
    DockedRight,
}

impl DockMode {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Floating => "Floating",
            Self::DockedLeft => "Docked Left",
            Self::DockedRight => "Docked Right",
        }
    }

    pub const fn is_docked(self) -> bool {
        !matches!(self, Self::Floating)
    }
}

/// macOS Accessibility trust state (`M4.5b-01`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum AccessibilityTrust {
    /// Accessibility API calls are authorized for the running binary.
    Trusted,
    /// Accessibility has not been granted yet (or was revoked by operator).
    #[default]
    Denied,
    /// Companion previously ran trusted under `last_trusted_stamp`, but after a rebuild
    /// (`current_stamp`) macOS TCC no longer recognizes the ad-hoc signature (`M4.5b-01`).
    StaleGrant {
        last_trusted_stamp: String,
        current_stamp: String,
    },
    /// Non-macOS platform where macOS Accessibility is not applicable (`M7a`/`M7c`).
    #[allow(dead_code)]
    UnsupportedPlatform,
}

impl AccessibilityTrust {
    pub const fn is_trusted(&self) -> bool {
        matches!(self, Self::Trusted)
    }

    /// Evaluates current trust state from live `AXIsProcessTrusted()` plus persisted stamp.
    pub fn classify(
        os_trusted: bool,
        last_trusted_stamp: Option<&str>,
        current_stamp: Option<&str>,
    ) -> Self {
        if os_trusted {
            return Self::Trusted;
        }
        if let Some(prev) = last_trusted_stamp.filter(|s| !s.trim().is_empty()) {
            let cur = current_stamp
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("rebuilt");
            if prev != cur {
                return Self::StaleGrant {
                    last_trusted_stamp: prev.to_string(),
                    current_stamp: cur.to_string(),
                };
            }
        }
        Self::Denied
    }

    pub fn guidance_message(&self) -> Option<String> {
        match self {
            Self::Trusted => None,
            Self::Denied => Some(
                "Magnetic docking & window layouts require macOS window-control access. Companion stays cleanly in Floating mode until enabled in System Settings → Privacy & Security → System & App Protection Override (macOS 27.3+) or Accessibility (older macOS)."
                    .to_string(),
            ),
            Self::StaleGrant { .. } => Some(
                "Window-control grant is stale after rebuilding CallyardCompanion.app. Remove and re-add CallyardCompanion in System Settings → Privacy & Security → System & App Protection Override (macOS 27.3+) or Accessibility to restore magnetic docking (staying in Floating mode)."
                    .to_string(),
            ),
            Self::UnsupportedPlatform => Some(
                "Magnetic host docking is available on macOS in M4.5b (Linux/Windows arrive in M7)."
                    .to_string(),
            ),
        }
    }
}

/// Visibility/lifecycle suspension reason when docked to a host window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DockSuspendReason {
    /// Attached host entered macOS Native Full Screen; auto-reattaches on exit.
    HostFullScreen,
    /// Attached host was minimized or moved off-stage (e.g. Stage Manager / Cmd+H).
    HostHiddenOrStageManaged,
}

/// Snapshot of a visible or off-screen OS window eligible for magnetic attachment, recovery, or
/// layout capture.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq)]
pub struct AttachableWindow {
    pub window_id: u32,
    pub pid: u32,
    pub pid_start_time: i64,
    pub bundle_id: String,
    pub app_name: String,
    pub title: String,
    pub frame: ScreenRect,
    pub display_id: u32,
    pub is_terminal_host: bool,
    pub is_fullscreen: bool,
    pub is_minimized: bool,
    /// `true` when the window is currently visible on-screen; `false` when hidden, minimized,
    /// or on another macOS Space (`R2-H3`).
    pub is_onscreen: bool,
}

impl AttachableWindow {
    pub fn display_label(&self) -> String {
        let t = self.title.trim();
        if t.is_empty() || t.eq_ignore_ascii_case(self.app_name.trim()) {
            format!("{} (#{})", self.app_name, self.window_id)
        } else {
            let short: String = t.chars().take(36).collect();
            format!("{} — {short}", self.app_name)
        }
    }

    pub fn is_known_terminal_bundle(bundle_id: &str) -> bool {
        KNOWN_TERMINAL_BUNDLE_IDS
            .iter()
            .any(|b| b.eq_ignore_ascii_case(bundle_id))
    }
}

/// Ownership-aware crash-safe frame recovery record persisted atomically in `companion.json`
/// **before** shrinking an attached host window (`M4.5b-02`, `ADR-0012` §9).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ManagedDockRecord {
    pub app_id: String,
    pub pid: u32,
    pub pid_start_time: i64,
    pub window_id: u32,
    pub display_id: u32,
    pub side: DockMode,
    pub original_frame: ScreenRect,
    pub last_applied_frame: ScreenRect,
    #[serde(default = "default_zero_rect")]
    pub last_observed_frame: ScreenRect,
    pub docking_gen: u64,
    #[serde(default)]
    pub collapsed: bool,
    /// Persisted `true` once the user manually moves/resizes the host outside managed geometry so
    /// even a crash mid-divider-drag NEVER overwrites the user's manual placement (`R3-L2`).
    #[serde(default)]
    pub user_repositioned: bool,
}

const fn default_zero_rect() -> ScreenRect {
    ScreenRect::new(0.0, 0.0, 0.0, 0.0)
}

/// Decision produced by ownership-aware crash recovery on startup or detach (`M4.5b-02`).
#[derive(Debug, Clone, PartialEq)]
pub enum RecoveryDecision {
    /// Target window/process no longer exists; drop record quietly.
    WindowGone,
    /// Target window still matches `(app_id, pid_start_time, window_id, display_id)` AND
    /// managed geometry within cell-snap tolerance; safe to auto-restore `original_frame`.
    AutoRestore {
        window_id: u32,
        pid: u32,
        restore_frame: ScreenRect,
    },
    /// Window still exists, but the user moved/resized it manually, changed displays, or
    /// Accessibility is currently unavailable — NEVER auto-move; offer explicit user recovery.
    ManualRecoveryOnly {
        reason: String,
        record: Box<ManagedDockRecord>,
    },
}

/// Outcome of attempting to restore a managed host window frame on detach or crash recovery
/// (`R2-H2`, `R2-H3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreOutcome {
    /// Host window existed, matched managed ownership (or `force = true`), and AX restored
    /// `original_frame`. Safe to clear persisted `managed_dock`.
    Restored,
    /// Host window still exists, but the user manually moved/resized it (or changed displays) —
    /// intentionally preserved user's placement.
    SkippedUserMoved,
    /// Host window is currently full-screen, minimized, hidden, or on another Space so its
    /// original frame cannot safely be restored right now. Callers MUST preserve `managed_dock`
    /// on disk and surface non-destructive manual recovery (`M1`).
    DeferredNotRestorableNow,
    /// Host window genuinely no longer exists in the all-windows OS window list (or `PID` /
    /// `start_time` no longer matches). Safe to clear persisted `managed_dock`.
    WindowGone,
}

/// Decision for detaching an actively observed docked host window (`M1`, `H1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DetachDecision {
    /// Restore `record.original_frame` via verified AX write.
    RestoreOriginal,
    /// Host is currently full-screen, minimized, hidden, or off-screen — detach Companion cleanly
    /// while preserving `managed_dock` on disk for explicit manual recovery.
    DeferredNotRestorableNow,
    /// User intentionally moved/resized the host on-screen (or restore was not requested) — keep
    /// current placement and clear `managed_dock`.
    SkippedUserMoved,
}

/// Decision for collapsing an actively docked sidebar to its `14px` sliver (`R4-M2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CollapseDecision {
    /// Restore `record.original_frame` via verified AX write before marking collapsed.
    RestoreAndCollapse,
    /// Host was genuinely moved by the user on-screen (or has no valid original frame) — mark
    /// collapsed without moving the host.
    CollapseWithoutRestore,
    /// Host is currently full-screen, minimized, hidden, or on another Space — refuse collapse so
    /// `collapsed = true` is NEVER saved over a still-shrunk host (`R4-M2`).
    RefuseHostUnavailable,
}

/// Pure collapse classification used by the macOS AX worker so collapsing while the host is
/// full-screen or hidden NEVER marks `record.collapsed = true` without restoring the host (`R4-M2`).
#[allow(clippy::too_many_arguments, clippy::fn_params_excessive_bools)]
pub fn classify_collapse_action(
    suspended: Option<DockSuspendReason>,
    is_fullscreen: bool,
    is_minimized: bool,
    is_onscreen: bool,
    live_frame: ScreenRect,
    record: &ManagedDockRecord,
    user_repositioned: bool,
    pending_unverified_resize: bool,
) -> CollapseDecision {
    if suspended.is_some() || is_fullscreen || is_minimized || !is_onscreen {
        return CollapseDecision::RefuseHostUnavailable;
    }
    let still_managed = (!user_repositioned
        && !record.user_repositioned
        && pending_unverified_resize
        && live_frame.is_valid())
        || host_matches_managed_frame(live_frame, record, user_repositioned);
    if still_managed && record.original_frame.is_valid() {
        CollapseDecision::RestoreAndCollapse
    } else {
        CollapseDecision::CollapseWithoutRestore
    }
}

/// Builds the staged `ManagedDockRecord` persisted BEFORE shrinking the host during an expand
/// transition (`H7`, `R4-M1`). Always resets `user_repositioned = false` and `collapsed = false`
/// so a prior pre-expand user move NEVER poisons subsequent side-switches, rollback recovery, or
/// crash recovery on the freshly shrunk host!
pub fn build_expand_staging_record(
    cur_rec: &ManagedDockRecord,
    base_original: ScreenRect,
    plan: &DockedGeometryPlan,
    display_id: u32,
    next_gen: u64,
) -> ManagedDockRecord {
    let mut next_rec = cur_rec.clone();
    next_rec.original_frame = base_original;
    next_rec.display_id = display_id;
    next_rec.collapsed = false;
    next_rec.user_repositioned = false;
    next_rec.last_applied_frame = plan.host_frame;
    next_rec.last_observed_frame = ScreenRect::new(0.0, 0.0, 0.0, 0.0);
    next_rec.docking_gen = next_gen;
    next_rec
}

/// Pure detach classification used by the macOS AX worker when detaching an active observer so
/// full-screen/hidden/minimized windows NEVER have their recovery record deleted as a user move
/// (`R2-M1`), and an active unverified resize retry does not lose `original_frame` (`R2-H1`).
#[allow(clippy::too_many_arguments, clippy::fn_params_excessive_bools)]
pub fn classify_detach_action(
    restore_frame: bool,
    suspended: Option<DockSuspendReason>,
    is_fullscreen: bool,
    is_minimized: bool,
    is_onscreen: bool,
    live_frame: ScreenRect,
    record: &ManagedDockRecord,
    user_repositioned: bool,
    pending_unverified_resize: bool,
) -> DetachDecision {
    // R3-L3: A collapsed dock already restored the host on collapse, so detaching while hidden
    // must NOT emit a false recovery banner!
    if !restore_frame || record.collapsed || !record.original_frame.is_valid() {
        return DetachDecision::SkippedUserMoved;
    }
    if suspended.is_some() || is_fullscreen || is_minimized || !is_onscreen {
        return DetachDecision::DeferredNotRestorableNow;
    }
    if (!user_repositioned
        && !record.user_repositioned
        && pending_unverified_resize
        && live_frame.is_valid())
        || host_matches_managed_frame(live_frame, record, user_repositioned)
    {
        DetachDecision::RestoreOriginal
    } else {
        DetachDecision::SkippedUserMoved
    }
}

/// Decision for retrying detach after an earlier detach timed out and took the active observer
/// (`Claude H1`, `R2-M1`, `R2-L8`).
#[derive(Debug, Clone, PartialEq)]
pub enum DetachRetryDecision {
    WindowGone,
    DeferredNotRestorableNow,
    SkippedUserMoved,
    AutoRestore {
        window_id: u32,
        pid: u32,
        restore_frame: ScreenRect,
    },
}

/// Pure detach-retry classification over the all-windows snapshot so full-screen / minimized /
/// hidden windows preserve their recovery record (`R2-M1`) while genuinely gone windows clear it.
pub fn classify_detach_retry_decision(
    record: &ManagedDockRecord,
    live_windows: &[AttachableWindow],
) -> DetachRetryDecision {
    if record.pid == 0 || record.pid_start_time <= 0 || !record.original_frame.is_valid() {
        return DetachRetryDecision::WindowGone;
    }
    if record.collapsed {
        return DetachRetryDecision::SkippedUserMoved;
    }
    let Some(win) = live_windows.iter().find(|w| {
        w.window_id == record.window_id
            && w.pid == record.pid
            && w.pid_start_time > 0
            && w.app_id_matches(&record.app_id)
            && (w.pid_start_time - record.pid_start_time).abs() <= 2
    }) else {
        return DetachRetryDecision::WindowGone;
    };
    if win.is_fullscreen || win.is_minimized || !win.is_onscreen {
        return DetachRetryDecision::DeferredNotRestorableNow;
    }
    if win.display_id != record.display_id || !host_matches_managed_frame(win.frame, record, false)
    {
        return DetachRetryDecision::SkippedUserMoved;
    }
    DetachRetryDecision::AutoRestore {
        window_id: win.window_id,
        pid: win.pid,
        restore_frame: record.original_frame,
    }
}

/// Reconciles managed dock ownership state after a split-divider AX resize fails (for example,
/// a 250ms AX timeout during which the host may have partially or fully applied the resize,
/// `R2-H1`). Preserves `record.original_frame`, keeps `user_repositioned == false` when it was
/// already `false`, records the live readback (or marks `last_observed_frame` unobserved when
/// unreadable), and returns `(observed_host_frame, aligned_companion_frame, display_id)`.
#[allow(clippy::too_many_arguments)]
pub fn reconcile_failed_split_resize(
    record: &mut ManagedDockRecord,
    current_live_frame: &mut ScreenRect,
    user_repositioned: bool,
    req_target_host_frame: ScreenRect,
    req_side: DockMode,
    req_desired_sidebar_width: f64,
    req_docking_gen: u64,
    live_readback: Option<ScreenRect>,
    displays: &[DisplayInfo],
) -> (ScreenRect, Option<ScreenRect>, Option<u32>) {
    record.last_applied_frame = req_target_host_frame;
    record.docking_gen = req_docking_gen;
    if let Some(live) = live_readback.filter(|r| r.is_valid()) {
        *current_live_frame = live;
        let disp = find_display_for_rect(live, displays)
            .cloned()
            .unwrap_or_else(DisplayInfo::fallback_primary);
        record.display_id = disp.display_id;
        if !user_repositioned {
            record.last_observed_frame = live;
        }
        let aligned =
            align_companion_to_observed_host(live, req_side, req_desired_sidebar_width, &disp);
        (live, Some(aligned), Some(disp.display_id))
    } else {
        let unobserved = ScreenRect::new(0.0, 0.0, 0.0, 0.0);
        if !user_repositioned {
            record.last_observed_frame = unobserved;
        }
        (unobserved, None, None)
    }
}

/// Structured error returned by [`WindowDockingBackend::attach`] so callers know whether the
/// host window was untouched / verified rolled back (safe to clear a newly staged `managed_dock`)
/// versus potentially left shrunk (MUST preserve `managed_dock` & show recovery banner, `R3-B`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachError {
    pub message: String,
    pub host_untouched_or_rolled_back: bool,
}

impl AttachError {
    pub fn clean(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            host_untouched_or_rolled_back: true,
        }
    }

    pub fn unverified(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            host_untouched_or_rolled_back: false,
        }
    }
}

/// Verifies that a post-write AX readback frame actually converged near `target` (allowing for
/// terminal character-cell snapping & menu bar/Dock clamping, while rejecting partial or ignored
/// resizes so failed restores never delete `managed_dock`, `R3-A`).
pub fn verify_frame_applied(observed: ScreenRect, target: ScreenRect) -> bool {
    observed.is_valid() && target.is_valid() && observed.approx_eq(target, 32.0, 48.0)
}

/// Returns `true` iff live window frame `cur` still matches the Companion-managed geometry recorded
/// on `record` AND the user has not manually repositioned the host since Companion last applied a
/// frame (`R2-M1`, `Astra H5`).
///
/// Separates initial cell-snap reconciliation from subsequent ownership checks:
/// - Once an exact post-snap `last_observed_frame` is recorded, compares strictly against
///   `last_observed_frame` within `4px` so deliberate manual resizes (e.g. `20px`) are NEVER
///   silently overwritten.
/// - Only when `last_observed_frame` is unset/invalid (e.g. crash during pre-AX staging or mid-drag
///   before readback completes) falls back to `last_applied_frame` with character-cell snap
///   tolerances (`8px` origin / `28px` size).
pub fn host_matches_managed_frame(
    cur: ScreenRect,
    record: &ManagedDockRecord,
    user_repositioned: bool,
) -> bool {
    if user_repositioned || record.user_repositioned || !cur.is_valid() {
        return false;
    }
    if record.last_observed_frame.is_valid() {
        return cur.approx_eq(
            record.last_observed_frame,
            OWNERSHIP_OBSERVED_ORIGIN_TOLERANCE_PX,
            OWNERSHIP_OBSERVED_SIZE_TOLERANCE_PX,
        );
    }
    record.last_applied_frame.is_valid()
        && cur.approx_eq(
            record.last_applied_frame,
            CELL_SNAP_ORIGIN_TOLERANCE_PX,
            CELL_SNAP_SIZE_TOLERANCE_PX,
        )
}

/// Resolves the `original_frame` baseline when expanding a docked sidebar after an earlier
/// unverified expand failure (`R5-M1`). Reuses `staged.original_frame` ONLY if `fresh_frame`
/// still matches the staged shrunk frame OR matches the staged origin with original size
/// (partial position-before-size write); otherwise the host already rolled back or was moved by
/// the user, so `fresh_frame` is the true baseline.
pub fn resolve_expand_original_frame(
    fresh_frame: ScreenRect,
    unverified_staged: Option<&ManagedDockRecord>,
) -> ScreenRect {
    if let Some(staged) = unverified_staged
        && staged.original_frame.is_valid()
    {
        let matches_shrunk = host_matches_managed_frame(fresh_frame, staged, false);
        let partial_pos_only = ScreenRect::new(
            staged.last_applied_frame.x,
            staged.last_applied_frame.y,
            staged.original_frame.width,
            staged.original_frame.height,
        );
        let matches_partial_pos = fresh_frame.approx_eq(
            partial_pos_only,
            CELL_SNAP_ORIGIN_TOLERANCE_PX,
            CELL_SNAP_SIZE_TOLERANCE_PX,
        );
        if matches_shrunk || matches_partial_pos {
            return staged.original_frame;
        }
    }
    fresh_frame
}

/// Evaluates whether a persisted [`ManagedDockRecord`] is safe to auto-restore or requires
/// explicit user confirmation (`M4.5b-02`, `R2-H3`). `live_windows` MUST include off-screen /
/// minimized / other-Space windows (all-windows CG list) so non-visible windows are NEVER
/// misclassified as `WindowGone`.
pub fn classify_recovery(
    record: &ManagedDockRecord,
    live_windows: &[AttachableWindow],
    trust: &AccessibilityTrust,
) -> RecoveryDecision {
    // Astra B2: Require exact PID equality AND valid non-zero `pid_start_time` on BOTH record and
    // live window so reused window IDs / unknown start times NEVER touch the wrong OS window!
    if record.pid == 0 || record.pid_start_time <= 0 {
        return RecoveryDecision::WindowGone;
    }
    let matching = live_windows.iter().find(|w| {
        w.window_id == record.window_id
            && w.pid == record.pid
            && w.pid_start_time > 0
            && w.app_id_matches(&record.app_id)
            && (w.pid_start_time - record.pid_start_time).abs() <= 2
    });
    let Some(win) = matching else {
        return RecoveryDecision::WindowGone;
    };

    if !record.original_frame.is_valid() || record.collapsed {
        return RecoveryDecision::WindowGone;
    }

    if !trust.is_trusted() {
        return RecoveryDecision::ManualRecoveryOnly {
            reason:
                "Accessibility permission is unavailable to auto-restore previous window geometry."
                    .to_string(),
            record: Box::new(record.clone()),
        };
    }

    if win.is_fullscreen || win.is_minimized || !win.is_onscreen {
        return RecoveryDecision::ManualRecoveryOnly {
            reason: format!(
                "{} is currently full-screen, minimized, hidden, or on another Space; skipping automatic frame restore.",
                win.app_name
            ),
            record: Box::new(record.clone()),
        };
    }

    if win.display_id != record.display_id {
        return RecoveryDecision::ManualRecoveryOnly {
            reason: format!(
                "{} moved to another display since last dock; restore manually if desired.",
                win.app_name
            ),
            record: Box::new(record.clone()),
        };
    }

    if host_matches_managed_frame(win.frame, record, false) {
        RecoveryDecision::AutoRestore {
            window_id: win.window_id,
            pid: win.pid,
            restore_frame: record.original_frame,
        }
    } else {
        RecoveryDecision::ManualRecoveryOnly {
            reason: format!(
                "{} was manually moved or resized since last dock; keeping your current layout.",
                win.app_name
            ),
            record: Box::new(record.clone()),
        }
    }
}

impl AttachableWindow {
    pub fn app_id_matches(&self, app_id: &str) -> bool {
        self.bundle_id.eq_ignore_ascii_case(app_id) || self.app_name.eq_ignore_ascii_case(app_id)
    }
}

/// Output of [`compute_docked_layout`]: synchronized companion + host target frames.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DockedGeometryPlan {
    pub host_frame: ScreenRect,
    pub companion_frame: ScreenRect,
    pub effective_sidebar_width: f64,
    pub host_was_resized: bool,
}

/// Computes synchronized Companion + Host frames for magnetic Left/Right docking, strictly
/// clamped inside `display.visible_frame` (respecting macOS menu bar + Dock) and enforcing
/// `SIDEBAR_MIN_WIDTH..=SIDEBAR_MAX_WIDTH` and `HOST_MIN_WIDTH` (`M4.5b-02`, `M4.5b-03`).
pub fn compute_docked_layout(
    host_frame: ScreenRect,
    side: DockMode,
    desired_sidebar_width: f64,
    display: &DisplayInfo,
) -> DockedGeometryPlan {
    let vis = display.visible_frame;
    let clamped_host = host_frame.clamp_to(vis, HOST_MIN_WIDTH, WINDOW_MIN_HEIGHT);

    if !side.is_docked() {
        let sw = desired_sidebar_width
            .clamp(SIDEBAR_MIN_WIDTH, SIDEBAR_MAX_WIDTH)
            .min(vis.width);
        let comp = ScreenRect::new(
            (vis.right() - sw).max(vis.x),
            clamped_host.y,
            sw,
            clamped_host.height,
        )
        .clamp_to(vis, SIDEBAR_MIN_WIDTH, WINDOW_MIN_HEIGHT);
        return DockedGeometryPlan {
            host_frame: clamped_host,
            companion_frame: comp,
            effective_sidebar_width: comp.width,
            host_was_resized: false,
        };
    }

    let max_sw_for_display = (vis.width - HOST_MIN_WIDTH).max(SIDEBAR_MIN_WIDTH);
    let sw = desired_sidebar_width
        .clamp(SIDEBAR_MIN_WIDTH, SIDEBAR_MAX_WIDTH)
        .min(max_sw_for_display)
        .min(vis.width);

    let (final_host, final_comp) = match side {
        DockMode::DockedLeft => {
            // Try placing sidebar immediately to the left of host without shrinking host first.
            let ideal_comp_x = clamped_host.x - sw;
            if ideal_comp_x >= vis.x {
                let comp = ScreenRect::new(ideal_comp_x, clamped_host.y, sw, clamped_host.height);
                (clamped_host, comp)
            } else {
                // Pin sidebar at visible left edge; shift/shrink host cleanly within visible_frame.
                let comp_x = vis.x;
                let host_x = comp_x + sw;
                let avail_host_w = (vis.right() - host_x).max(0.0);
                let preserved_right = clamped_host.right().min(vis.right());
                let target_host_w = (preserved_right - host_x)
                    .max(HOST_MIN_WIDTH.min(avail_host_w))
                    .min(avail_host_w);
                let host =
                    ScreenRect::new(host_x, clamped_host.y, target_host_w, clamped_host.height);
                let comp = ScreenRect::new(comp_x, host.y, sw, host.height);
                (host, comp)
            }
        }
        DockMode::DockedRight => {
            let ideal_comp_right = clamped_host.right() + sw;
            if ideal_comp_right <= vis.right() {
                let comp = ScreenRect::new(
                    clamped_host.right(),
                    clamped_host.y,
                    sw,
                    clamped_host.height,
                );
                (clamped_host, comp)
            } else {
                let comp_x = (vis.right() - sw).max(vis.x);
                let avail_host_w = (comp_x - vis.x).max(0.0);
                let target_host_w = (comp_x - clamped_host.x)
                    .max(HOST_MIN_WIDTH.min(avail_host_w))
                    .min(avail_host_w);
                let host_x = (comp_x - target_host_w).max(vis.x);
                let host =
                    ScreenRect::new(host_x, clamped_host.y, target_host_w, clamped_host.height);
                let comp = ScreenRect::new(comp_x, host.y, sw, host.height);
                (host, comp)
            }
        }
        DockMode::Floating => unreachable!(),
    };

    let host_was_resized = !final_host.approx_eq(host_frame, 1.0, 1.0);
    DockedGeometryPlan {
        host_frame: final_host,
        companion_frame: final_comp,
        effective_sidebar_width: final_comp.width,
        host_was_resized,
    }
}

/// Re-aligns Companion's frame strictly flush against an `observed_host_frame` read back after
/// macOS AX applied a resize (compensating for terminal character-cell snapping so there is zero
/// gap or overlap between sidebar and host, `M4.5b-02` / `M4.5b-03`).
pub fn align_companion_to_observed_host(
    observed_host: ScreenRect,
    side: DockMode,
    desired_sidebar_width: f64,
    display: &DisplayInfo,
) -> ScreenRect {
    let vis = display.visible_frame;
    let clamped_y = observed_host
        .y
        .clamp(vis.y, (vis.bottom() - WINDOW_MIN_HEIGHT).max(vis.y));
    let clamped_h = observed_host
        .height
        .min(vis.bottom() - clamped_y)
        .max(WINDOW_MIN_HEIGHT.min(vis.height));

    match side {
        DockMode::DockedLeft => {
            let room_left = (observed_host.x - vis.x).max(0.0);
            let width = if room_left >= SIDEBAR_MIN_WIDTH {
                // Prefer exact flush fit up to SIDEBAR_MAX_WIDTH; close small cell-snap gaps cleanly.
                let snapped = desired_sidebar_width.clamp(SIDEBAR_MIN_WIDTH, SIDEBAR_MAX_WIDTH);
                if (room_left - snapped).abs() <= CELL_SNAP_SIZE_TOLERANCE_PX
                    && room_left <= SIDEBAR_MAX_WIDTH
                {
                    room_left
                } else {
                    snapped.min(room_left)
                }
            } else {
                desired_sidebar_width
                    .clamp(SIDEBAR_MIN_WIDTH, SIDEBAR_MAX_WIDTH)
                    .min(vis.width)
            };
            let x = (observed_host.x - width).max(vis.x);
            ScreenRect::new(x, clamped_y, width, clamped_h)
        }
        DockMode::DockedRight => {
            let room_right = (vis.right() - observed_host.right()).max(0.0);
            let width = if room_right >= SIDEBAR_MIN_WIDTH {
                let snapped = desired_sidebar_width.clamp(SIDEBAR_MIN_WIDTH, SIDEBAR_MAX_WIDTH);
                if (room_right - snapped).abs() <= CELL_SNAP_SIZE_TOLERANCE_PX
                    && room_right <= SIDEBAR_MAX_WIDTH
                {
                    room_right
                } else {
                    snapped.min(room_right)
                }
            } else {
                desired_sidebar_width
                    .clamp(SIDEBAR_MIN_WIDTH, SIDEBAR_MAX_WIDTH)
                    .min(vis.width)
            };
            let x = observed_host.right().min((vis.right() - width).max(vis.x));
            ScreenRect::new(x, clamped_y, width, clamped_h)
        }
        DockMode::Floating => ScreenRect::new(
            (vis.right() - desired_sidebar_width).max(vis.x),
            clamped_y,
            desired_sidebar_width.clamp(SIDEBAR_MIN_WIDTH, SIDEBAR_MAX_WIDTH),
            clamped_h,
        ),
    }
}

/// Computes the `~14px` non-activating edge sliver frame hugging the attached host edge
/// (clamped strictly inside `display.visible_frame`, `M4.5b-02`).
pub fn compute_sliver_frame(
    host_frame: Option<ScreenRect>,
    side: DockMode,
    display: &DisplayInfo,
) -> ScreenRect {
    let vis = display.visible_frame;
    match host_frame {
        Some(hf) if hf.is_valid() => {
            let y = hf.y.clamp(vis.y, (vis.bottom() - 120.0).max(vis.y));
            let h = hf
                .height
                .min(vis.bottom() - y)
                .max(120.0_f64.min(vis.height));
            let x = match side {
                DockMode::DockedLeft | DockMode::Floating => {
                    (hf.x - SLIVER_WIDTH).clamp(vis.x, (vis.right() - SLIVER_WIDTH).max(vis.x))
                }
                DockMode::DockedRight => hf
                    .right()
                    .clamp(vis.x, (vis.right() - SLIVER_WIDTH).max(vis.x)),
            };
            ScreenRect::new(x, y, SLIVER_WIDTH, h)
        }
        _ => {
            let h = (vis.height * 0.52).clamp(240.0, vis.height);
            let y = vis.y + ((vis.height - h) * 0.5).max(0.0);
            let x = match side {
                DockMode::DockedRight => (vis.right() - SLIVER_WIDTH).max(vis.x),
                DockMode::DockedLeft | DockMode::Floating => vis.x,
            };
            ScreenRect::new(x, y, SLIVER_WIDTH, h)
        }
    }
}

/// Frozen outer pair boundaries captured at the start of a split-divider drag so character-cell
/// snapping on intermediate frames NEVER causes the opposite edge of the host window to drift
/// inward (`M2`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FrozenDragBounds {
    pub pair_left: f64,
    pub pair_right: f64,
    pub top: f64,
    pub height: f64,
}

impl FrozenDragBounds {
    pub fn from_pair(
        companion: ScreenRect,
        host: ScreenRect,
        side: DockMode,
        display: &DisplayInfo,
    ) -> Self {
        let vis = display.visible_frame;
        let (pair_left, pair_right) = match side {
            DockMode::DockedLeft => (companion.x.max(vis.x), host.right().min(vis.right())),
            DockMode::DockedRight => (host.x.max(vis.x), companion.right().min(vis.right())),
            DockMode::Floating => (companion.x.max(vis.x), companion.right().min(vis.right())),
        };
        let top = host
            .y
            .clamp(vis.y, (vis.bottom() - WINDOW_MIN_HEIGHT).max(vis.y));
        let height = host
            .height
            .min(vis.bottom() - top)
            .max(WINDOW_MIN_HEIGHT.min(vis.height));
        Self {
            pair_left,
            pair_right,
            top,
            height,
        }
    }
}

/// Computes lockstep Companion + Host frames against [`FrozenDragBounds`] so repeated drags
/// preserve the exact outer pair edges without losing a terminal character cell per step (`M2`).
pub fn compute_split_divider_drag_from_frozen(
    frozen: FrozenDragBounds,
    current_host: ScreenRect,
    side: DockMode,
    desired_sidebar_width: f64,
    display: &DisplayInfo,
) -> DockedGeometryPlan {
    let vis = display.visible_frame;
    let total_w = (frozen.pair_right - frozen.pair_left)
        .max(SIDEBAR_MIN_WIDTH + HOST_MIN_WIDTH.min(vis.width));
    let max_sw = (total_w - HOST_MIN_WIDTH)
        .clamp(SIDEBAR_MIN_WIDTH, SIDEBAR_MAX_WIDTH)
        .min(vis.width);
    let clamped_sw = desired_sidebar_width.clamp(SIDEBAR_MIN_WIDTH, max_sw);
    match side {
        DockMode::DockedLeft => {
            let host_x = frozen.pair_left + clamped_sw;
            let host_w = (frozen.pair_right - host_x)
                .max(HOST_MIN_WIDTH.min((vis.right() - host_x).max(0.0)))
                .min((vis.right() - host_x).max(0.0));
            let comp = ScreenRect::new(frozen.pair_left, frozen.top, clamped_sw, frozen.height);
            let host = ScreenRect::new(host_x, frozen.top, host_w, frozen.height);
            DockedGeometryPlan {
                host_frame: host,
                companion_frame: comp,
                effective_sidebar_width: comp.width,
                host_was_resized: !host.approx_eq(current_host, 0.5, 0.5),
            }
        }
        DockMode::DockedRight => {
            let comp_x = (frozen.pair_right - clamped_sw).max(vis.x);
            let host_w = (comp_x - frozen.pair_left)
                .max(HOST_MIN_WIDTH.min((comp_x - vis.x).max(0.0)))
                .min((comp_x - vis.x).max(0.0));
            let host_x = (comp_x - host_w).max(vis.x);
            let comp = ScreenRect::new(comp_x, frozen.top, clamped_sw, frozen.height);
            let host = ScreenRect::new(host_x, frozen.top, host_w, frozen.height);
            DockedGeometryPlan {
                host_frame: host,
                companion_frame: comp,
                effective_sidebar_width: comp.width,
                host_was_resized: !host.approx_eq(current_host, 0.5, 0.5),
            }
        }
        DockMode::Floating => compute_docked_layout(
            current_host,
            DockMode::Floating,
            desired_sidebar_width,
            display,
        ),
    }
}

/// Computes lockstep Companion + Host frames during an interactive `4px` split-divider drag
/// (`M4.5b-03`). Preserves the outer anchor edge of the pair so the divider moves smoothly under
/// the pointer without jittering the opposite side of either window!
#[allow(dead_code)]
pub fn compute_split_divider_drag(
    current_companion: ScreenRect,
    current_host: ScreenRect,
    side: DockMode,
    delta_x: f64,
    display: &DisplayInfo,
) -> DockedGeometryPlan {
    let frozen = FrozenDragBounds::from_pair(current_companion, current_host, side, display);
    let desired_sw = match side {
        DockMode::DockedRight => current_companion.width - delta_x,
        DockMode::DockedLeft | DockMode::Floating => current_companion.width + delta_x,
    };
    compute_split_divider_drag_from_frozen(frozen, current_host, side, desired_sw, display)
}

/// Suppresses self-induced `AXObserver` moved/resized feedback loops after Companion resizes a host
/// window (`M4.5b-02`, `ADR-0012` §9).
#[derive(Debug, Default, Clone)]
pub struct SelfEventSuppressor {
    expected_requested: Option<ScreenRect>,
    expected_observed: Option<ScreenRect>,
    expires_at_ms: i64,
}

impl SelfEventSuppressor {
    pub fn arm(&mut self, requested_frame: ScreenRect, now_ms: i64) {
        self.expected_requested = Some(requested_frame);
        self.expected_observed = None;
        self.expires_at_ms = now_ms.saturating_add(SELF_EVENT_SUPPRESSION_MS);
    }

    pub fn record_post_snap(&mut self, observed_frame: ScreenRect, now_ms: i64) {
        self.expected_observed = Some(observed_frame);
        self.expires_at_ms = now_ms.saturating_add(SELF_EVENT_SUPPRESSION_MS);
    }

    pub fn clear(&mut self) {
        self.expected_requested = None;
        self.expected_observed = None;
        self.expires_at_ms = 0;
    }

    /// Returns `true` when `observed` is almost certainly our own AX echo and MUST NOT trigger
    /// another host resize cycle.
    pub fn should_suppress(&self, observed: ScreenRect, now_ms: i64) -> bool {
        if now_ms > self.expires_at_ms {
            return false;
        }
        let matches_req = self.expected_requested.is_some_and(|exp| {
            observed.approx_eq(
                exp,
                CELL_SNAP_ORIGIN_TOLERANCE_PX,
                CELL_SNAP_SIZE_TOLERANCE_PX,
            )
        });
        let matches_obs = self.expected_observed.is_some_and(|exp| {
            observed.approx_eq(
                exp,
                CELL_SNAP_ORIGIN_TOLERANCE_PX,
                CELL_SNAP_SIZE_TOLERANCE_PX,
            )
        });
        matches_req || matches_obs
    }
}

/// Coalesces high-frequency (120Hz) split-divider resize requests into a single latest-wins slot
/// so the dedicated `CFRunLoop` AX worker never builds up a backlog (`M4.5b-02`, `M4.5b-03`).
#[derive(Debug, Clone, PartialEq)]
pub struct PendingHostResize {
    pub pid: u32,
    pub window_id: u32,
    pub target_host_frame: ScreenRect,
    pub side: DockMode,
    pub desired_sidebar_width: f64,
    pub docking_gen: u64,
}

#[derive(Debug, Default)]
pub struct CoalescedResizeQueue {
    latest: Option<PendingHostResize>,
    coalesced_drops: u64,
}

impl CoalescedResizeQueue {
    pub fn push(&mut self, req: PendingHostResize) {
        if self.latest.replace(req).is_some() {
            self.coalesced_drops = self.coalesced_drops.saturating_add(1);
        }
    }

    pub fn take_latest(&mut self) -> Option<PendingHostResize> {
        self.latest.take()
    }

    #[cfg(test)]
    pub const fn coalesced_drops(&self) -> u64 {
        self.coalesced_drops
    }
}

/// Minimal process-table entry for pure, unit-testable GUI app PID ancestry resolution (`M4.5b-01`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessNode {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
}

/// Minimal running regular GUI application descriptor (`NSRunningApplication` regular policy).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunningGuiApp {
    pub pid: u32,
    pub bundle_id: String,
    pub name: String,
}

fn is_non_gui_process_name(name: &str) -> bool {
    let base = name
        .rsplit('/')
        .next()
        .unwrap_or(name)
        .trim()
        .to_ascii_lowercase();
    NON_GUI_PROCESS_NAMES.iter().any(|n| *n == base)
}

/// Resolves the real macOS GUI application PID for a focused Callyard session (`M4.5b-01` /
/// `M4.5b-04`), walking terminal ancestry and `tmux` client PIDs while NEVER returning a harness
/// or `tmux`-server PID!
pub fn resolve_gui_app_pid(
    hint: &FocusedWindowHint,
    procs: &HashMap<u32, ProcessNode>,
    gui_apps: &[RunningGuiApp],
) -> Option<u32> {
    let gui_by_pid: HashMap<u32, &RunningGuiApp> = gui_apps.iter().map(|a| (a.pid, a)).collect();

    let walk_to_gui = |start_pid: u32| -> Option<u32> {
        let mut cur = start_pid;
        let mut visited = HashSet::new();
        for _ in 0..32 {
            if cur <= 1 || !visited.insert(cur) {
                break;
            }
            if let Some(app) = gui_by_pid.get(&cur)
                && (!app.bundle_id.trim().is_empty() || !is_non_gui_process_name(&app.name))
            {
                return Some(cur);
            }
            let Some(node) = procs.get(&cur) else {
                break;
            };
            cur = node.ppid;
        }
        None
    };

    // 1. `tmux` client PID takes priority (walks client -> enclosing GUI terminal app, NEVER tmux server!).
    if let Some(client_pid) = hint.tmux_client_pid
        && let Some(gui_pid) = walk_to_gui(client_pid)
    {
        return Some(gui_pid);
    }

    // 2. Direct `app_pid` ONLY if it is genuinely a running regular GUI app (e.g. `cmux 2`, `Rex.app`),
    // rejecting background daemons/servers like `tmux` server or headless CLI helpers.
    if let Some(app_pid) = hint.app_pid
        && let Some(app) = gui_by_pid.get(&app_pid)
        && (!app.bundle_id.trim().is_empty() || !is_non_gui_process_name(&app.name))
    {
        return Some(app_pid);
    }

    // 3. Walk `root_pid` ancestry (plain `Terminal.app`, Ghostty, WezTerm, iTerm2, `cmux`, `rex`).
    if let Some(root_pid) = hint.root_pid
        && let Some(gui_pid) = walk_to_gui(root_pid)
    {
        return Some(gui_pid);
    }

    // 4. Fallback: match running GUI app by recorded bundle ID (e.g. `com.apple.Terminal`).
    if let Some(ref bid) = hint.bundle_id
        && let Some(app) = gui_apps
            .iter()
            .find(|a| a.bundle_id.eq_ignore_ascii_case(bid))
    {
        return Some(app.pid);
    }

    None
}

/// Strict, ancestry-verified GUI app PID resolver for automatic first-join pairing and
/// auto-docking (`H1`).
///
/// Unlike [`resolve_gui_app_pid`] (which is only used for operator-initiated `focus`), automatic
/// pairing/docking MUST NOT trust unverified registration metadata (`app_pid` or `bundle_id`
/// fallbacks) to target or resize an unrelated GUI application. Only kernel-verified `root_pid`
/// process ancestry and daemon-verified `tmux_client_pid` ancestry are accepted.
pub fn resolve_verified_gui_app_pid_for_auto_pair(
    hint: &FocusedWindowHint,
    procs: &HashMap<u32, ProcessNode>,
    gui_apps: &[RunningGuiApp],
) -> Option<u32> {
    let gui_by_pid: HashMap<u32, &RunningGuiApp> = gui_apps.iter().map(|a| (a.pid, a)).collect();

    let walk_to_gui = |start_pid: u32| -> Option<u32> {
        let mut cur = start_pid;
        let mut visited = HashSet::new();
        for _ in 0..32 {
            if cur <= 1 || !visited.insert(cur) {
                break;
            }
            if let Some(app) = gui_by_pid.get(&cur)
                && (!app.bundle_id.trim().is_empty() || !is_non_gui_process_name(&app.name))
            {
                return Some(cur);
            }
            let Some(node) = procs.get(&cur) else {
                break;
            };
            cur = node.ppid;
        }
        None
    };

    // 1. Kernel-verified session root PID ancestry (works for cmux, Rex, Terminal, Ghostty, etc.).
    if let Some(root_pid) = hint.root_pid
        && let Some(gui_pid) = walk_to_gui(root_pid)
    {
        return Some(gui_pid);
    }

    // 2. Daemon-verified tmux client PID ancestry (only when `root_pid` is detached under a
    // `tmux` server whose parent is `ppid 1`).
    if let Some(client_pid) = hint.tmux_client_pid
        && let Some(gui_pid) = walk_to_gui(client_pid)
    {
        return Some(gui_pid);
    }

    None
}

/// Vorssaint-plus saved window slot stored normalized `(0.0..=1.0)` against its target display's
/// `visible_frame` (`M4.5b-04`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LayoutWindowSlot {
    pub app_id: String,
    pub app_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title_hint: Option<String>,
    /// When `true`, requires `title_hint` to match strictly with zero fallback (pinned/probe slots,
    /// `R2-M5`). When `false` (default for user-saved layouts whose terminal/browser titles evolve),
    /// prefers title match and falls back only when exactly one unmatched window of that app is open.
    #[serde(default)]
    pub strict_title_match: bool,
    pub display_id: u32,
    pub norm_x: f64,
    pub norm_y: f64,
    pub norm_w: f64,
    pub norm_h: f64,
}

impl LayoutWindowSlot {
    pub fn from_window(win: &AttachableWindow, displays: &[DisplayInfo]) -> Self {
        let disp = displays
            .iter()
            .find(|d| d.display_id == win.display_id)
            .or_else(|| find_display_for_rect(win.frame, displays))
            .cloned()
            .unwrap_or_else(DisplayInfo::fallback_primary);
        let vis = disp.visible_frame;
        let norm_x = ((win.frame.x - vis.x) / vis.width.max(1.0)).clamp(0.0, 1.0);
        let norm_y = ((win.frame.y - vis.y) / vis.height.max(1.0)).clamp(0.0, 1.0);
        let norm_w = (win.frame.width / vis.width.max(1.0)).clamp(0.1, 1.0);
        let norm_h = (win.frame.height / vis.height.max(1.0)).clamp(0.1, 1.0);
        let title_hint = {
            let trimmed = win.title.trim();
            if trimmed.is_empty() || trimmed.eq_ignore_ascii_case(win.app_name.trim()) {
                None
            } else {
                Some(sanitize_layout_text(trimmed, 80))
            }
        };
        Self {
            app_id: sanitize_layout_text(&win.bundle_id, 128),
            app_name: sanitize_layout_text(&win.app_name, 64),
            title_hint,
            strict_title_match: false,
            display_id: disp.display_id,
            norm_x,
            norm_y,
            norm_w,
            norm_h,
        }
    }

    /// Resolves this normalized slot into an absolute frame strictly clamped to its target
    /// display's `visible_frame` (falling back to the primary display if disconnected).
    pub fn resolve_frame(&self, displays: &[DisplayInfo]) -> (u32, ScreenRect) {
        let disp = displays
            .iter()
            .find(|d| d.display_id == self.display_id)
            .or_else(|| displays.iter().find(|d| d.is_primary))
            .or_else(|| displays.first())
            .cloned()
            .unwrap_or_else(DisplayInfo::fallback_primary);
        let vis = disp.visible_frame;
        let nx = if self.norm_x.is_finite() {
            self.norm_x.clamp(0.0, 0.95)
        } else {
            0.0
        };
        let ny = if self.norm_y.is_finite() {
            self.norm_y.clamp(0.0, 0.95)
        } else {
            0.0
        };
        let nw = if self.norm_w.is_finite() {
            self.norm_w.clamp(0.15, 1.0)
        } else {
            0.5
        };
        let nh = if self.norm_h.is_finite() {
            self.norm_h.clamp(0.15, 1.0)
        } else {
            0.8
        };
        let raw = ScreenRect::new(
            vis.x + nx * vis.width,
            vis.y + ny * vis.height,
            nw * vis.width,
            nh * vis.height,
        );
        (
            disp.display_id,
            raw.clamp_to(
                vis,
                HOST_MIN_WIDTH.min(vis.width),
                WINDOW_MIN_HEIGHT.min(vis.height),
            ),
        )
    }
}

/// Vorssaint-plus named multi-window layout persisted in `companion.json` (`M4.5b-04`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SavedLayout {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub slots: Vec<LayoutWindowSlot>,
    #[serde(default)]
    pub companion_side: DockMode,
    #[serde(default = "default_layout_companion_width")]
    pub companion_width: f32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dock_target_app_id: Option<String>,
    /// Index into `slots` identifying the exact docked window when saved (`Astra M1`), preventing
    /// ambiguity when multiple windows of `dock_target_app_id` are open.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dock_target_slot_index: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hotkey: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bound_group_id: Option<String>,
}

const fn default_layout_companion_width() -> f32 {
    380.0
}

/// Strips control/bidi chars and truncates a layout name/hint safely.
pub fn sanitize_layout_text(raw: &str, max_chars: usize) -> String {
    raw.trim()
        .chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(
                    *c,
                    '\u{200B}'..='\u{200F}' | '\u{2028}'..='\u{202E}' | '\u{2060}'..='\u{206F}' | '\u{FEFF}'
                )
        })
        .take(max_chars)
        .collect()
}

/// Planned single window move when applying a [`SavedLayout`].
#[derive(Debug, Clone, PartialEq)]
pub struct PlannedWindowPlacement {
    pub window_id: u32,
    pub pid: u32,
    pub app_name: String,
    pub display_id: u32,
    pub target_frame: ScreenRect,
}

/// Result of planning and applying a [`SavedLayout`] against currently live attachable windows.
#[derive(Debug, Clone, PartialEq)]
pub struct LayoutApplyPlan {
    pub placements: Vec<PlannedWindowPlacement>,
    pub unmatched_slots: Vec<String>,
    pub dock_target_window_id: Option<u32>,
    /// Actual count of windows successfully positioned via OS AX API (`M9`).
    pub placed_count: usize,
}

/// Deterministically matches a [`SavedLayout`]'s slots one-to-one against live open windows,
/// clamping every target frame strictly inside its display's `visible_frame` (`M4.5b-04`).
/// - Two-pass matching (`R3-L6`): Pass 1 matches all exact/substring title matches and
///   title-less slots first so an earlier renamed slot can NEVER steal a later slot's exact match.
/// - Pass 2 runs single-window fallback ONLY for remaining unmatched non-strict titled slots
///   (`strict_title_match == false`) when exactly one unused window of that app remains (`R2-M5`).
/// - `dock_target_window_id` is selected strictly from `placements`, never falling back to an
///   unplaced unrelated window (`R2-M4`).
#[allow(clippy::too_many_lines)]
pub fn plan_layout_apply(
    layout: &SavedLayout,
    live_windows: &[AttachableWindow],
    displays: &[DisplayInfo],
) -> LayoutApplyPlan {
    let slots: Vec<&LayoutWindowSlot> = layout.slots.iter().take(MAX_SLOTS_PER_LAYOUT).collect();
    let mut used_windows = HashSet::new();
    let mut slot_matches: Vec<Option<PlannedWindowPlacement>> = vec![None; slots.len()];

    // Pass 1: Strong matches first (exact/substring title match, or slots with no title_hint).
    for (idx, slot) in slots.iter().enumerate() {
        let req_title = slot
            .title_hint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let mut best: Option<(i32, &AttachableWindow)> = None;
        for win in live_windows {
            if used_windows.contains(&win.window_id)
                || win.is_fullscreen
                || win.is_minimized
                || !win.is_onscreen
            {
                continue;
            }
            if !win.app_id_matches(&slot.app_id) && !win.app_id_matches(&slot.app_name) {
                continue;
            }
            let mut score = 10;
            if let Some(th) = req_title {
                if win.title.eq_ignore_ascii_case(th) {
                    score += 50;
                } else if win
                    .title
                    .to_ascii_lowercase()
                    .contains(&th.to_ascii_lowercase())
                {
                    score += 25;
                } else {
                    continue;
                }
            }
            if win.display_id == slot.display_id {
                score += 5;
            }
            if best.is_none_or(|(bs, _)| score > bs) {
                best = Some((score, win));
            }
        }
        if let Some((_, win)) = best {
            used_windows.insert(win.window_id);
            let (display_id, target_frame) = slot.resolve_frame(displays);
            slot_matches[idx] = Some(PlannedWindowPlacement {
                window_id: win.window_id,
                pid: win.pid,
                app_name: win.app_name.clone(),
                display_id,
                target_frame,
            });
        }
    }

    // Pass 2: Graceful fallback for remaining unmatched non-strict titled slots ONLY when
    // exactly one unused window of that app remains (`R2-M5`, `R3-L6`).
    for (idx, slot) in slots.iter().enumerate() {
        if slot_matches[idx].is_some() || slot.strict_title_match {
            continue;
        }
        let has_hint = slot
            .title_hint
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| !s.is_empty());
        if !has_hint {
            continue;
        }
        let app_candidates: Vec<&AttachableWindow> = live_windows
            .iter()
            .filter(|win| {
                !used_windows.contains(&win.window_id)
                    && !win.is_fullscreen
                    && !win.is_minimized
                    && win.is_onscreen
                    && (win.app_id_matches(&slot.app_id) || win.app_id_matches(&slot.app_name))
            })
            .collect();
        if app_candidates.len() == 1 {
            let win = app_candidates[0];
            used_windows.insert(win.window_id);
            let (display_id, target_frame) = slot.resolve_frame(displays);
            slot_matches[idx] = Some(PlannedWindowPlacement {
                window_id: win.window_id,
                pid: win.pid,
                app_name: win.app_name.clone(),
                display_id,
                target_frame,
            });
        }
    }

    let mut placements = Vec::new();
    let mut unmatched_slots = Vec::new();
    let mut dock_target_from_slot = None;
    for (idx, matched) in slot_matches.into_iter().enumerate() {
        if let Some(p) = matched {
            if layout.dock_target_slot_index == Some(idx) {
                dock_target_from_slot = Some(p.window_id);
            }
            placements.push(p);
        } else {
            unmatched_slots.push(slots[idx].app_name.clone());
        }
    }

    // R2-M4 + Astra M1: Prefer exact saved `dock_target_slot_index`; only fall back to legacy
    // `dock_target_app_id` when no slot index was persisted AND matching placed windows are unique.
    let dock_target_window_id = if layout.dock_target_slot_index.is_some() {
        dock_target_from_slot
    } else {
        layout.dock_target_app_id.as_deref().and_then(|target_app| {
            let matches: Vec<u32> = placements
                .iter()
                .filter(|p| {
                    live_windows
                        .iter()
                        .any(|w| w.window_id == p.window_id && w.app_id_matches(target_app))
                })
                .map(|p| p.window_id)
                .collect();
            (matches.len() == 1).then_some(matches[0])
        })
    };

    LayoutApplyPlan {
        placements,
        unmatched_slots,
        dock_target_window_id,
        placed_count: 0,
    }
}

/// Parsed global hotkey specification (`⌃⌥Space` default, `M4.5b-02` / `M4.5b-04`).
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HotkeySpec {
    pub ctrl: bool,
    pub opt: bool,
    pub cmd: bool,
    pub shift: bool,
    pub key: String,
    pub mac_keycode: u32,
}

impl HotkeySpec {
    /// Parses a normalized hotkey string like `"ctrl+opt+space"`, `"ctrl+opt+1"`, or `"cmd+opt+c"`.
    /// Rejects empty/unmodified keys and macOS system/Stickies conflicts (`cmd+shift+y`, `cmd+q`,
    /// `cmd+tab`, `cmd+space`).
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim().to_ascii_lowercase();
        if trimmed.is_empty() || trimmed == "none" || trimmed == "off" {
            return Err("hotkey disabled".to_string());
        }
        let mut ctrl = false;
        let mut opt = false;
        let mut cmd = false;
        let mut shift = false;
        let mut key: Option<String> = None;

        for tok in trimmed.split('+').map(str::trim).filter(|s| !s.is_empty()) {
            match tok {
                "ctrl" | "control" => ctrl = true,
                "opt" | "option" | "alt" => opt = true,
                "cmd" | "command" | "super" => cmd = true,
                "shift" => shift = true,
                other => {
                    if key.is_some() {
                        return Err(format!("multiple key tokens in hotkey `{raw}`"));
                    }
                    key = Some(other.to_string());
                }
            }
        }

        let Some(k) = key else {
            return Err(format!("missing key in hotkey `{raw}`"));
        };
        if !(ctrl || opt || cmd) {
            return Err(format!(
                "global hotkey `{raw}` requires at least one of ctrl, opt, or cmd"
            ));
        }

        // Guard against well-known macOS conflicts (`M4.5b-02`: explicitly avoid Stickies `⌘⇧Y`!).
        if cmd && shift && !ctrl && !opt && k == "y" {
            return Err("cmd+shift+y conflicts with macOS Stickies; choose another hotkey (e.g. ctrl+opt+space)".to_string());
        }
        if cmd && !ctrl && !opt && !shift && matches!(k.as_str(), "q" | "w" | "tab" | "space") {
            return Err(format!(
                "cmd+{k} conflicts with a reserved macOS system shortcut"
            ));
        }

        let mac_keycode = key_name_to_mac_keycode(&k)
            .ok_or_else(|| format!("unsupported hotkey key `{k}` in `{raw}`"))?;

        Ok(Self {
            ctrl,
            opt,
            cmd,
            shift,
            key: k,
            mac_keycode,
        })
    }

    pub fn canonical_string(&self) -> String {
        let mut parts = Vec::new();
        if self.ctrl {
            parts.push("ctrl");
        }
        if self.opt {
            parts.push("opt");
        }
        if self.shift {
            parts.push("shift");
        }
        if self.cmd {
            parts.push("cmd");
        }
        parts.push(self.key.as_str());
        parts.join("+")
    }

    /// Human-readable macOS shortcut label (e.g. `⌃⌥Space`, `⌃⌥1`).
    pub fn mac_display_label(&self) -> String {
        let mut s = String::new();
        if self.ctrl {
            s.push('⌃');
        }
        if self.opt {
            s.push('⌥');
        }
        if self.shift {
            s.push('⇧');
        }
        if self.cmd {
            s.push('⌘');
        }
        let key_disp = match self.key.as_str() {
            "space" => "Space".to_string(),
            "return" | "enter" => "⏎".to_string(),
            "escape" | "esc" => "⎋".to_string(),
            "backslash" => "\\".to_string(),
            other => other.to_ascii_uppercase(),
        };
        s.push_str(&key_disp);
        s
    }

    /// Carbon modifier flags (`controlKey`, `optionKey`, `shiftKey`, `cmdKey`).
    pub const fn carbon_modifiers(&self) -> u32 {
        let mut mods = 0u32;
        if self.cmd {
            mods |= 1 << 8; // cmdKey = 0x0100
        }
        if self.shift {
            mods |= 1 << 9; // shiftKey = 0x0200
        }
        if self.opt {
            mods |= 1 << 11; // optionKey = 0x0800
        }
        if self.ctrl {
            mods |= 1 << 12; // controlKey = 0x1000
        }
        mods
    }
}

/// Maps ASCII key names to macOS ANSI virtual keycodes (`Events.h` / `HIToolbox`).
pub fn key_name_to_mac_keycode(key: &str) -> Option<u32> {
    Some(match key {
        "a" => 0x00,
        "s" => 0x01,
        "d" => 0x02,
        "f" => 0x03,
        "h" => 0x04,
        "g" => 0x05,
        "z" => 0x06,
        "x" => 0x07,
        "c" => 0x08,
        "v" => 0x09,
        "b" => 0x0B,
        "q" => 0x0C,
        "w" => 0x0D,
        "e" => 0x0E,
        "r" => 0x0F,
        "y" => 0x10,
        "t" => 0x11,
        "1" => 0x12,
        "2" => 0x13,
        "3" => 0x14,
        "4" => 0x15,
        "6" => 0x16,
        "5" => 0x17,
        "9" => 0x19,
        "7" => 0x1A,
        "8" => 0x1C,
        "0" => 0x1D,
        "o" => 0x1F,
        "u" => 0x20,
        "i" => 0x22,
        "p" => 0x23,
        "l" => 0x25,
        "j" => 0x26,
        "k" => 0x28,
        "n" => 0x2D,
        "m" => 0x2E,
        "space" => 0x31,
        "backslash" => 0x2A,
        _ => return None,
    })
}

/// Asynchronous events emitted from the dedicated docking worker back to GPUI (`M4.5b-01`..`04`).
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq)]
pub enum DockEvent {
    TrustUpdated(AccessibilityTrust),
    WindowsRefreshed {
        windows: Vec<AttachableWindow>,
    },
    Attached {
        record: ManagedDockRecord,
        host_label: String,
        companion_frame: ScreenRect,
    },
    ResizeApplied {
        window_id: u32,
        docking_gen: u64,
        target_host_frame: ScreenRect,
        observed_host_frame: ScreenRect,
        companion_frame: ScreenRect,
        display_id: u32,
        user_repositioned: bool,
    },
    ResizeFailed {
        window_id: u32,
        docking_gen: u64,
        target_host_frame: ScreenRect,
        observed_host_frame: ScreenRect,
        companion_frame: Option<ScreenRect>,
        display_id: Option<u32>,
        user_repositioned: bool,
        observer_active: bool,
        reason: String,
    },
    HostGeometryChanged {
        window_id: u32,
        observed_host_frame: ScreenRect,
        companion_frame: ScreenRect,
        sliver_frame: ScreenRect,
        display_id: u32,
        is_managed_echo: bool,
        user_repositioned: bool,
    },
    HostSuspended {
        window_id: u32,
        reason: DockSuspendReason,
    },
    HostResumed {
        window_id: u32,
        observed_host_frame: ScreenRect,
        companion_frame: ScreenRect,
        sliver_frame: ScreenRect,
        display_id: u32,
        user_repositioned: bool,
    },
    HostClosed {
        window_id: u32,
        host_label: String,
    },
    Detached {
        restored_original: bool,
        notice: Option<String>,
    },
    ManualRecoverySuggested {
        reason: String,
        record: ManagedDockRecord,
    },
    LayoutApplied {
        layout_name: String,
        placed: usize,
        total: usize,
        unmatched: Vec<String>,
        bound_group_id: Option<String>,
    },
    WindowRaised {
        pid: u32,
        window_id: Option<u32>,
    },
    Error(String),
}

/// Outcome of attempting to raise a member's resolved GUI OS window (`M4.5b-04`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OsRaiseOutcome {
    /// Raised both the running GUI application and (when trusted) the matching OS window.
    RaisedAppAndWindow { pid: u32, app_name: String },
    /// Activated the enclosing GUI application via `NSRunningApplication` (without AX window raise).
    ActivatedAppOnly { pid: u32, app_name: String },
    /// No matching regular GUI application could be resolved (e.g. detached headless `tmux`).
    NoGuiWindow { reason: String },
}

/// Snapshot of current window docking status shown across Header, Preferences, and OS Menu Bar.
#[derive(Debug, Clone, PartialEq)]
pub struct DockStatus {
    pub mode: DockMode,
    pub attached_window_id: Option<u32>,
    pub attached_pid: Option<u32>,
    pub attached_host_label: Option<String>,
    pub attached_host_frame: Option<ScreenRect>,
    pub companion_frame: Option<ScreenRect>,
    pub display_id: Option<u32>,
    pub collapsed_to_sliver: bool,
    pub suspended: Option<DockSuspendReason>,
    pub supports_magnetic_docking: bool,
    pub trust: AccessibilityTrust,
    pub docking_gen: u64,
}

impl Default for DockStatus {
    fn default() -> Self {
        Self {
            mode: DockMode::Floating,
            attached_window_id: None,
            attached_pid: None,
            attached_host_label: None,
            attached_host_frame: None,
            companion_frame: None,
            display_id: None,
            collapsed_to_sliver: false,
            suspended: None,
            supports_magnetic_docking: false,
            trust: AccessibilityTrust::Denied,
            docking_gen: 0,
        }
    }
}

/// Cross-platform window docking contract (`FloatingNoopBackend` fallback -> `MacOsDockingBackend`
/// in `M4.5b` -> Linux/Windows in `M7a`/`M7c`).
pub trait WindowDockingBackend: Send {
    fn status(&self) -> DockStatus;
    fn accessibility_trust(&self) -> AccessibilityTrust;
    fn refresh_trust(&mut self, last_trusted_stamp: Option<&str>) -> AccessibilityTrust;
    fn update_displays(&mut self, displays: Vec<DisplayInfo>);
    fn enumerate_windows(&mut self) -> Vec<AttachableWindow>;
    fn attach(
        &mut self,
        window_id: u32,
        side: DockMode,
        desired_sidebar_width: f64,
        recovery_hint: Option<&ManagedDockRecord>,
        before_shrink: &mut dyn FnMut(&ManagedDockRecord) -> Result<(), String>,
    ) -> Result<DockedGeometryPlan, AttachError>;
    /// Freezes outer pair edges before a split-divider drag session begins (`M2`).
    fn begin_split_drag(&mut self) {}
    /// Clears frozen outer pair edges when a split-divider drag commits or cancels (`M2`).
    fn end_split_drag(&mut self) {}
    fn request_split_resize(
        &mut self,
        desired_sidebar_width: f64,
    ) -> Result<DockedGeometryPlan, String>;
    fn set_collapsed(
        &mut self,
        collapsed: bool,
        before_shrink: &mut dyn FnMut(&ManagedDockRecord) -> Result<(), String>,
    ) -> Result<ScreenRect, String>;
    fn detach_and_restore(&mut self, restore_frame: bool) -> Result<RestoreOutcome, String>;
    fn restore_managed_record(
        &mut self,
        record: &ManagedDockRecord,
        force: bool,
    ) -> Result<RestoreOutcome, String>;
    fn apply_layout(&mut self, layout: &SavedLayout) -> Result<LayoutApplyPlan, String>;
    fn raise_host_window(&mut self, hint: &FocusedWindowHint) -> OsRaiseOutcome;
    fn drain_events(&mut self) -> Vec<DockEvent>;
    fn open_accessibility_settings(&self) -> Result<(), String>;
}

/// Cross-platform floating fallback backend (non-macOS platforms and Accessibility-denied unit tests).
#[derive(Debug, Default)]
pub struct FloatingNoopBackend {
    status: DockStatus,
    displays: Vec<DisplayInfo>,
}

impl FloatingNoopBackend {
    pub fn new(trust: AccessibilityTrust) -> Self {
        Self {
            status: DockStatus {
                trust,
                supports_magnetic_docking: false,
                ..DockStatus::default()
            },
            displays: vec![DisplayInfo::fallback_primary()],
        }
    }
}

impl WindowDockingBackend for FloatingNoopBackend {
    fn status(&self) -> DockStatus {
        self.status.clone()
    }

    fn accessibility_trust(&self) -> AccessibilityTrust {
        self.status.trust.clone()
    }

    fn refresh_trust(&mut self, _last_trusted_stamp: Option<&str>) -> AccessibilityTrust {
        self.status.trust.clone()
    }

    fn update_displays(&mut self, displays: Vec<DisplayInfo>) {
        if !displays.is_empty() {
            self.displays = displays;
        }
    }

    fn enumerate_windows(&mut self) -> Vec<AttachableWindow> {
        Vec::new()
    }

    fn attach(
        &mut self,
        _window_id: u32,
        _side: DockMode,
        _desired_sidebar_width: f64,
        _recovery_hint: Option<&ManagedDockRecord>,
        _before_shrink: &mut dyn FnMut(&ManagedDockRecord) -> Result<(), String>,
    ) -> Result<DockedGeometryPlan, AttachError> {
        Err(AttachError::clean(
            self.status.trust.guidance_message().unwrap_or_else(|| {
                "Magnetic host docking is unavailable on this backend; staying in Floating mode."
                    .to_string()
            }),
        ))
    }

    fn request_split_resize(
        &mut self,
        _desired_sidebar_width: f64,
    ) -> Result<DockedGeometryPlan, String> {
        Err("Split-divider resize requires an active magnetic dock.".to_string())
    }

    fn set_collapsed(
        &mut self,
        collapsed: bool,
        _before_shrink: &mut dyn FnMut(&ManagedDockRecord) -> Result<(), String>,
    ) -> Result<ScreenRect, String> {
        self.status.collapsed_to_sliver = collapsed;
        let disp = self
            .displays
            .first()
            .cloned()
            .unwrap_or_else(DisplayInfo::fallback_primary);
        Ok(compute_sliver_frame(None, DockMode::Floating, &disp))
    }

    fn detach_and_restore(&mut self, _restore_frame: bool) -> Result<RestoreOutcome, String> {
        self.status.mode = DockMode::Floating;
        self.status.attached_window_id = None;
        self.status.attached_pid = None;
        self.status.attached_host_label = None;
        self.status.attached_host_frame = None;
        self.status.collapsed_to_sliver = false;
        self.status.suspended = None;
        Ok(RestoreOutcome::WindowGone)
    }

    fn restore_managed_record(
        &mut self,
        _record: &ManagedDockRecord,
        _force: bool,
    ) -> Result<RestoreOutcome, String> {
        Ok(RestoreOutcome::WindowGone)
    }

    fn apply_layout(&mut self, _layout: &SavedLayout) -> Result<LayoutApplyPlan, String> {
        Err(self.status.trust.guidance_message().unwrap_or_else(|| {
            "Accessibility permission is required to apply multi-window layouts.".to_string()
        }))
    }

    fn raise_host_window(&mut self, _hint: &FocusedWindowHint) -> OsRaiseOutcome {
        OsRaiseOutcome::NoGuiWindow {
            reason: "OS window raise unavailable on FloatingNoopBackend".to_string(),
        }
    }

    fn drain_events(&mut self) -> Vec<DockEvent> {
        Vec::new()
    }

    fn open_accessibility_settings(&self) -> Result<(), String> {
        Err("Accessibility settings jump is only available on macOS.".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dual_displays() -> Vec<DisplayInfo> {
        vec![
            DisplayInfo {
                display_id: 1,
                frame: ScreenRect::new(0.0, 0.0, 1512.0, 982.0),
                // Menu bar 38px top, Dock 60px bottom
                visible_frame: ScreenRect::new(0.0, 38.0, 1512.0, 884.0),
                is_primary: true,
            },
            DisplayInfo {
                display_id: 2,
                // External 4K scaled monitor positioned to the right, top-aligned
                frame: ScreenRect::new(1512.0, -100.0, 2560.0, 1440.0),
                // Menu bar 25px top, Dock 70px left
                visible_frame: ScreenRect::new(1582.0, -75.0, 2490.0, 1415.0),
                is_primary: false,
            },
        ]
    }

    #[test]
    fn m45b_docking_appkit_coordinate_conversion_multi_display() {
        let primary_h = 982.0;
        // Primary display window at top-left (100, 38, 800, 600)
        let r1 = ScreenRect::new(100.0, 38.0, 800.0, 600.0);
        let (ax, ay, aw, ah) = r1.to_appkit(primary_h);
        assert!((ax - 100.0).abs() < 1e-6);
        assert!((ay - 344.0).abs() < 1e-6);
        assert_eq!(ScreenRect::from_appkit(ax, ay, aw, ah, primary_h), r1);

        // Secondary display positioned ABOVE primary (negative top-left y = -100)
        let r2 = ScreenRect::new(1600.0, -75.0, 1200.0, 900.0);
        let (ax2, ay2, aw2, ah2) = r2.to_appkit(primary_h);
        assert_eq!(ScreenRect::from_appkit(ax2, ay2, aw2, ah2, primary_h), r2);
    }

    #[test]
    fn m45b_docking_visible_frame_clamping_left_and_right() {
        let disps = dual_displays();
        let primary = &disps[0];
        // Full-width host window touching menu bar & Dock: docking left must shrink host,
        // clamp both inside visible_frame, and keep sidebar at requested width.
        let full_host = ScreenRect::new(0.0, 38.0, 1512.0, 884.0);
        let plan_l = compute_docked_layout(full_host, DockMode::DockedLeft, 380.0, primary);
        assert!(plan_l.host_was_resized);
        assert!((plan_l.companion_frame.x - 0.0).abs() < 1e-6);
        assert!((plan_l.companion_frame.width - 380.0).abs() < 1e-6);
        assert!((plan_l.host_frame.x - 380.0).abs() < 1e-6);
        assert!((plan_l.host_frame.right() - 1512.0).abs() < 1e-6);
        assert!(plan_l.companion_frame.y >= primary.visible_frame.y);
        assert!(plan_l.companion_frame.bottom() <= primary.visible_frame.bottom());

        // Docking right mirrors cleanly and never overlaps left Dock on display 2.
        let ext = &disps[1];
        let ext_host = ScreenRect::new(1582.0, -75.0, 2490.0, 1415.0);
        let plan_r = compute_docked_layout(ext_host, DockMode::DockedRight, 420.0, ext);
        assert!(plan_r.host_was_resized);
        assert!((plan_r.companion_frame.right() - ext.visible_frame.right()).abs() < 1e-6);
        assert!((plan_r.host_frame.right() - plan_r.companion_frame.x).abs() < 1e-6);
        assert!(plan_r.host_frame.x >= ext.visible_frame.x);

        // Room available to the left of host: host should NOT be needlessly shrunk!
        let centered_host = ScreenRect::new(500.0, 100.0, 800.0, 650.0);
        let plan_no_shrink =
            compute_docked_layout(centered_host, DockMode::DockedLeft, 360.0, primary);
        assert!(!plan_no_shrink.host_was_resized);
        assert!((plan_no_shrink.companion_frame.x - 140.0).abs() < 1e-6);
        assert!((plan_no_shrink.companion_frame.right() - 500.0).abs() < 1e-6);
    }

    #[test]
    fn m45b_docking_cell_snap_post_readback_alignment_and_split_divider() {
        let disps = dual_displays();
        let primary = &disps[0];
        let host = ScreenRect::new(380.0, 38.0, 1132.0, 884.0);
        // Simulate terminal snapping host 9px narrower / 14px shorter and shifting x by +6px.
        let snapped_host = ScreenRect::new(386.0, 38.0, 1123.0, 870.0);
        let aligned =
            align_companion_to_observed_host(snapped_host, DockMode::DockedLeft, 380.0, primary);
        assert!((aligned.x - 0.0).abs() < 1e-6);
        assert!(
            (aligned.right() - snapped_host.x).abs() < 1e-6,
            "companion must absorb cell-snap delta flush against observed host edge"
        );
        assert!((aligned.height - snapped_host.height).abs() < 1e-6);

        // Interactive 4px split-divider drag enforces 300px..=560px and HOST_MIN_WIDTH.
        let comp = ScreenRect::new(0.0, 38.0, 380.0, 884.0);
        let wider = compute_split_divider_drag(comp, host, DockMode::DockedLeft, 300.0, primary);
        assert!((wider.companion_frame.width - SIDEBAR_MAX_WIDTH).abs() < 1e-6);
        assert!((wider.host_frame.x - SIDEBAR_MAX_WIDTH).abs() < 1e-6);
        assert!((wider.host_frame.right() - 1512.0).abs() < 1e-6);

        let narrower =
            compute_split_divider_drag(comp, host, DockMode::DockedLeft, -200.0, primary);
        assert!((narrower.companion_frame.width - SIDEBAR_MIN_WIDTH).abs() < 1e-6);
        assert!((narrower.host_frame.x - SIDEBAR_MIN_WIDTH).abs() < 1e-6);

        // Right-docked drag: dragging LEFT (-100) widens sidebar and shrinks host!
        let r_host = ScreenRect::new(0.0, 38.0, 1132.0, 884.0);
        let r_comp = ScreenRect::new(1132.0, 38.0, 380.0, 884.0);
        let r_wider =
            compute_split_divider_drag(r_comp, r_host, DockMode::DockedRight, -100.0, primary);
        assert!((r_wider.companion_frame.width - 480.0).abs() < 1e-6);
        assert!((r_wider.host_frame.right() - r_wider.companion_frame.x).abs() < 1e-6);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn m45b_docking_ownership_aware_crash_recovery_guards_user_rearrangements() {
        let record = ManagedDockRecord {
            app_id: "com.cmuxterm.app".to_string(),
            pid: 4242,
            pid_start_time: 1_700_000_100,
            window_id: 901,
            display_id: 1,
            side: DockMode::DockedLeft,
            original_frame: ScreenRect::new(0.0, 38.0, 1512.0, 884.0),
            last_applied_frame: ScreenRect::new(380.0, 38.0, 1132.0, 884.0),
            last_observed_frame: ScreenRect::new(380.0, 38.0, 1126.0, 876.0),
            docking_gen: 7,
            collapsed: false,
            user_repositioned: false,
        };
        let matching_win = AttachableWindow {
            window_id: 901,
            pid: 4242,
            pid_start_time: 1_700_000_100,
            bundle_id: "com.cmuxterm.app".to_string(),
            app_name: "cmux".to_string(),
            title: "callyard".to_string(),
            frame: ScreenRect::new(380.0, 38.0, 1126.0, 876.0),
            display_id: 1,
            is_terminal_host: true,
            is_fullscreen: false,
            is_minimized: false,
            is_onscreen: true,
        };

        // 1. Exact ownership + cell-snapped managed frame -> AutoRestore.
        assert_eq!(
            classify_recovery(
                &record,
                std::slice::from_ref(&matching_win),
                &AccessibilityTrust::Trusted
            ),
            RecoveryDecision::AutoRestore {
                window_id: 901,
                pid: 4242,
                restore_frame: record.original_frame,
            }
        );

        // 2. User manually moved/resized window -> ManualRecoveryOnly (NEVER overwrite!).
        let mut user_moved = matching_win.clone();
        user_moved.frame = ScreenRect::new(200.0, 120.0, 900.0, 600.0);
        assert!(matches!(
            classify_recovery(&record, &[user_moved], &AccessibilityTrust::Trusted),
            RecoveryDecision::ManualRecoveryOnly { .. }
        ));

        // 2b. Astra H5: Deliberate 20px manual resize against a valid post-snap observed frame
        //     MUST trigger ManualRecoveryOnly (NEVER auto-overwrite within cell-snap slack!).
        let mut slight_manual_resize = matching_win.clone();
        slight_manual_resize.frame = ScreenRect::new(380.0, 38.0, 1106.0, 876.0);
        assert!(
            matches!(
                classify_recovery(
                    &record,
                    std::slice::from_ref(&slight_manual_resize),
                    &AccessibilityTrust::Trusted
                ),
                RecoveryDecision::ManualRecoveryOnly { .. }
            ),
            "Astra H5: deliberate 20px manual resize must NOT auto-restore"
        );
        // While a crash-staged pre-readback record (`last_observed_frame` invalid) still accepts
        // the cell-snapped `last_applied_frame`:
        let mut staged_pre_readback = record.clone();
        staged_pre_readback.last_observed_frame = ScreenRect::new(0.0, 0.0, 0.0, 0.0);
        assert!(
            matches!(
                classify_recovery(
                    &staged_pre_readback,
                    std::slice::from_ref(&matching_win),
                    &AccessibilityTrust::Trusted
                ),
                RecoveryDecision::AutoRestore { .. }
            ),
            "staged pre-readback crash record must auto-restore cell-snapped host"
        );

        // 2c. Astra B2: Different PID or invalid zero pid_start_time MUST return WindowGone!
        let mut wrong_pid = matching_win.clone();
        wrong_pid.pid = 9999;
        assert_eq!(
            classify_recovery(&record, &[wrong_pid], &AccessibilityTrust::Trusted),
            RecoveryDecision::WindowGone,
            "Astra B2: recovery must require exact PID equality"
        );
        let mut zero_start = record.clone();
        zero_start.pid_start_time = 0;
        assert_eq!(
            classify_recovery(
                &zero_start,
                std::slice::from_ref(&matching_win),
                &AccessibilityTrust::Trusted
            ),
            RecoveryDecision::WindowGone,
            "Astra B2: recovery must reject zero/invalid pid_start_time"
        );

        // 3. Window moved to another display -> ManualRecoveryOnly.
        let mut moved_display = matching_win.clone();
        moved_display.display_id = 2;
        assert!(matches!(
            classify_recovery(&record, &[moved_display], &AccessibilityTrust::Trusted),
            RecoveryDecision::ManualRecoveryOnly { .. }
        ));

        // 4. Off-screen / other-Space window (`is_onscreen = false`) -> ManualRecoveryOnly,
        //    NEVER misclassified as `WindowGone` (`R2-H3`)!
        let mut offscreen_space = matching_win.clone();
        offscreen_space.is_onscreen = false;
        assert!(matches!(
            classify_recovery(&record, &[offscreen_space], &AccessibilityTrust::Trusted),
            RecoveryDecision::ManualRecoveryOnly { .. }
        ));

        // 5. Live ownership check preserves user manual moves (`R2-M1`):
        assert!(host_matches_managed_frame(
            matching_win.frame,
            &record,
            false
        ));
        assert!(
            !host_matches_managed_frame(matching_win.frame, &record, true),
            "user_repositioned=true must refuse overwriting user's manual placement"
        );
        assert!(
            !host_matches_managed_frame(
                ScreenRect::new(560.0, 120.0, 900.0, 600.0),
                &record,
                false
            ),
            "manually moved frame outside cell-snap tolerance must not be overwritten"
        );

        // 6. PID reused (different pid_start_time) -> WindowGone (never touch wrong process!).
        let mut reused_pid = matching_win.clone();
        reused_pid.pid_start_time = 1_700_050_000;
        assert_eq!(
            classify_recovery(&record, &[reused_pid], &AccessibilityTrust::Trusted),
            RecoveryDecision::WindowGone
        );

        // 7. Accessibility denied -> ManualRecoveryOnly.
        assert!(matches!(
            classify_recovery(&record, &[matching_win], &AccessibilityTrust::Denied),
            RecoveryDecision::ManualRecoveryOnly { .. }
        ));

        // 8. R5-M1: resolve_expand_original_frame guards against blindly reusing a stale
        //    original frame across user moves, rollbacks, partial writes, and still-shrunk retries!
        // Still shrunk -> reuses staged.original_frame.
        assert_eq!(
            resolve_expand_original_frame(record.last_observed_frame, Some(&record)),
            record.original_frame,
            "still-shrunk host must reuse staged original_frame"
        );
        // Partial write (staged origin with original size) -> reuses staged.original_frame.
        let partial_pos = ScreenRect::new(
            record.last_applied_frame.x,
            record.last_applied_frame.y,
            record.original_frame.width,
            record.original_frame.height,
        );
        assert_eq!(
            resolve_expand_original_frame(partial_pos, Some(&record)),
            record.original_frame,
            "partial position-before-size write must reuse staged original_frame"
        );
        // Already rolled back to original_frame -> fresh_frame equals original_frame.
        assert_eq!(
            resolve_expand_original_frame(record.original_frame, Some(&record)),
            record.original_frame
        );
        // User moved host while collapsed -> MUST use fresh_frame, preserving user's placement!
        let user_moved_collapsed = ScreenRect::new(240.0, 120.0, 960.0, 640.0);
        assert_eq!(
            resolve_expand_original_frame(user_moved_collapsed, Some(&record)),
            user_moved_collapsed,
            "user-moved collapsed host must NOT be overwritten with stale original_frame"
        );
    }

    #[test]
    fn m45b_docking_self_event_suppressor_and_coalesced_queue() {
        let mut sup = SelfEventSuppressor::default();
        let req = ScreenRect::new(380.0, 38.0, 1132.0, 884.0);
        sup.arm(req, 1000);
        // Cell-snapped AX echo within 400ms is suppressed.
        assert!(sup.should_suppress(ScreenRect::new(382.0, 38.0, 1120.0, 872.0), 1150));
        // User drag 200px away is NOT suppressed.
        assert!(!sup.should_suppress(ScreenRect::new(580.0, 120.0, 1120.0, 872.0), 1150));
        // After suppression window expires, all notifications pass through.
        assert!(!sup.should_suppress(req, 1500));

        let mut q = CoalescedResizeQueue::default();
        for w in [340.0, 360.0, 410.0, 440.0] {
            q.push(PendingHostResize {
                pid: 100,
                window_id: 20,
                target_host_frame: ScreenRect::new(w, 38.0, 1512.0 - w, 884.0),
                side: DockMode::DockedLeft,
                desired_sidebar_width: w,
                docking_gen: 1,
            });
        }
        assert_eq!(q.coalesced_drops(), 3);
        let latest = q.take_latest().expect("latest");
        assert!((latest.desired_sidebar_width - 440.0).abs() < 1e-6);
        assert!(q.take_latest().is_none());
    }

    #[test]
    fn m45b_docking_gui_pid_resolution_excludes_harnesses_and_tmux_server() {
        let mut procs = HashMap::new();
        // Terminal.app (500) -> login (510) -> zsh (520) -> tmux client (530)
        // tmux server (900) -> zsh (910) -> claude (920)
        for (pid, ppid, name) in [
            (500, 1, "Terminal"),
            (510, 500, "login"),
            (520, 510, "zsh"),
            (530, 520, "tmux"),
            (900, 1, "tmux"),
            (910, 900, "zsh"),
            (920, 910, "claude"),
            (700, 1, "cmux"),
            (710, 700, "zsh"),
            (720, 710, "codex"),
        ] {
            procs.insert(
                pid,
                ProcessNode {
                    pid,
                    ppid,
                    name: name.to_string(),
                },
            );
        }
        let gui_apps = vec![
            RunningGuiApp {
                pid: 500,
                bundle_id: "com.apple.Terminal".to_string(),
                name: "Terminal".to_string(),
            },
            RunningGuiApp {
                pid: 700,
                bundle_id: "com.cmuxterm.app".to_string(),
                name: "cmux".to_string(),
            },
        ];

        // tmux session: app_pid is tmux server (900), root_pid is claude (920), tmux_client_pid is 530.
        // MUST resolve to Terminal.app (500), NEVER 900 (tmux server) or 920 (claude)!
        let tmux_hint = FocusedWindowHint {
            bundle_id: None,
            app_pid: Some(900),
            window_id: Some("@1".to_string()),
            title: None,
            root_pid: Some(920),
            tmux_client_pid: Some(530),
        };
        assert_eq!(
            resolve_gui_app_pid(&tmux_hint, &procs, &gui_apps),
            Some(500)
        );

        // Detached tmux (no client_pid): MUST return None rather than targeting tmux server 900!
        let detached_tmux = FocusedWindowHint {
            tmux_client_pid: None,
            ..tmux_hint
        };
        assert_eq!(resolve_gui_app_pid(&detached_tmux, &procs, &gui_apps), None);

        // Plain codex inside cmux (720 -> 710 -> 700): resolves to cmux (700)!
        let cmux_hint = FocusedWindowHint {
            bundle_id: None,
            app_pid: None,
            window_id: None,
            title: None,
            root_pid: Some(720),
            tmux_client_pid: None,
        };
        assert_eq!(
            resolve_gui_app_pid(&cmux_hint, &procs, &gui_apps),
            Some(700)
        );

        // M4: `tmux` client inside Rex GUI app (`name == "Rex"`, regular GUI app with bundle ID)
        // MUST resolve to Rex's GUI PID (800), NOT be wrongly blocked by CLI `rex` name filter!
        for (pid, ppid, name) in [(800, 1, "Rex"), (810, 800, "zsh"), (820, 810, "tmux")] {
            procs.insert(
                pid,
                ProcessNode {
                    pid,
                    ppid,
                    name: name.to_string(),
                },
            );
        }
        let mut gui_with_rex = gui_apps;
        gui_with_rex.push(RunningGuiApp {
            pid: 800,
            bundle_id: "com.superlogical.rex".to_string(),
            name: "Rex".to_string(),
        });
        let rex_tmux_hint = FocusedWindowHint {
            bundle_id: None,
            app_pid: Some(900),
            window_id: Some("@2".to_string()),
            title: None,
            root_pid: Some(920),
            tmux_client_pid: Some(820),
        };
        assert_eq!(
            resolve_gui_app_pid(&rex_tmux_hint, &procs, &gui_with_rex),
            Some(800),
            "regular Rex GUI app must resolve even though CLI `rex` is in non-GUI list"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn m45b_docking_vorssaint_layouts_clamping_fallback_and_hotkeys() {
        let disps = dual_displays();
        let w1 = AttachableWindow {
            window_id: 101,
            pid: 700,
            pid_start_time: 100,
            bundle_id: "com.cmuxterm.app".to_string(),
            app_name: "cmux".to_string(),
            title: "api-work".to_string(),
            frame: ScreenRect::new(1582.0, -75.0, 1245.0, 1415.0),
            display_id: 2,
            is_terminal_host: true,
            is_fullscreen: false,
            is_minimized: false,
            is_onscreen: true,
        };
        let w2 = AttachableWindow {
            window_id: 102,
            pid: 800,
            pid_start_time: 100,
            bundle_id: "com.superlogical.rex".to_string(),
            app_name: "Rex".to_string(),
            title: "logs".to_string(),
            frame: ScreenRect::new(2827.0, -75.0, 1245.0, 1415.0),
            display_id: 2,
            is_terminal_host: true,
            is_fullscreen: false,
            is_minimized: false,
            is_onscreen: true,
        };

        let layout = SavedLayout {
            id: "dev-pair".to_string(),
            name: "Dev Pair".to_string(),
            slots: vec![
                LayoutWindowSlot::from_window(&w1, &disps),
                LayoutWindowSlot::from_window(&w2, &disps),
            ],
            companion_side: DockMode::DockedLeft,
            companion_width: 380.0,
            dock_target_app_id: Some("com.cmuxterm.app".to_string()),
            dock_target_slot_index: Some(0),
            hotkey: Some("ctrl+opt+1".to_string()),
            bound_group_id: Some("grp-backend".to_string()),
        };

        // Now unplug external monitor (only primary display 1 remains): layout MUST fall back
        // gracefully and clamp strictly inside primary display's visible_frame!
        let primary_only = vec![disps[0].clone()];
        let plan = plan_layout_apply(&layout, &[w1.clone(), w2.clone()], &primary_only);
        assert_eq!(plan.placements.len(), 2);
        assert!(
            plan.unmatched_slots.is_empty(),
            "unexpected unmatched slots: {:?}",
            plan.unmatched_slots
        );
        assert_eq!(plan.dock_target_window_id, Some(101));

        // R2-M5 (strict_title_match = true) + R2-M4 (dock_target_window_id strictly from placements):
        // Strict title match MUST refuse fallback even when only 1 window of that app is open,
        // AND `dock_target_window_id` MUST remain `None` (never shrinking an unplaced window!).
        let strict_titled_layout = SavedLayout {
            id: "specific-term".to_string(),
            name: "Specific".to_string(),
            slots: vec![LayoutWindowSlot {
                app_id: "com.cmuxterm.app".to_string(),
                app_name: "cmux".to_string(),
                title_hint: Some("UNIQUE-TOKEN-ONLY".to_string()),
                strict_title_match: true,
                display_id: 1,
                norm_x: 0.1,
                norm_y: 0.1,
                norm_w: 0.5,
                norm_h: 0.6,
            }],
            companion_side: DockMode::DockedLeft,
            companion_width: 380.0,
            dock_target_app_id: Some("com.cmuxterm.app".to_string()),
            dock_target_slot_index: Some(0),
            hotkey: None,
            bound_group_id: None,
        };
        let miss = plan_layout_apply(
            &strict_titled_layout,
            std::slice::from_ref(&w1),
            &primary_only,
        );
        assert!(
            miss.placements.is_empty(),
            "strict_title_match=true must not fall back to unrelated window"
        );
        assert_eq!(
            miss.dock_target_window_id, None,
            "dock_target_window_id must NOT fall back to an unplaced window (`R2-M4`)"
        );
        assert_eq!(miss.unmatched_slots, vec!["cmux".to_string()]);

        // R2-M5 (strict_title_match = false): saved user layout whose single terminal window
        // changed title MUST still match gracefully, while 2 unmatched windows remain unambiguous!
        let mut renamed_w1 = w1.clone();
        renamed_w1.title = "changed-branch-title".to_string();
        let single_fallback =
            plan_layout_apply(&layout, &[renamed_w1.clone(), w2.clone()], &primary_only);
        assert_eq!(
            single_fallback.placements.len(),
            2,
            "non-strict saved layout should match sole open window of app after title change"
        );
        assert_eq!(single_fallback.dock_target_window_id, Some(101));

        let mut second_cmux = renamed_w1.clone();
        second_cmux.window_id = 109;
        second_cmux.title = "another-unrelated-tab".to_string();
        let ambig_fallback =
            plan_layout_apply(&layout, &[renamed_w1, second_cmux, w2], &primary_only);
        assert_eq!(
            ambig_fallback.placements.len(),
            1,
            "non-strict layout must NOT guess between 2 unmatched windows of same app"
        );
        assert_eq!(
            ambig_fallback.dock_target_window_id, None,
            "ambiguous unmatched cmux slot must not pick arbitrary cmux window for docking"
        );

        // R3-L6: Two-pass slot matching ensures an earlier renamed slot can NEVER steal a later
        // slot's exact title match!
        let mut exact_cmux = w1.clone();
        exact_cmux.window_id = 201;
        exact_cmux.title = "exact-target".to_string();
        let mut renamed_cmux = w1.clone();
        renamed_cmux.window_id = 202;
        renamed_cmux.title = "renamed-other".to_string();
        let two_pass_layout = SavedLayout {
            id: "two-pass".to_string(),
            name: "Two Pass".to_string(),
            slots: vec![
                LayoutWindowSlot {
                    app_id: "com.cmuxterm.app".to_string(),
                    app_name: "cmux".to_string(),
                    title_hint: Some("old-renamed-title".to_string()),
                    strict_title_match: false,
                    display_id: 1,
                    norm_x: 0.0,
                    norm_y: 0.0,
                    norm_w: 0.45,
                    norm_h: 0.9,
                },
                LayoutWindowSlot {
                    app_id: "com.cmuxterm.app".to_string(),
                    app_name: "cmux".to_string(),
                    title_hint: Some("exact-target".to_string()),
                    strict_title_match: false,
                    display_id: 1,
                    norm_x: 0.5,
                    norm_y: 0.0,
                    norm_w: 0.45,
                    norm_h: 0.9,
                },
            ],
            companion_side: DockMode::Floating,
            companion_width: 380.0,
            dock_target_app_id: None,
            dock_target_slot_index: None,
            hotkey: None,
            bound_group_id: None,
        };
        let tp = plan_layout_apply(
            &two_pass_layout,
            &[exact_cmux.clone(), renamed_cmux.clone()],
            &primary_only,
        );
        assert_eq!(tp.placements.len(), 2);
        assert_eq!(
            tp.placements[0].window_id, 202,
            "renamed earlier slot must get remaining window 202"
        );
        assert_eq!(
            tp.placements[1].window_id, 201,
            "later slot must keep its exact title match window 201"
        );

        // Astra M1: When 2 same-app windows are placed, `dock_target_slot_index = Some(1)` MUST
        // dock to the exact 2nd slot window (`201`) instead of defaulting to slot 0 (`202`)!
        let mut docked_second_layout = two_pass_layout;
        docked_second_layout.companion_side = DockMode::DockedLeft;
        docked_second_layout.dock_target_app_id = Some("com.cmuxterm.app".to_string());
        docked_second_layout.dock_target_slot_index = Some(1);
        let tp2 = plan_layout_apply(
            &docked_second_layout,
            &[exact_cmux, renamed_cmux],
            &primary_only,
        );
        assert_eq!(
            tp2.dock_target_window_id,
            Some(201),
            "Astra M1: dock_target_slot_index=Some(1) must re-dock to slot 1's window (201)"
        );

        // R3-A: verify_frame_applied accepts cell-snapped convergence and rejects partial/stuck
        // host frames so failed restores never clear `managed_dock`!
        let restore_target = ScreenRect::new(0.0, 38.0, 1400.0, 820.0);
        assert!(verify_frame_applied(
            ScreenRect::new(0.0, 38.0, 1388.0, 804.0),
            restore_target
        ));
        assert!(
            !verify_frame_applied(ScreenRect::new(380.0, 38.0, 1020.0, 820.0), restore_target),
            "still-shrunk window must NOT pass verify_frame_applied"
        );

        // M2: Frozen outer pair bounds prevent character-cell drift across repeated drag steps!
        let d0 = &disps[0];
        let frozen = FrozenDragBounds::from_pair(
            ScreenRect::new(0.0, 38.0, 380.0, 884.0),
            ScreenRect::new(380.0, 38.0, 1132.0, 884.0),
            DockMode::DockedLeft,
            d0,
        );
        let step1 = compute_split_divider_drag_from_frozen(
            frozen,
            ScreenRect::new(380.0, 38.0, 1124.0, 884.0), // cell-snapped 8px narrower!
            DockMode::DockedLeft,
            420.0,
            d0,
        );
        assert!(
            (step1.host_frame.right() - 1512.0).abs() < 1e-6,
            "frozen outer right edge must stay at 1512.0 despite cell-snapped intermediate host"
        );
        assert!((step1.companion_frame.width - 420.0).abs() < 1e-6);
        for p in &plan.placements {
            assert_eq!(p.display_id, 1);
            assert!(p.target_frame.x >= primary_only[0].visible_frame.x - 1e-6);
            assert!(p.target_frame.y >= primary_only[0].visible_frame.y - 1e-6);
            assert!(p.target_frame.right() <= primary_only[0].visible_frame.right() + 1e-6);
            assert!(p.target_frame.bottom() <= primary_only[0].visible_frame.bottom() + 1e-6);
        }

        // Hotkey validation: default `⌃⌥Space` works; Stickies `⌘⇧Y` and unmodified keys rejected!
        let def = HotkeySpec::parse(DEFAULT_GLOBAL_HOTKEY).expect("default hotkey");
        assert_eq!(def.mac_display_label(), "⌃⌥Space");
        assert!(
            HotkeySpec::parse("cmd+shift+y").is_err(),
            "must reject macOS Stickies conflict"
        );
        assert!(
            HotkeySpec::parse("space").is_err(),
            "must reject unmodified key"
        );
        assert!(
            HotkeySpec::parse("cmd+q").is_err(),
            "must reject reserved Cmd+Q"
        );
    }

    #[test]
    fn m45b_docking_accessibility_stale_grant_and_floating_fallback() {
        assert_eq!(
            AccessibilityTrust::classify(false, Some("build-old"), Some("build-new")),
            AccessibilityTrust::StaleGrant {
                last_trusted_stamp: "build-old".to_string(),
                current_stamp: "build-new".to_string(),
            }
        );
        assert_eq!(
            AccessibilityTrust::classify(false, None, Some("build-new")),
            AccessibilityTrust::Denied
        );
        assert_eq!(
            AccessibilityTrust::classify(true, Some("build-old"), Some("build-new")),
            AccessibilityTrust::Trusted
        );

        let mut fb = FloatingNoopBackend::new(AccessibilityTrust::Denied);
        assert!(
            fb.attach(10, DockMode::DockedLeft, 360.0, None, &mut |_| Ok(()))
                .is_err()
        );
        assert_eq!(fb.status().mode, DockMode::Floating);
        assert!(
            fb.apply_layout(&SavedLayout {
                id: "x".into(),
                name: "X".into(),
                slots: vec![],
                companion_side: DockMode::Floating,
                companion_width: 360.0,
                dock_target_app_id: None,
                dock_target_slot_index: None,
                hotkey: None,
                bound_group_id: None,
            })
            .is_err()
        );
        let sliver = compute_sliver_frame(
            Some(ScreenRect::new(0.0, 38.0, 1512.0, 884.0)),
            DockMode::DockedLeft,
            &DisplayInfo::fallback_primary(),
        );
        assert!((sliver.width - SLIVER_WIDTH).abs() < 1e-6);
        assert!(sliver.x >= DisplayInfo::fallback_primary().visible_frame.x);
    }

    #[test]
    fn m45b_docking_fullscreen_stage_manager_narrow_display_and_sliver_clamping() {
        // 1. Narrow display (800px wide): docking clamps sidebar + host cleanly without overlap
        //    or overflowing visible_frame, preserving HOST_MIN_WIDTH.
        let narrow_disp = DisplayInfo {
            display_id: 9,
            frame: ScreenRect::new(0.0, 0.0, 800.0, 600.0),
            visible_frame: ScreenRect::new(0.0, 28.0, 800.0, 540.0),
            is_primary: true,
        };
        let plan = compute_docked_layout(
            ScreenRect::new(0.0, 28.0, 800.0, 540.0),
            DockMode::DockedLeft,
            540.0,
            &narrow_disp,
        );
        assert!(plan.companion_frame.width <= 800.0 - HOST_MIN_WIDTH + 1e-6);
        assert!(plan.host_frame.width >= HOST_MIN_WIDTH - 1e-6);
        assert!((plan.companion_frame.right() - plan.host_frame.x).abs() < 1e-6);
        assert!(plan.host_frame.right() <= narrow_disp.visible_frame.right() + 1e-6);

        // 2. Full-screen & minimized/Stage-Manager windows MUST NEVER be auto-restored by recovery.
        let rec = ManagedDockRecord {
            app_id: "com.superlogical.rex".to_string(),
            pid: 555,
            pid_start_time: 1000,
            window_id: 77,
            display_id: 9,
            side: DockMode::DockedRight,
            original_frame: ScreenRect::new(0.0, 28.0, 800.0, 540.0),
            last_applied_frame: ScreenRect::new(0.0, 28.0, 440.0, 540.0),
            last_observed_frame: ScreenRect::new(0.0, 28.0, 440.0, 540.0),
            docking_gen: 2,
            collapsed: false,
            user_repositioned: false,
        };
        let fs_win = AttachableWindow {
            window_id: 77,
            pid: 555,
            pid_start_time: 1000,
            bundle_id: "com.superlogical.rex".to_string(),
            app_name: "Rex".to_string(),
            title: "Rex".to_string(),
            frame: narrow_disp.frame,
            display_id: 9,
            is_terminal_host: true,
            is_fullscreen: true,
            is_minimized: false,
            is_onscreen: true,
        };
        assert!(matches!(
            classify_recovery(&rec, &[fs_win], &AccessibilityTrust::Trusted),
            RecoveryDecision::ManualRecoveryOnly { .. }
        ));

        let min_win = AttachableWindow {
            window_id: 77,
            pid: 555,
            pid_start_time: 1000,
            bundle_id: "com.superlogical.rex".to_string(),
            app_name: "Rex".to_string(),
            title: "Rex".to_string(),
            frame: rec.last_observed_frame,
            display_id: 9,
            is_terminal_host: true,
            is_fullscreen: false,
            is_minimized: true,
            is_onscreen: false,
        };
        assert!(matches!(
            classify_recovery(&rec, &[min_win], &AccessibilityTrust::Trusted),
            RecoveryDecision::ManualRecoveryOnly { .. }
        ));

        // 3. Right-edge sliver on edge-to-edge host clamps strictly inside visible_frame.
        let right_sliver = compute_sliver_frame(
            Some(narrow_disp.visible_frame),
            DockMode::DockedRight,
            &narrow_disp,
        );
        assert!((right_sliver.right() - narrow_disp.visible_frame.right()).abs() < 1e-6);
        assert!((right_sliver.width - SLIVER_WIDTH).abs() < 1e-6);
        assert!(right_sliver.y >= narrow_disp.visible_frame.y);
        assert!(right_sliver.bottom() <= narrow_disp.visible_frame.bottom());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn m45b_docking_failed_split_resize_preserves_original_and_allows_detach_restore() {
        let disp = DisplayInfo::fallback_primary();
        let original = ScreenRect::new(40.0, 80.0, 1076.0, 618.0);
        let initial_shrunk = ScreenRect::new(460.0, 80.0, 660.0, 618.0);
        let requested_target = ScreenRect::new(340.0, 80.0, 780.0, 618.0);
        // Host partially applied X shift + partial width before the 250ms AX timeout fired.
        let partial_live = ScreenRect::new(380.0, 80.0, 700.0, 618.0);

        let mut rec = ManagedDockRecord {
            app_id: "com.apple.Terminal".to_string(),
            pid: 4242,
            pid_start_time: 1_700_000_000,
            window_id: 901,
            display_id: disp.display_id,
            side: DockMode::DockedLeft,
            original_frame: original,
            last_applied_frame: initial_shrunk,
            last_observed_frame: initial_shrunk,
            docking_gen: 1,
            collapsed: false,
            user_repositioned: false,
        };
        let mut live_cur = initial_shrunk;

        // 1. Failed resize WITH live readback: adopts partial_live as observed baseline, realigns
        //    Companion flush, preserves original_frame, and allows later Detach to restore!
        let (obs, aligned_comp, did) = reconcile_failed_split_resize(
            &mut rec,
            &mut live_cur,
            false,
            requested_target,
            DockMode::DockedLeft,
            340.0,
            2,
            Some(partial_live),
            std::slice::from_ref(&disp),
        );
        assert_eq!(obs, partial_live);
        assert_eq!(rec.original_frame, original);
        assert_eq!(rec.last_observed_frame, partial_live);
        assert_eq!(live_cur, partial_live);
        assert_eq!(did, Some(disp.display_id));
        let comp = aligned_comp.expect("aligned companion frame computed");
        assert!((comp.right() - partial_live.x).abs() < 1.0);
        assert!(host_matches_managed_frame(partial_live, &rec, false));
        assert_eq!(
            classify_detach_action(
                true,
                None,
                false,
                false,
                true,
                partial_live,
                &rec,
                false,
                false,
            ),
            DetachDecision::RestoreOriginal,
            "R2-H1: detach after a partially applied failed divider resize MUST restore original_frame"
        );

        // 2. Failed resize where live readback ALSO timed out: marks last_observed_frame invalid
        //    and pending_unverified_resize still permits detach to restore original_frame.
        let (obs2, aligned2, did2) = reconcile_failed_split_resize(
            &mut rec,
            &mut live_cur,
            false,
            requested_target,
            DockMode::DockedLeft,
            340.0,
            3,
            None,
            std::slice::from_ref(&disp),
        );
        assert!(!obs2.is_valid());
        assert!(!rec.last_observed_frame.is_valid());
        assert!(aligned2.is_none());
        assert!(did2.is_none());
        assert_eq!(
            classify_detach_action(
                true,
                None,
                false,
                false,
                true,
                partial_live,
                &rec,
                false,
                true,
            ),
            DetachDecision::RestoreOriginal
        );

        // 3. When user ALREADY repositioned the host manually before the failed drag,
        //    reconcile_failed_split_resize MUST NOT overwrite last_observed_frame (L4).
        let mut moved_rec = rec.clone();
        moved_rec.last_observed_frame = initial_shrunk;
        let _ = reconcile_failed_split_resize(
            &mut moved_rec,
            &mut live_cur,
            true,
            requested_target,
            DockMode::DockedLeft,
            340.0,
            4,
            Some(partial_live),
            std::slice::from_ref(&disp),
        );
        assert_eq!(moved_rec.last_observed_frame, initial_shrunk);

        // 4. R3-L2: Persisted `user_repositioned: true` blocks crash auto-restore even if
        //    `last_observed_frame` is invalid (unobserved staging) and live frame matches
        //    `last_applied_frame`!
        let mut persisted_moved = rec;
        persisted_moved.user_repositioned = true;
        persisted_moved.last_observed_frame = ScreenRect::new(0.0, 0.0, 0.0, 0.0);
        assert!(
            !host_matches_managed_frame(
                persisted_moved.last_applied_frame,
                &persisted_moved,
                false
            ),
            "R3-L2: persisted user_repositioned=true must never auto-restore on crash recovery"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn m45b_docking_detach_while_fullscreen_or_hidden_defers_and_preserves_record() {
        let disp = DisplayInfo::fallback_primary();
        let rec = ManagedDockRecord {
            app_id: "com.cmuxterm.app".to_string(),
            pid: 5150,
            pid_start_time: 1_700_000_500,
            window_id: 707,
            display_id: disp.display_id,
            side: DockMode::DockedLeft,
            original_frame: ScreenRect::new(0.0, 38.0, 1400.0, 880.0),
            last_applied_frame: ScreenRect::new(360.0, 38.0, 1040.0, 880.0),
            last_observed_frame: ScreenRect::new(360.0, 38.0, 1040.0, 880.0),
            docking_gen: 2,
            collapsed: false,
            user_repositioned: false,
        };

        // Active observer detach while full-screen or hidden/Stage Managed -> MUST defer (M1).
        assert_eq!(
            classify_detach_action(
                true,
                Some(DockSuspendReason::HostFullScreen),
                true,
                false,
                true,
                disp.frame,
                &rec,
                false,
                false,
            ),
            DetachDecision::DeferredNotRestorableNow
        );
        assert_eq!(
            classify_detach_action(
                true,
                Some(DockSuspendReason::HostHiddenOrStageManaged),
                false,
                true,
                false,
                rec.last_observed_frame,
                &rec,
                false,
                false,
            ),
            DetachDecision::DeferredNotRestorableNow
        );
        // Active observer detach on-screen after genuine manual user move -> SkippedUserMoved.
        assert_eq!(
            classify_detach_action(
                true,
                None,
                false,
                false,
                true,
                ScreenRect::new(500.0, 120.0, 900.0, 700.0),
                &rec,
                true,
                false,
            ),
            DetachDecision::SkippedUserMoved
        );

        // Retry path (`fallback_record`) when host is full-screen / minimized / offscreen -> Deferred.
        let fs_win = AttachableWindow {
            window_id: 707,
            pid: 5150,
            pid_start_time: 1_700_000_500,
            bundle_id: "com.cmuxterm.app".to_string(),
            app_name: "cmux".to_string(),
            title: "cmux".to_string(),
            frame: disp.frame,
            display_id: disp.display_id,
            is_terminal_host: true,
            is_fullscreen: true,
            is_minimized: false,
            is_onscreen: true,
        };
        assert_eq!(
            classify_detach_retry_decision(&rec, &[fs_win]),
            DetachRetryDecision::DeferredNotRestorableNow
        );

        // Retry path when host is back on-screen at managed frame -> AutoRestore.
        let shrunk_win = AttachableWindow {
            window_id: 707,
            pid: 5150,
            pid_start_time: 1_700_000_500,
            bundle_id: "com.cmuxterm.app".to_string(),
            app_name: "cmux".to_string(),
            title: "cmux".to_string(),
            frame: rec.last_observed_frame,
            display_id: disp.display_id,
            is_terminal_host: true,
            is_fullscreen: false,
            is_minimized: false,
            is_onscreen: true,
        };
        assert_eq!(
            classify_detach_retry_decision(&rec, &[shrunk_win]),
            DetachRetryDecision::AutoRestore {
                window_id: 707,
                pid: 5150,
                restore_frame: rec.original_frame,
            }
        );

        // Retry path when host window closed -> WindowGone.
        assert_eq!(
            classify_detach_retry_decision(&rec, &[]),
            DetachRetryDecision::WindowGone
        );

        // R3-L3: A collapsed dock already restored the host on collapse, so detaching while
        // hidden/full-screen MUST return SkippedUserMoved (not a false recovery banner)!
        let mut collapsed_rec = rec.clone();
        collapsed_rec.collapsed = true;
        assert_eq!(
            classify_detach_action(
                true,
                Some(DockSuspendReason::HostHiddenOrStageManaged),
                false,
                true,
                false,
                collapsed_rec.original_frame,
                &collapsed_rec,
                false,
                false,
            ),
            DetachDecision::SkippedUserMoved
        );
        assert_eq!(
            classify_detach_retry_decision(&collapsed_rec, &[]),
            DetachRetryDecision::SkippedUserMoved
        );

        // R4-M2: Collapsing while the host is full-screen / hidden MUST refuse collapse so
        // `rec.collapsed` stays `false`, and a subsequent Detach defers and preserves the record!
        assert_eq!(
            classify_collapse_action(
                Some(DockSuspendReason::HostFullScreen),
                true,
                false,
                true,
                disp.frame,
                &rec,
                false,
                false,
            ),
            CollapseDecision::RefuseHostUnavailable
        );
        assert!(
            !rec.collapsed,
            "R4-M2: refused collapse must leave record.collapsed == false"
        );
        assert_eq!(
            classify_detach_action(
                true,
                Some(DockSuspendReason::HostFullScreen),
                true,
                false,
                true,
                disp.frame,
                &rec,
                false,
                false,
            ),
            DetachDecision::DeferredNotRestorableNow,
            "R4-M2: detach after refused full-screen collapse must defer and preserve recovery record"
        );

        // R4-M1: Moving the host (setting `user_repositioned = true`) then expanding MUST reset
        // `user_repositioned = false` on the staged and finalized expand record so later
        // side-switches, rollback recovery, and crash recovery recognize the freshly shrunk host!
        let mut moved_before_expand = rec;
        moved_before_expand.collapsed = true;
        moved_before_expand.user_repositioned = true;
        let new_orig = ScreenRect::new(80.0, 60.0, 1280.0, 820.0);
        let expand_plan = compute_docked_layout(new_orig, DockMode::DockedLeft, 360.0, &disp);
        let staged_expand = build_expand_staging_record(
            &moved_before_expand,
            new_orig,
            &expand_plan,
            disp.display_id,
            moved_before_expand.docking_gen + 1,
        );
        assert!(
            !staged_expand.user_repositioned,
            "R4-M1: expand staging record must reset user_repositioned = false"
        );
        assert!(!staged_expand.collapsed);
        assert_eq!(staged_expand.original_frame, new_orig);
        assert!(
            host_matches_managed_frame(expand_plan.host_frame, &staged_expand, false),
            "R4-M1: freshly expanded host must match staged record for recovery and side-switching"
        );
    }

    #[test]
    fn resolve_verified_gui_app_pid_rejects_spoofed_app_pid_and_bundle_id() {
        let gui_apps = vec![
            RunningGuiApp {
                pid: 100,
                bundle_id: "com.cmuxterm.app".to_string(),
                name: "cmux".to_string(),
            },
            RunningGuiApp {
                pid: 900,
                bundle_id: "com.apple.Safari".to_string(),
                name: "Safari".to_string(),
            },
        ];
        let mut procs = HashMap::new();
        // Session root_pid 400 -> zsh 300 -> cmux 100.
        procs.insert(
            400,
            ProcessNode {
                pid: 400,
                ppid: 300,
                name: "claude".to_string(),
            },
        );
        procs.insert(
            300,
            ProcessNode {
                pid: 300,
                ppid: 100,
                name: "zsh".to_string(),
            },
        );
        // Detached tmux session root_pid 550 -> tmux server 500 -> ppid 1,
        // while daemon-verified tmux_client_pid 600 -> zsh 300 -> cmux 100.
        procs.insert(
            550,
            ProcessNode {
                pid: 550,
                ppid: 500,
                name: "codex".to_string(),
            },
        );
        procs.insert(
            500,
            ProcessNode {
                pid: 500,
                ppid: 1,
                name: "tmux".to_string(),
            },
        );
        procs.insert(
            600,
            ProcessNode {
                pid: 600,
                ppid: 300,
                name: "tmux".to_string(),
            },
        );

        // H1: Even if `app_pid` / `bundle_id` point at Safari, verified resolution MUST follow
        // kernel `root_pid` ancestry to cmux (100)!
        let spoofed_with_root = FocusedWindowHint {
            bundle_id: Some("com.apple.Safari".to_string()),
            app_pid: Some(900),
            window_id: None,
            title: None,
            root_pid: Some(400),
            tmux_client_pid: None,
        };
        assert_eq!(
            resolve_verified_gui_app_pid_for_auto_pair(&spoofed_with_root, &procs, &gui_apps),
            Some(100)
        );

        // H1: Without verified ancestry (`root_pid` detached, no `tmux_client_pid`), spoofed
        // `app_pid` and `bundle_id` MUST return `None` instead of targeting Safari!
        let spoofed_only = FocusedWindowHint {
            bundle_id: Some("com.apple.Safari".to_string()),
            app_pid: Some(900),
            window_id: None,
            title: None,
            root_pid: Some(550),
            tmux_client_pid: None,
        };
        assert_eq!(
            resolve_verified_gui_app_pid_for_auto_pair(&spoofed_only, &procs, &gui_apps),
            None
        );

        // M8: Detached tmux server with daemon-verified `tmux_client_pid` resolves cleanly to cmux.
        let tmux_verified = FocusedWindowHint {
            bundle_id: None,
            app_pid: Some(500),
            window_id: Some("@4".to_string()),
            title: Some("dev".to_string()),
            root_pid: Some(550),
            tmux_client_pid: Some(600),
        };
        assert_eq!(
            resolve_verified_gui_app_pid_for_auto_pair(&tmux_verified, &procs, &gui_apps),
            Some(100)
        );
    }
}
