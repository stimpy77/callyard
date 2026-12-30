//! Native macOS `WindowDockingBackend` (`M4.5b-01`..`04`, `ADR-0012` §9).
//!
//! Architecture:
//! - Spawns a dedicated `"callyard-ax-dock"` OS thread running its own `CFRunLoopRun()`.
//! - Enforces a strict `250ms` `AXUIElementSetMessagingTimeout` on every app/window `AXUIElement`.
//! - Enumerates visible attachable windows (`cmux 2`, `rex`, Ghostty, `Terminal.app`, `WezTerm`,
//!   plus non-terminal windows) via `CGWindowListCopyWindowInfo` + `sysctl KERN_PROC_PID` +
//!   `NSWorkspace` WITHOUT requiring macOS Screen Recording permission!
//! - Coalesces 120Hz split-divider resize requests via [`CoalescedResizeQueue`] so GPUI's main
//!   thread is NEVER blocked per frame.
//! - Suppresses self-induced `AXObserver` echoes via [`SelfEventSuppressor`] and reads back
//!   post-snap frames to absorb terminal character-cell snapping cleanly.
//! - Handles macOS Native Full Screen, Stage Manager / hidden windows, multi-display moves,
//!   host window close, Accessibility-denied/stale-grant fallback, Vorssaint-plus layouts, and
//!   deep GUI OS-window raise (`NSRunningApplication` + `AXRaise`).

use crate::docking::{
    AccessibilityTrust, FloatingNoopBackend, RunningGuiApp, WindowDockingBackend,
};

/// Resolves the live enclosing regular macOS GUI application (e.g. `cmux`, `Rex`, `Terminal`,
/// `iTerm2`, `Ghostty`) for a session's [`callyard_protocol::FocusedWindowHint`] using `NSWorkspace`
/// + `sysctl` ancestry (zero Accessibility or Screen Recording permissions required).
pub fn resolve_running_gui_app_for_hint(
    hint: &callyard_protocol::FocusedWindowHint,
) -> Option<RunningGuiApp> {
    #[cfg(target_os = "macos")]
    {
        macos::resolve_running_gui_app_for_hint_impl(hint)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = hint;
        None
    }
}

/// Creates the platform's [`WindowDockingBackend`].
///
/// On macOS, returns the live [`MacOsDockingBackend`] (except under `#[cfg(test)]` where
/// `CALLYARD_TEST_MACOS_DOCKING=1` is not set, or when `CALLYARD_FORCE_FLOATING_DOCK=1`, keeping
/// headless GPUI unit tests fast and isolated).
pub fn create_platform_docking_backend(
    last_trusted_stamp: Option<&str>,
) -> Box<dyn WindowDockingBackend> {
    #[cfg(target_os = "macos")]
    {
        let force_floating = std::env::var("CALLYARD_FORCE_FLOATING_DOCK")
            .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
        if !force_floating && !cfg!(test) {
            return Box::new(macos::MacOsDockingBackend::new(last_trusted_stamp));
        }
        let stamp = crate::panel_macos::current_binary_stamp();
        let trust = AccessibilityTrust::classify(false, last_trusted_stamp, stamp.as_deref());
        Box::new(FloatingNoopBackend::new(trust))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = last_trusted_stamp;
        Box::new(FloatingNoopBackend::new(
            AccessibilityTrust::UnsupportedPlatform,
        ))
    }
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
mod macos {
    use std::cell::RefCell;
    use std::collections::{HashMap, HashSet};
    use std::ffi::{CStr, c_void};
    use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
    use std::sync::mpsc::{self, Receiver, Sender, SyncSender};
    use std::sync::{Arc, Mutex};
    use std::thread::{self, JoinHandle};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    use callyard_protocol::FocusedWindowHint;

    use crate::docking::{
        AccessibilityTrust, AttachError, AttachableWindow, CoalescedResizeQueue, CollapseDecision,
        DetachDecision, DetachRetryDecision, DisplayInfo, DockEvent, DockMode, DockStatus,
        DockSuspendReason, DockedGeometryPlan, FrozenDragBounds, LayoutApplyPlan,
        ManagedDockRecord, OsRaiseOutcome, PendingHostResize, ProcessNode, RecoveryDecision,
        RestoreOutcome, RunningGuiApp, SavedLayout, ScreenRect, SelfEventSuppressor,
        WindowDockingBackend, align_companion_to_observed_host, build_expand_staging_record,
        classify_collapse_action, classify_detach_action, classify_detach_retry_decision,
        classify_recovery, compute_docked_layout, compute_sliver_frame,
        compute_sliver_frame as sliver_rect, compute_split_divider_drag_from_frozen,
        find_display_for_rect, host_matches_managed_frame, plan_layout_apply,
        reconcile_failed_split_resize, resolve_expand_original_frame, resolve_gui_app_pid,
        verify_frame_applied,
    };
    use crate::panel_macos::{
        activate_gui_app, current_binary_stamp, open_accessibility_settings_pane,
        running_gui_apps_snapshot,
    };

    const AX_TIMEOUT_SECS: f32 = 0.25; // 250ms (within 150-300ms spec budget)
    const WORKER_REPLY_TIMEOUT: Duration = Duration::from_millis(1200);
    const ENUMERATE_AX_BUDGET: Duration = Duration::from_millis(800);
    const SHUTDOWN_JOIN_TIMEOUT: Duration = Duration::from_millis(600);
    const WATCHDOG_INTERVAL_SECS: f64 = 0.50;

    type CFTypeRef = *const c_void;
    type CFStringRef = *const c_void;
    type CFArrayRef = *const c_void;
    type CFDictionaryRef = *const c_void;
    type CFNumberRef = *const c_void;
    type CFBooleanRef = *const c_void;
    type CFRunLoopRef = *mut c_void;
    type CFRunLoopSourceRef = *mut c_void;
    type CFRunLoopTimerRef = *mut c_void;
    type AXUIElementRef = *mut c_void;
    type AXObserverRef = *mut c_void;
    type AXValueRef = *mut c_void;
    type AXError = i32;

    const K_AX_ERROR_SUCCESS: AXError = 0;
    const K_AX_ERROR_INVALID_UI_ELEMENT: AXError = -25202;
    const K_AX_ERROR_ATTRIBUTE_UNSUPPORTED: AXError = -25205;
    const K_AX_ERROR_API_DISABLED: AXError = -25211;
    const K_AX_VALUE_CGPOINT: u32 = 1;
    const K_AX_VALUE_CGSIZE: u32 = 2;
    const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
    const K_CF_NUMBER_SINT32_TYPE: isize = 3;
    const K_CF_NUMBER_SINT64_TYPE: isize = 4;
    const K_CG_WINDOW_LIST_OPTION_ON_SCREEN_ONLY: u32 = 1 << 0;
    const K_CG_WINDOW_LIST_EXCLUDE_DESKTOP_ELEMENTS: u32 = 1 << 4;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct CGPoint {
        x: f64,
        y: f64,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct CGSize {
        width: f64,
        height: f64,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct CGRect {
        origin: CGPoint,
        size: CGSize,
    }

    #[repr(C)]
    struct CFRunLoopSourceContext {
        version: isize,
        info: *mut c_void,
        retain: Option<extern "C" fn(*const c_void) -> *const c_void>,
        release: Option<extern "C" fn(*const c_void)>,
        copy_description: Option<extern "C" fn(*const c_void) -> CFTypeRef>,
        equal: Option<extern "C" fn(*const c_void, *const c_void) -> u8>,
        hash: Option<extern "C" fn(*const c_void) -> usize>,
        schedule: Option<extern "C" fn(*mut c_void, CFRunLoopRef, CFStringRef)>,
        cancel: Option<extern "C" fn(*mut c_void, CFRunLoopRef, CFStringRef)>,
        perform: Option<extern "C" fn(*mut c_void)>,
    }

    #[repr(C)]
    struct CFRunLoopTimerContext {
        version: isize,
        info: *mut c_void,
        retain: Option<extern "C" fn(*const c_void) -> *const c_void>,
        release: Option<extern "C" fn(*const c_void)>,
        copy_description: Option<extern "C" fn(*const c_void) -> CFTypeRef>,
    }

    type AXObserverCallback =
        extern "C" fn(AXObserverRef, AXUIElementRef, CFStringRef, *mut c_void);
    type CFRunLoopTimerCallBack = extern "C" fn(CFRunLoopTimerRef, *mut c_void);

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        static kCFRunLoopDefaultMode: CFStringRef;
        static kCFBooleanTrue: CFBooleanRef;
        fn CFRelease(cf: CFTypeRef);
        fn CFRetain(cf: CFTypeRef) -> CFTypeRef;
        fn CFGetTypeID(cf: CFTypeRef) -> usize;
        fn CFArrayGetTypeID() -> usize;
        fn CFStringGetTypeID() -> usize;
        fn CFBooleanGetTypeID() -> usize;
        fn CFBooleanGetValue(boolean: CFBooleanRef) -> u8;
        fn CFStringCreateWithBytes(
            alloc: CFTypeRef,
            bytes: *const u8,
            num_bytes: isize,
            encoding: u32,
            is_external_representation: u8,
        ) -> CFStringRef;
        fn CFStringGetLength(the_string: CFStringRef) -> isize;
        fn CFStringGetMaximumSizeForEncoding(length: isize, encoding: u32) -> isize;
        fn CFStringGetCString(
            the_string: CFStringRef,
            buffer: *mut i8,
            buffer_size: isize,
            encoding: u32,
        ) -> u8;
        fn CFArrayGetCount(the_array: CFArrayRef) -> isize;
        fn CFArrayGetValueAtIndex(the_array: CFArrayRef, idx: isize) -> CFTypeRef;
        fn CFDictionaryGetValue(the_dict: CFDictionaryRef, key: CFTypeRef) -> CFTypeRef;
        fn CFNumberGetValue(number: CFNumberRef, the_type: isize, value_ptr: *mut c_void) -> u8;
        fn CFRunLoopGetCurrent() -> CFRunLoopRef;
        fn CFRunLoopRun();
        fn CFRunLoopStop(rl: CFRunLoopRef);
        fn CFRunLoopWakeUp(rl: CFRunLoopRef);
        fn CFRunLoopSourceCreate(
            allocator: CFTypeRef,
            order: isize,
            context: *mut CFRunLoopSourceContext,
        ) -> CFRunLoopSourceRef;
        fn CFRunLoopSourceSignal(source: CFRunLoopSourceRef);
        fn CFRunLoopSourceInvalidate(source: CFRunLoopSourceRef);
        fn CFRunLoopAddSource(rl: CFRunLoopRef, source: CFRunLoopSourceRef, mode: CFStringRef);
        fn CFRunLoopRemoveSource(rl: CFRunLoopRef, source: CFRunLoopSourceRef, mode: CFStringRef);
        fn CFAbsoluteTimeGetCurrent() -> f64;
        fn CFRunLoopTimerCreate(
            allocator: CFTypeRef,
            fire_date: f64,
            interval: f64,
            flags: usize,
            order: isize,
            callout: CFRunLoopTimerCallBack,
            context: *mut CFRunLoopTimerContext,
        ) -> CFRunLoopTimerRef;
        fn CFRunLoopAddTimer(rl: CFRunLoopRef, timer: CFRunLoopTimerRef, mode: CFStringRef);
        fn CFRunLoopRemoveTimer(rl: CFRunLoopRef, timer: CFRunLoopTimerRef, mode: CFStringRef);
        fn CFRunLoopTimerInvalidate(timer: CFRunLoopTimerRef);
    }

    #[link(name = "CoreGraphics", kind = "framework")]
    unsafe extern "C" {
        fn CGWindowListCopyWindowInfo(option: u32, relative_to_window: u32) -> CFArrayRef;
        fn CGRectMakeWithDictionaryRepresentation(dict: CFDictionaryRef, rect: *mut CGRect) -> u8;
    }

    #[link(name = "ApplicationServices", kind = "framework")]
    unsafe extern "C" {
        fn AXIsProcessTrusted() -> u8;
        fn AXUIElementCreateApplication(pid: i32) -> AXUIElementRef;
        fn AXUIElementSetMessagingTimeout(
            element: AXUIElementRef,
            timeout_in_seconds: f32,
        ) -> AXError;
        fn AXUIElementCopyAttributeValue(
            element: AXUIElementRef,
            attribute: CFStringRef,
            value: *mut CFTypeRef,
        ) -> AXError;
        fn AXUIElementSetAttributeValue(
            element: AXUIElementRef,
            attribute: CFStringRef,
            value: CFTypeRef,
        ) -> AXError;
        fn AXUIElementPerformAction(element: AXUIElementRef, action: CFStringRef) -> AXError;
        fn AXValueCreate(the_type: u32, value_ptr: *const c_void) -> AXValueRef;
        fn AXValueGetType(value: AXValueRef) -> u32;
        fn AXValueGetValue(value: AXValueRef, the_type: u32, value_ptr: *mut c_void) -> u8;
        fn AXObserverCreate(
            application: i32,
            callback: AXObserverCallback,
            out_observer: *mut AXObserverRef,
        ) -> AXError;
        fn AXObserverAddNotification(
            observer: AXObserverRef,
            element: AXUIElementRef,
            notification: CFStringRef,
            refcon: *mut c_void,
        ) -> AXError;
        fn AXObserverRemoveNotification(
            observer: AXObserverRef,
            element: AXUIElementRef,
            notification: CFStringRef,
        ) -> AXError;
        fn AXObserverGetRunLoopSource(observer: AXObserverRef) -> CFRunLoopSourceRef;
    }

    /// Dynamically resolves Apple's private `_AXUIElementGetWindow` via `dlsym` (`L4`) so a future
    /// macOS release removing the symbol never crashes dyld at launch.
    fn ax_get_window_id(element: AXUIElementRef) -> Result<u32, AXError> {
        type FnType = unsafe extern "C" fn(AXUIElementRef, *mut u32) -> AXError;
        static SYM: std::sync::OnceLock<Option<FnType>> = std::sync::OnceLock::new();
        let func = *SYM.get_or_init(|| {
            let ptr = unsafe { libc::dlsym(libc::RTLD_DEFAULT, c"_AXUIElementGetWindow".as_ptr()) };
            if ptr.is_null() {
                None
            } else {
                Some(unsafe { std::mem::transmute::<*mut c_void, FnType>(ptr) })
            }
        });
        let Some(f) = func else {
            return Err(K_AX_ERROR_ATTRIBUTE_UNSUPPORTED);
        };
        let mut wid = 0u32;
        let rc = unsafe { f(element, &raw mut wid) };
        if rc == K_AX_ERROR_SUCCESS {
            Ok(wid)
        } else {
            Err(rc)
        }
    }

    fn cf_is_array(cf: CFTypeRef) -> bool {
        !cf.is_null() && unsafe { CFGetTypeID(cf) == CFArrayGetTypeID() }
    }

    /// RAII wrapper ensuring every owned CoreFoundation object is released cleanly on drop.
    struct CfOwned {
        ptr: CFTypeRef,
    }

    impl CfOwned {
        fn from_raw(ptr: CFTypeRef) -> Option<Self> {
            if ptr.is_null() {
                None
            } else {
                Some(Self { ptr })
            }
        }

        fn as_ptr(&self) -> CFTypeRef {
            self.ptr
        }
    }

    impl Drop for CfOwned {
        fn drop(&mut self) {
            if !self.ptr.is_null() {
                unsafe {
                    CFRelease(self.ptr);
                }
            }
        }
    }

    fn cf_str(s: &str) -> Option<CfOwned> {
        let len = isize::try_from(s.len()).ok()?;
        let raw = unsafe {
            CFStringCreateWithBytes(
                std::ptr::null(),
                s.as_ptr(),
                len,
                K_CF_STRING_ENCODING_UTF8,
                0,
            )
        };
        CfOwned::from_raw(raw)
    }

    fn cf_string_to_rust(cf: CFTypeRef) -> Option<String> {
        if cf.is_null() {
            return None;
        }
        unsafe {
            if CFGetTypeID(cf) != CFStringGetTypeID() {
                return None;
            }
            let len = CFStringGetLength(cf);
            let max_size = CFStringGetMaximumSizeForEncoding(len, K_CF_STRING_ENCODING_UTF8) + 1;
            let buf_len = usize::try_from(max_size.max(16)).ok()?;
            let mut buf = vec![0i8; buf_len];
            if CFStringGetCString(
                cf,
                buf.as_mut_ptr(),
                isize::try_from(buf_len).ok()?,
                K_CF_STRING_ENCODING_UTF8,
            ) != 0
            {
                let cstr = CStr::from_ptr(buf.as_ptr());
                return Some(cstr.to_string_lossy().into_owned());
            }
        }
        None
    }

    fn cf_dict_i32(dict: CFDictionaryRef, key: &str) -> Option<i32> {
        let k = cf_str(key)?;
        let val = unsafe { CFDictionaryGetValue(dict, k.as_ptr()) };
        if val.is_null() {
            return None;
        }
        let mut out = 0i32;
        let ok = unsafe {
            CFNumberGetValue(
                val,
                K_CF_NUMBER_SINT32_TYPE,
                (&raw mut out).cast::<c_void>(),
            )
        };
        (ok != 0).then_some(out)
    }

    fn cf_dict_u32(dict: CFDictionaryRef, key: &str) -> Option<u32> {
        let k = cf_str(key)?;
        let val = unsafe { CFDictionaryGetValue(dict, k.as_ptr()) };
        if val.is_null() {
            return None;
        }
        let mut out = 0i64;
        let ok = unsafe {
            CFNumberGetValue(
                val,
                K_CF_NUMBER_SINT64_TYPE,
                (&raw mut out).cast::<c_void>(),
            )
        };
        if ok != 0 {
            u32::try_from(out).ok()
        } else {
            None
        }
    }

    fn cf_dict_string(dict: CFDictionaryRef, key: &str) -> Option<String> {
        let k = cf_str(key)?;
        let val = unsafe { CFDictionaryGetValue(dict, k.as_ptr()) };
        cf_string_to_rust(val)
    }

    fn cf_dict_rect(dict: CFDictionaryRef, key: &str) -> Option<ScreenRect> {
        let k = cf_str(key)?;
        let val = unsafe { CFDictionaryGetValue(dict, k.as_ptr()) };
        if val.is_null() {
            return None;
        }
        let mut rect = CGRect::default();
        let ok = unsafe { CGRectMakeWithDictionaryRepresentation(val, &raw mut rect) };
        if ok != 0 {
            let sr = ScreenRect::new(
                rect.origin.x,
                rect.origin.y,
                rect.size.width,
                rect.size.height,
            );
            sr.is_valid().then_some(sr)
        } else {
            None
        }
    }

    fn now_ms() -> i64 {
        i64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis(),
        )
        .unwrap_or(0)
    }

    /// Reads `(parent_pid, start_time_secs, comm)` for `pid` via macOS `proc_pidinfo`
    /// (`PROC_PIDTBSDINFO`), falling back to `sysctl(CTL_KERN, KERN_PROC, KERN_PROC_PID)` for
    /// setuid-root intermediaries like `/usr/bin/login` in `Terminal.app` ancestry (zero shell /
    /// zero `ps` subprocesses!).
    fn sysctl_proc_info(pid: u32) -> Option<(u32, i64, String)> {
        const KINFO_PROC_SIZE: usize = 648;
        if pid == 0 {
            return None;
        }
        let pid_i32 = i32::try_from(pid).ok()?;
        let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
        let size = i32::try_from(std::mem::size_of::<libc::proc_bsdinfo>()).ok()?;
        let rc = unsafe {
            libc::proc_pidinfo(
                pid_i32,
                libc::PROC_PIDTBSDINFO,
                0,
                (&raw mut info).cast::<c_void>(),
                size,
            )
        };
        if rc == size {
            let parent_pid = info.pbi_ppid;
            let start_secs = i64::try_from(info.pbi_start_tvsec).unwrap_or(0);
            let comm = unsafe { CStr::from_ptr(info.pbi_comm.as_ptr()) }
                .to_string_lossy()
                .into_owned();
            return Some((parent_pid, start_secs, comm));
        }
        // Fallback via `sysctl KERN_PROC_PID` (world-readable even for setuid-root `/usr/bin/login`!).
        // 64-bit Darwin `struct kinfo_proc` ABI (`<sys/sysctl.h>`): size=648, `p_starttime.tv_sec`
        // at offset 0 (i64), `p_comm` at offset 243 (17B NUL-terminated), `e_ppid` at offset 560 (i32).
        let mut mib = [
            libc::CTL_KERN,
            libc::KERN_PROC,
            libc::KERN_PROC_PID,
            pid_i32,
        ];
        let mut buf = [0u8; KINFO_PROC_SIZE];
        let mut kp_len = KINFO_PROC_SIZE;
        let sys_rc = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                4,
                buf.as_mut_ptr().cast::<c_void>(),
                &raw mut kp_len,
                std::ptr::null_mut(),
                0,
            )
        };
        if sys_rc != 0 || kp_len < KINFO_PROC_SIZE {
            return None;
        }
        let start_secs = i64::from_ne_bytes(buf[0..8].try_into().ok()?);
        let parent_raw = i32::from_ne_bytes(buf[560..564].try_into().ok()?);
        let parent_pid = u32::try_from(parent_raw).ok()?;
        let comm_slice = &buf[243..260];
        let nul_pos = comm_slice
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(comm_slice.len());
        let comm = String::from_utf8_lossy(&comm_slice[..nul_pos]).into_owned();
        Some((parent_pid, start_secs, comm))
    }

    /// Resolves the live enclosing regular macOS GUI application for a session hint using ONLY
    /// kernel-verified `root_pid` or daemon-verified `tmux_client_pid` ancestry (`H1`, zero TCC).
    pub(super) fn resolve_running_gui_app_for_hint_impl(
        hint: &FocusedWindowHint,
    ) -> Option<RunningGuiApp> {
        let gui_apps = running_gui_apps_snapshot();
        let mut seeds = Vec::new();
        if let Some(p) = hint.root_pid {
            seeds.push(p);
        }
        if let Some(p) = hint.tmux_client_pid {
            seeds.push(p);
        }
        let procs = collect_ancestry_map(&seeds);
        let gui_pid =
            crate::docking::resolve_verified_gui_app_pid_for_auto_pair(hint, &procs, &gui_apps)?;
        gui_apps.into_iter().find(|a| a.pid == gui_pid)
    }

    /// Builds the process ancestry map needed by [`resolve_gui_app_pid`] starting from candidate PIDs.
    fn collect_ancestry_map(seed_pids: &[u32]) -> HashMap<u32, ProcessNode> {
        let mut map = HashMap::new();
        for &seed in seed_pids {
            let mut cur = seed;
            for _ in 0..32 {
                if cur <= 1 || map.contains_key(&cur) {
                    break;
                }
                let Some((ppid, _, name)) = sysctl_proc_info(cur) else {
                    break;
                };
                map.insert(
                    cur,
                    ProcessNode {
                        pid: cur,
                        ppid,
                        name,
                    },
                );
                cur = ppid;
            }
        }
        map
    }

    fn ax_is_trusted() -> bool {
        unsafe { AXIsProcessTrusted() != 0 }
    }

    fn ax_create_app(pid: u32) -> Option<CfOwned> {
        let pid_i32 = i32::try_from(pid).ok()?;
        let el = unsafe { AXUIElementCreateApplication(pid_i32) };
        if el.is_null() {
            return None;
        }
        unsafe {
            let _ = AXUIElementSetMessagingTimeout(el, AX_TIMEOUT_SECS);
        }
        CfOwned::from_raw(el.cast::<c_void>())
    }

    fn ax_copy_attr_status(el: AXUIElementRef, attr: &str) -> Result<CfOwned, AXError> {
        let k = cf_str(attr).ok_or(K_AX_ERROR_ATTRIBUTE_UNSUPPORTED)?;
        let mut out: CFTypeRef = std::ptr::null();
        let rc = unsafe { AXUIElementCopyAttributeValue(el, k.as_ptr(), &raw mut out) };
        if rc == K_AX_ERROR_SUCCESS {
            CfOwned::from_raw(out).ok_or(K_AX_ERROR_ATTRIBUTE_UNSUPPORTED)
        } else {
            Err(rc)
        }
    }

    fn ax_copy_attr(el: AXUIElementRef, attr: &str) -> Option<CfOwned> {
        ax_copy_attr_status(el, attr).ok()
    }

    fn ax_read_bool(el: AXUIElementRef, attr: &str) -> Option<bool> {
        let v = ax_copy_attr(el, attr)?;
        unsafe {
            if CFGetTypeID(v.as_ptr()) == CFBooleanGetTypeID() {
                return Some(CFBooleanGetValue(v.as_ptr()) != 0);
            }
        }
        None
    }

    fn ax_read_frame_status(win_el: AXUIElementRef) -> Result<ScreenRect, AXError> {
        let pos_v = ax_copy_attr_status(win_el, "AXPosition")?;
        let size_v = ax_copy_attr_status(win_el, "AXSize")?;
        // Claude L4: Verify AXValue type before extracting CGPoint / CGSize!
        if unsafe { AXValueGetType(pos_v.as_ptr().cast_mut()) } != K_AX_VALUE_CGPOINT
            || unsafe { AXValueGetType(size_v.as_ptr().cast_mut()) } != K_AX_VALUE_CGSIZE
        {
            return Err(K_AX_ERROR_ATTRIBUTE_UNSUPPORTED);
        }
        let mut pt = CGPoint::default();
        let mut sz = CGSize::default();
        let ok1 = unsafe {
            AXValueGetValue(
                pos_v.as_ptr().cast_mut(),
                K_AX_VALUE_CGPOINT,
                (&raw mut pt).cast::<c_void>(),
            )
        };
        let ok2 = unsafe {
            AXValueGetValue(
                size_v.as_ptr().cast_mut(),
                K_AX_VALUE_CGSIZE,
                (&raw mut sz).cast::<c_void>(),
            )
        };
        if ok1 != 0 && ok2 != 0 {
            let r = ScreenRect::new(pt.x, pt.y, sz.width, sz.height);
            if r.is_valid() {
                return Ok(r);
            }
        }
        Err(K_AX_ERROR_ATTRIBUTE_UNSUPPORTED)
    }

    fn ax_read_frame(win_el: AXUIElementRef) -> Option<ScreenRect> {
        ax_read_frame_status(win_el).ok()
    }

    fn ax_set_frame(win_el: AXUIElementRef, target: ScreenRect) -> Result<ScreenRect, String> {
        if !target.is_valid() {
            return Err("invalid target window rect".to_string());
        }
        let pt = CGPoint {
            x: target.x.round(),
            y: target.y.round(),
        };
        let sz = CGSize {
            width: target.width.round(),
            height: target.height.round(),
        };
        let pos_val = CfOwned::from_raw(
            unsafe { AXValueCreate(K_AX_VALUE_CGPOINT, (&raw const pt).cast::<c_void>()) }
                .cast::<c_void>(),
        )
        .ok_or_else(|| "AXValueCreate(CGPoint) failed".to_string())?;
        let size_val = CfOwned::from_raw(
            unsafe { AXValueCreate(K_AX_VALUE_CGSIZE, (&raw const sz).cast::<c_void>()) }
                .cast::<c_void>(),
        )
        .ok_or_else(|| "AXValueCreate(CGSize) failed".to_string())?;

        let pos_key = cf_str("AXPosition").ok_or_else(|| "CFString AXPosition".to_string())?;
        let size_key = cf_str("AXSize").ok_or_else(|| "CFString AXSize".to_string())?;

        // Set position -> size -> position (handles cross-display & size-clamped moves cleanly!).
        let rc_pos1 =
            unsafe { AXUIElementSetAttributeValue(win_el, pos_key.as_ptr(), pos_val.as_ptr()) };
        let rc_size =
            unsafe { AXUIElementSetAttributeValue(win_el, size_key.as_ptr(), size_val.as_ptr()) };
        let rc_pos2 =
            unsafe { AXUIElementSetAttributeValue(win_el, pos_key.as_ptr(), pos_val.as_ptr()) };

        // R3-A: Require BOTH size write AND at least one position write to succeed, AND require
        // a real AX readback (NEVER silently fabricating `target` on readback failure!).
        if rc_size != K_AX_ERROR_SUCCESS
            || (rc_pos1 != K_AX_ERROR_SUCCESS && rc_pos2 != K_AX_ERROR_SUCCESS)
        {
            return Err(format!(
                "AX move/resize failed (pos1={rc_pos1}, size={rc_size}, pos2={rc_pos2})"
            ));
        }

        // Post-snap readback: terminals snap width/height to character-cell multiples (`M4.5b-02`).
        ax_read_frame_status(win_el)
            .map_err(|rc| format!("AX frame readback after move/resize failed (AXError {rc})"))
    }

    /// Applies `target` via AX and verifies the post-snap readback actually converged near
    /// `target` so partial/ignored resizes NEVER count as restored (`R3-A`).
    fn ax_set_frame_verified(
        win_el: AXUIElementRef,
        target: ScreenRect,
    ) -> Result<ScreenRect, String> {
        let observed = ax_set_frame(win_el, target)?;
        if !verify_frame_applied(observed, target) {
            return Err(format!(
                "Host window frame did not converge to target (target={target:?}, observed={observed:?})"
            ));
        }
        Ok(observed)
    }

    /// Finds the `AXUIElement` window for `(pid, window_id)` using dynamic `_AXUIElementGetWindow`.
    /// When `_AXUIElementGetWindow` fails (`M7`, `L3`, `Claude M3`, `Astra B2`), ONLY falls back
    /// when `fallback_frame` is supplied AND **exactly one** unidentified AX window matches
    /// `fallback_frame` within a tight `4px` tolerance (failing closed on 0 or `>= 2` matches so
    /// an overlapping sibling window can NEVER be mutated!).
    fn ax_find_window(
        app_el: AXUIElementRef,
        window_id: u32,
        fallback_frame: Option<ScreenRect>,
    ) -> Option<CfOwned> {
        let wins_cf = ax_copy_attr(app_el, "AXWindows")?;
        if !cf_is_array(wins_cf.as_ptr()) {
            return None;
        }
        let count = unsafe { CFArrayGetCount(wins_cf.as_ptr()) };
        let mut exact_fallback_matches: Vec<CFTypeRef> = Vec::new();

        for idx in 0..count {
            let win_ptr = unsafe { CFArrayGetValueAtIndex(wins_cf.as_ptr(), idx) };
            if win_ptr.is_null() {
                continue;
            }
            let win_mut = win_ptr.cast_mut();
            unsafe {
                let _ = AXUIElementSetMessagingTimeout(win_mut, AX_TIMEOUT_SECS);
            }
            match ax_get_window_id(win_mut) {
                Ok(cg_id) if cg_id == window_id => {
                    let retained = unsafe { CFRetain(win_ptr) };
                    return CfOwned::from_raw(retained);
                }
                Ok(_) => {}
                Err(_) => {
                    if let Some(fb) = fallback_frame
                        && fb.is_valid()
                        && let Some(r) = ax_read_frame(win_mut)
                        && r.approx_eq(fb, 4.0, 4.0)
                    {
                        exact_fallback_matches.push(win_ptr);
                    }
                }
            }
        }
        if exact_fallback_matches.len() == 1 {
            CfOwned::from_raw(unsafe { CFRetain(exact_fallback_matches[0]) })
        } else {
            None
        }
    }

    /// Atomic commit/cancel handshake closing the attach & expand timeout race (`R2-M3`).
    const HANDSHAKE_PENDING: u8 = 0;
    const HANDSHAKE_COMMITTED: u8 = 1;
    const HANDSHAKE_CANCELLED: u8 = 2;

    struct CmdHandshake {
        state: AtomicU8,
    }

    impl CmdHandshake {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                state: AtomicU8::new(HANDSHAKE_PENDING),
            })
        }

        fn is_cancelled(&self) -> bool {
            self.state.load(Ordering::Acquire) == HANDSHAKE_CANCELLED
        }

        fn try_commit(&self) -> bool {
            self.state
                .compare_exchange(
                    HANDSHAKE_PENDING,
                    HANDSHAKE_COMMITTED,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
        }

        fn try_cancel(&self) -> bool {
            self.state
                .compare_exchange(
                    HANDSHAKE_PENDING,
                    HANDSHAKE_CANCELLED,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
        }
    }

    fn collect_onscreen_window_ids() -> HashSet<u32> {
        let mut ids = HashSet::new();
        let arr_raw = unsafe {
            CGWindowListCopyWindowInfo(
                K_CG_WINDOW_LIST_OPTION_ON_SCREEN_ONLY | K_CG_WINDOW_LIST_EXCLUDE_DESKTOP_ELEMENTS,
                0,
            )
        };
        let Some(arr) = CfOwned::from_raw(arr_raw) else {
            return ids;
        };
        let count = unsafe { CFArrayGetCount(arr.as_ptr()) };
        for idx in 0..count {
            let dict = unsafe { CFArrayGetValueAtIndex(arr.as_ptr(), idx) };
            if !dict.is_null()
                && let Some(wid) = cf_dict_u32(dict, "kCGWindowNumber")
            {
                ids.insert(wid);
            }
        }
        ids
    }

    type SetCollapsedReply =
        Result<(ScreenRect, ScreenRect, Option<ManagedDockRecord>), AttachError>;

    /// Enumerates attachable OS windows using `CGWindowListCopyWindowInfo` + `NSWorkspace`
    /// + `sysctl` WITHOUT requiring Screen Recording permission (`M4.5b-01`).
    ///
    /// Returns `None` when `CGWindowListCopyWindowInfo` fails (`R3-L4`) so callers NEVER mistake
    /// a null window list for `WindowGone`. When `enrich_only_pid` is `Some(pid)` (`R3-D`), AX
    /// metadata queries run ONLY against that single PID instead of every GUI app on the desktop.
    #[allow(clippy::too_many_lines)]
    fn enumerate_os_windows(
        displays: &[DisplayInfo],
        gui_apps: &[RunningGuiApp],
        enrich_with_ax: bool,
        on_screen_only: bool,
        enrich_only_pid: Option<u32>,
        cancel_flags: &[&AtomicBool],
        ax_deadline: Option<Instant>,
    ) -> Option<Vec<AttachableWindow>> {
        let is_cancelled = || -> bool {
            cancel_flags.iter().any(|f| f.load(Ordering::Acquire))
                || ax_deadline.is_some_and(|dl| Instant::now() >= dl)
        };
        let my_pid = std::process::id();
        let gui_by_pid: HashMap<u32, &RunningGuiApp> =
            gui_apps.iter().map(|a| (a.pid, a)).collect();

        let onscreen_ids = if on_screen_only {
            None
        } else {
            Some(collect_onscreen_window_ids())
        };
        let cg_opts = if on_screen_only {
            K_CG_WINDOW_LIST_OPTION_ON_SCREEN_ONLY | K_CG_WINDOW_LIST_EXCLUDE_DESKTOP_ELEMENTS
        } else {
            K_CG_WINDOW_LIST_EXCLUDE_DESKTOP_ELEMENTS
        };
        let arr_raw = unsafe { CGWindowListCopyWindowInfo(cg_opts, 0) };
        let arr = CfOwned::from_raw(arr_raw)?;

        let count = unsafe { CFArrayGetCount(arr.as_ptr()) };
        let mut pid_start_cache: HashMap<u32, i64> = HashMap::new();
        let mut ax_meta_cache: HashMap<u32, HashMap<u32, (String, bool, bool)>> = HashMap::new();
        let mut windows = Vec::new();

        for idx in 0..count {
            let dict = unsafe { CFArrayGetValueAtIndex(arr.as_ptr(), idx) };
            if dict.is_null() {
                continue;
            }
            // Only normal desktop windows (`layer == 0`).
            if cf_dict_i32(dict, "kCGWindowLayer").unwrap_or(-1) != 0 {
                continue;
            }
            let Some(pid) = cf_dict_u32(dict, "kCGWindowOwnerPID") else {
                continue;
            };
            if pid == 0 || pid == my_pid {
                continue;
            }
            let Some(gui_app) = gui_by_pid.get(&pid) else {
                continue;
            };
            if gui_app
                .bundle_id
                .eq_ignore_ascii_case("dev.callyard.companion")
                || gui_app
                    .bundle_id
                    .eq_ignore_ascii_case("dev.callyard.notifier")
            {
                continue;
            }
            let Some(window_id) = cf_dict_u32(dict, "kCGWindowNumber") else {
                continue;
            };
            let Some(frame) = cf_dict_rect(dict, "kCGWindowBounds") else {
                continue;
            };
            if frame.width < 180.0 || frame.height < 120.0 {
                continue;
            }

            let pid_start_time = *pid_start_cache
                .entry(pid)
                .or_insert_with(|| sysctl_proc_info(pid).map_or(0, |(_, st, _)| st));
            let cg_title = cf_dict_string(dict, "kCGWindowName").unwrap_or_default();

            let should_enrich_pid = enrich_with_ax
                && enrich_only_pid.is_none_or(|target| target == pid)
                && !is_cancelled();
            let (ax_title, ax_fs, ax_min) = if should_enrich_pid {
                let per_app = ax_meta_cache.entry(pid).or_insert_with(|| {
                    read_ax_window_metadata_for_app(pid, cancel_flags, ax_deadline)
                });
                per_app
                    .get(&window_id)
                    .cloned()
                    .unwrap_or_else(|| (String::new(), false, false))
            } else {
                (String::new(), false, false)
            };

            let disp = find_display_for_rect(frame, displays)
                .cloned()
                .unwrap_or_else(DisplayInfo::fallback_primary);
            let geom_fs = frame.approx_eq(disp.frame, 6.0, 6.0);
            let title = if ax_title.trim().is_empty() {
                cg_title
            } else {
                ax_title
            };
            let is_onscreen = onscreen_ids
                .as_ref()
                .is_none_or(|ids| ids.contains(&window_id));

            windows.push(AttachableWindow {
                window_id,
                pid,
                pid_start_time,
                bundle_id: gui_app.bundle_id.clone(),
                app_name: gui_app.name.clone(),
                title,
                frame,
                display_id: disp.display_id,
                is_terminal_host: AttachableWindow::is_known_terminal_bundle(&gui_app.bundle_id),
                is_fullscreen: ax_fs || geom_fs,
                is_minimized: ax_min,
                is_onscreen,
            });
        }

        // Known terminal hosts first, then alphabetically by app name & window ID.
        windows.sort_by(|a, b| {
            b.is_terminal_host
                .cmp(&a.is_terminal_host)
                .then_with(|| a.app_name.to_lowercase().cmp(&b.app_name.to_lowercase()))
                .then_with(|| a.window_id.cmp(&b.window_id))
        });
        Some(windows)
    }

    /// Reads `(AXTitle, AXFullScreen, AXMinimized)` per `CGWindowID` for `pid` under a `250ms`
    /// AX timeout and cooperative cancellation/aggregate budget (`Astra M5`, never requires Screen
    /// Recording permission!).
    fn read_ax_window_metadata_for_app(
        pid: u32,
        cancel_flags: &[&AtomicBool],
        deadline: Option<Instant>,
    ) -> HashMap<u32, (String, bool, bool)> {
        let mut out = HashMap::new();
        if cancel_flags.iter().any(|f| f.load(Ordering::Acquire))
            || deadline.is_some_and(|dl| Instant::now() >= dl)
        {
            return out;
        }
        let Some(app_cf) = ax_create_app(pid) else {
            return out;
        };
        let Some(wins_cf) = ax_copy_attr(app_cf.as_ptr().cast_mut(), "AXWindows") else {
            return out;
        };
        if !cf_is_array(wins_cf.as_ptr()) {
            return out;
        }
        let count = unsafe { CFArrayGetCount(wins_cf.as_ptr()) }.min(24);
        for idx in 0..count {
            if cancel_flags.iter().any(|f| f.load(Ordering::Acquire))
                || deadline.is_some_and(|dl| Instant::now() >= dl)
            {
                break;
            }
            let win_ptr = unsafe { CFArrayGetValueAtIndex(wins_cf.as_ptr(), idx) };
            if win_ptr.is_null() {
                continue;
            }
            let win_mut = win_ptr.cast_mut();
            unsafe {
                let _ = AXUIElementSetMessagingTimeout(win_mut, AX_TIMEOUT_SECS);
            }
            let Ok(wid) = ax_get_window_id(win_mut) else {
                continue;
            };
            let title = ax_copy_attr(win_mut, "AXTitle")
                .and_then(|c| cf_string_to_rust(c.as_ptr()))
                .unwrap_or_default();
            let fs = ax_read_bool(win_mut, "AXFullScreen").unwrap_or(false);
            let min = ax_read_bool(win_mut, "AXMinimized").unwrap_or(false);
            out.insert(wid, (title, fs, min));
        }
        out
    }

    struct ActiveAxObserver {
        observer: AXObserverRef,
        app_el: CfOwned,
        win_el: CfOwned,
        pid: u32,
        window_id: u32,
        host_label: String,
        /// Companion-managed ownership record (`last_applied_frame` and `last_observed_frame`
        /// are updated ONLY on Companion-initiated AX writes, NEVER on user manual moves, `R2-M1`).
        record: ManagedDockRecord,
        /// Live tracked frame of the host window (updated on every AX/watchdog geometry change).
        current_live_frame: ScreenRect,
        /// Set to `true` as soon as a non-suppressed user move/resize deviates outside managed
        /// geometry, preventing live collapse/detach from undoing the user's arrangement (`R2-M1`).
        user_repositioned: bool,
        desired_sidebar_width: f64,
        suspended: Option<DockSuspendReason>,
        /// Deadline (ms) while awaiting a late AX/watchdog readback after a failed split-divider
        /// write whose immediate `ax_read_frame` also timed out (`R2-H1`).
        pending_unverified_resize_deadline_ms: Option<i64>,
    }

    impl ActiveAxObserver {
        fn remove_from_runloop(&mut self, runloop: CFRunLoopRef) {
            for notif in [
                "AXMoved",
                "AXResized",
                "AXUIElementDestroyed",
                "AXWindowMiniaturized",
                "AXWindowDeminiaturized",
            ] {
                if let Some(n) = cf_str(notif) {
                    unsafe {
                        let _ = AXObserverRemoveNotification(
                            self.observer,
                            self.win_el.as_ptr().cast_mut(),
                            n.as_ptr(),
                        );
                    }
                }
            }
            for notif in ["AXApplicationHidden", "AXApplicationShown"] {
                if let Some(n) = cf_str(notif) {
                    unsafe {
                        let _ = AXObserverRemoveNotification(
                            self.observer,
                            self.app_el.as_ptr().cast_mut(),
                            n.as_ptr(),
                        );
                    }
                }
            }
            let src = unsafe { AXObserverGetRunLoopSource(self.observer) };
            if !src.is_null() && !runloop.is_null() {
                unsafe {
                    CFRunLoopRemoveSource(runloop, src, kCFRunLoopDefaultMode);
                }
            }
        }
    }

    impl Drop for ActiveAxObserver {
        fn drop(&mut self) {
            if !self.observer.is_null() {
                unsafe {
                    CFRelease(self.observer.cast::<c_void>());
                }
                self.observer = std::ptr::null_mut();
            }
        }
    }

    enum WorkerCmd {
        UpdateDisplays(Vec<DisplayInfo>),
        EnumerateWindows {
            gui_apps: Vec<RunningGuiApp>,
            enrich_with_ax: bool,
            cancelled: Arc<AtomicBool>,
            reply: SyncSender<Vec<AttachableWindow>>,
        },
        ReadActiveHostFrame {
            cancelled: Arc<AtomicBool>,
            reply: SyncSender<Option<(ScreenRect, u32)>>,
        },
        Attach {
            window: AttachableWindow,
            side: DockMode,
            desired_sidebar_width: f64,
            record: ManagedDockRecord,
            plan: DockedGeometryPlan,
            handshake: Arc<CmdHandshake>,
            reply: SyncSender<Result<(ManagedDockRecord, ScreenRect), AttachError>>,
        },
        SetCollapsed {
            collapsed: bool,
            expand_plan: Option<(ManagedDockRecord, DockedGeometryPlan)>,
            handshake: Arc<CmdHandshake>,
            reply: SyncSender<SetCollapsedReply>,
        },
        Detach {
            restore_frame: bool,
            fallback_record: Option<ManagedDockRecord>,
            gui_apps: Vec<RunningGuiApp>,
            cancelled: Arc<AtomicBool>,
            reply: SyncSender<Result<RestoreOutcome, String>>,
        },
        RestoreRecord {
            record: ManagedDockRecord,
            force: bool,
            gui_apps: Vec<RunningGuiApp>,
            cancelled: Arc<AtomicBool>,
            reply: SyncSender<Result<RestoreOutcome, String>>,
        },
        ApplyLayout {
            layout: SavedLayout,
            plan: LayoutApplyPlan,
            cancelled: Arc<AtomicBool>,
            reply: SyncSender<Result<(usize, usize), String>>,
        },
        RaiseWindow {
            pid: u32,
            window_id_hint: Option<u32>,
            title_hint: Option<String>,
            reply: SyncSender<bool>,
        },
        Shutdown,
    }

    struct WorkerShared {
        /// Holds `(CFRunLoopRef as usize, CFRunLoopSourceRef as usize)` under one lock so `wake()`
        /// NEVER uses raw CF pointers after worker teardown invalidates/releases them (`M6`).
        runloop_state: Mutex<Option<(usize, usize)>>,
        cmds: Mutex<Vec<WorkerCmd>>,
        resize_queue: Mutex<CoalescedResizeQueue>,
        events_tx: Sender<DockEvent>,
        stopping: AtomicBool,
    }

    impl WorkerShared {
        fn wake(&self) {
            let guard = self
                .runloop_state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some((rl_raw, src_raw)) = *guard {
                let rl = rl_raw as CFRunLoopRef;
                let src = src_raw as CFRunLoopSourceRef;
                if !src.is_null() {
                    unsafe {
                        CFRunLoopSourceSignal(src);
                    }
                }
                if !rl.is_null() {
                    unsafe {
                        CFRunLoopWakeUp(rl);
                    }
                }
            }
        }
    }

    struct WorkerContext {
        shared: Arc<WorkerShared>,
        runloop: CFRunLoopRef,
        inner: RefCell<WorkerInner>,
    }

    struct WorkerInner {
        displays: Vec<DisplayInfo>,
        active: Option<ActiveAxObserver>,
        /// Defers `CFRelease` of detached `AXObserver`s outside `ax_observer_callback` (`L6`).
        deferred_drop_observers: Vec<ActiveAxObserver>,
        suppressor: SelfEventSuppressor,
        permission_lost_notified: bool,
    }

    impl WorkerContext {
        #[allow(clippy::too_many_lines)]
        fn handle_ax_notification(&self, notif: &str) {
            let Ok(mut inner_guard) = self.inner.try_borrow_mut() else {
                return;
            };
            let WorkerInner {
                displays,
                active,
                deferred_drop_observers,
                suppressor,
                ..
            } = &mut *inner_guard;
            let Some(obs) = active.as_mut() else {
                return;
            };

            match notif {
                "AXUIElementDestroyed" => {
                    let wid = obs.window_id;
                    let label = obs.host_label.clone();
                    if let Some(mut old) = active.take() {
                        old.remove_from_runloop(self.runloop);
                        deferred_drop_observers.push(old);
                    }
                    suppressor.clear();
                    let _ = self.shared.events_tx.send(DockEvent::HostClosed {
                        window_id: wid,
                        host_label: label,
                    });
                }
                "AXWindowMiniaturized" | "AXApplicationHidden" => {
                    if obs.suspended != Some(DockSuspendReason::HostHiddenOrStageManaged) {
                        obs.suspended = Some(DockSuspendReason::HostHiddenOrStageManaged);
                        let _ = self.shared.events_tx.send(DockEvent::HostSuspended {
                            window_id: obs.window_id,
                            reason: DockSuspendReason::HostHiddenOrStageManaged,
                        });
                    }
                }
                "AXWindowDeminiaturized" | "AXApplicationShown" => {
                    if let Some(frame) = ax_read_frame(obs.win_el.as_ptr().cast_mut()) {
                        let disp = find_display_for_rect(frame, displays)
                            .cloned()
                            .unwrap_or_else(DisplayInfo::fallback_primary);
                        obs.suspended = None;
                        obs.record.display_id = disp.display_id;
                        obs.current_live_frame = frame;
                        if !host_matches_managed_frame(frame, &obs.record, obs.user_repositioned) {
                            obs.user_repositioned = true;
                            obs.record.user_repositioned = true;
                        }
                        let comp = align_companion_to_observed_host(
                            frame,
                            obs.record.side,
                            obs.desired_sidebar_width,
                            &disp,
                        );
                        let sliver = sliver_rect(Some(frame), obs.record.side, &disp);
                        let _ = self.shared.events_tx.send(DockEvent::HostResumed {
                            window_id: obs.window_id,
                            observed_host_frame: frame,
                            companion_frame: comp,
                            sliver_frame: sliver,
                            display_id: disp.display_id,
                            user_repositioned: obs.user_repositioned,
                        });
                    }
                }
                "AXMoved" | "AXResized" => {
                    let Some(frame) = ax_read_frame(obs.win_el.as_ptr().cast_mut()) else {
                        return;
                    };
                    let now = now_ms();
                    let disp = find_display_for_rect(frame, displays)
                        .cloned()
                        .unwrap_or_else(DisplayInfo::fallback_primary);
                    let is_fs = ax_read_bool(obs.win_el.as_ptr().cast_mut(), "AXFullScreen")
                        .unwrap_or(false)
                        || frame.approx_eq(disp.frame, 6.0, 6.0);
                    if is_fs {
                        if obs.suspended != Some(DockSuspendReason::HostFullScreen) {
                            obs.suspended = Some(DockSuspendReason::HostFullScreen);
                            let _ = self.shared.events_tx.send(DockEvent::HostSuspended {
                                window_id: obs.window_id,
                                reason: DockSuspendReason::HostFullScreen,
                            });
                        }
                        return;
                    }
                    if obs.suspended == Some(DockSuspendReason::HostFullScreen) {
                        obs.suspended = None;
                        obs.current_live_frame = frame;
                        let comp = align_companion_to_observed_host(
                            frame,
                            obs.record.side,
                            obs.desired_sidebar_width,
                            &disp,
                        );
                        let sliver = sliver_rect(Some(frame), obs.record.side, &disp);
                        let _ = self.shared.events_tx.send(DockEvent::HostResumed {
                            window_id: obs.window_id,
                            observed_host_frame: frame,
                            companion_frame: comp,
                            sliver_frame: sliver,
                            display_id: disp.display_id,
                            user_repositioned: obs.user_repositioned,
                        });
                        return;
                    }

                    // Suppress self-induced feedback loops (`M4.5b-02`), while STILL realigning
                    // Companion flush to any late terminal character-cell snap diff (`M3`, zero AX
                    // write back to host so zero feedback loop!).
                    let is_self_echo = suppressor.should_suppress(frame, now);
                    if is_self_echo && frame.approx_eq(obs.current_live_frame, 0.5, 0.5) {
                        return;
                    }

                    obs.record.display_id = disp.display_id;
                    obs.current_live_frame = frame;
                    let pending_unverified_hit = obs
                        .pending_unverified_resize_deadline_ms
                        .is_some_and(|dl| now <= dl);
                    if obs
                        .pending_unverified_resize_deadline_ms
                        .is_some_and(|dl| now > dl)
                    {
                        obs.pending_unverified_resize_deadline_ms = None;
                    }
                    let is_managed_echo =
                        (is_self_echo || pending_unverified_hit) && !obs.user_repositioned;
                    if is_managed_echo {
                        // Post-snap echo of Companion's own AX write (or late settling of an
                        // unverified divider write, `R2-H1`/`R2-L1`/`R4-L1`): keep managed baseline
                        // in sync, and re-arm suppressor ONLY on first late adoption of an
                        // unverified resize (never on repeated self-echoes so a slow user drag
                        // cannot be absorbed!).
                        obs.record.last_observed_frame = frame;
                        obs.pending_unverified_resize_deadline_ms = None;
                        if pending_unverified_hit && !is_self_echo {
                            suppressor.record_post_snap(frame, now);
                        }
                    } else if !is_self_echo
                        && !host_matches_managed_frame(frame, &obs.record, obs.user_repositioned)
                    {
                        // R2-M1 + R3-L2: User manually moved/resized the host window! Never overwrite
                        // `obs.record.last_observed_frame` so collapse/detach/crash preserves their move!
                        obs.user_repositioned = true;
                        obs.record.user_repositioned = true;
                    }
                    let comp = align_companion_to_observed_host(
                        frame,
                        obs.record.side,
                        obs.desired_sidebar_width,
                        &disp,
                    );
                    let sliver = sliver_rect(Some(frame), obs.record.side, &disp);
                    let _ = self.shared.events_tx.send(DockEvent::HostGeometryChanged {
                        window_id: obs.window_id,
                        observed_host_frame: frame,
                        companion_frame: comp,
                        sliver_frame: sliver,
                        display_id: disp.display_id,
                        is_managed_echo,
                        user_repositioned: obs.user_repositioned,
                    });
                }
                _ => {}
            }
        }

        #[allow(clippy::too_many_lines)]
        fn handle_watchdog_tick(&self) {
            let Ok(mut inner_guard) = self.inner.try_borrow_mut() else {
                return;
            };
            let WorkerInner {
                displays,
                active,
                deferred_drop_observers,
                suppressor,
                permission_lost_notified,
            } = &mut *inner_guard;
            deferred_drop_observers.clear();
            let Some(obs) = active.as_mut() else {
                return;
            };

            // Verify host process is still alive (handles SIGKILL / forced quit cleanly).
            let alive = sysctl_proc_info(obs.pid)
                .is_some_and(|(_, st, _)| (st - obs.record.pid_start_time).abs() <= 2);
            if !alive {
                let wid = obs.window_id;
                let label = obs.host_label.clone();
                obs.remove_from_runloop(self.runloop);
                *active = None;
                suppressor.clear();
                let _ = self.shared.events_tx.send(DockEvent::HostClosed {
                    window_id: wid,
                    host_label: label,
                });
                return;
            }

            // H4: Distinguish revoked Accessibility or transient 250ms timeout from actual window
            // closure! NEVER delete `managed_dock` on a slow AX read or permission revocation.
            if !ax_is_trusted() {
                if !*permission_lost_notified {
                    *permission_lost_notified = true;
                    let _ = self.shared.events_tx.send(DockEvent::Error(
                        "Accessibility permission was revoked; docked tracking paused (recovery record preserved)."
                            .to_string(),
                    ));
                }
                return;
            }
            *permission_lost_notified = false;

            let frame = match ax_read_frame_status(obs.win_el.as_ptr().cast_mut()) {
                Ok(r) => r,
                Err(K_AX_ERROR_API_DISABLED) => {
                    if !*permission_lost_notified {
                        *permission_lost_notified = true;
                        let _ = self.shared.events_tx.send(DockEvent::Error(
                            "macOS Accessibility API disabled; docked tracking paused.".to_string(),
                        ));
                    }
                    return;
                }
                Err(K_AX_ERROR_INVALID_UI_ELEMENT)
                    if !is_window_present_in_cg_all(obs.window_id) =>
                {
                    let wid = obs.window_id;
                    let label = obs.host_label.clone();
                    obs.remove_from_runloop(self.runloop);
                    *active = None;
                    suppressor.clear();
                    let _ = self.shared.events_tx.send(DockEvent::HostClosed {
                        window_id: wid,
                        host_label: label,
                    });
                    return;
                }
                Err(_) => {
                    // Transient AX timeout or busy host: retry on the next 500ms tick without
                    // treating the window as closed (`H4`).
                    return;
                }
            };

            let disp = find_display_for_rect(frame, displays)
                .cloned()
                .unwrap_or_else(DisplayInfo::fallback_primary);
            let is_fs = ax_read_bool(obs.win_el.as_ptr().cast_mut(), "AXFullScreen")
                .unwrap_or(false)
                || frame.approx_eq(disp.frame, 6.0, 6.0);
            let is_min =
                ax_read_bool(obs.win_el.as_ptr().cast_mut(), "AXMinimized").unwrap_or(false);
            let onscreen = is_window_onscreen_cg(obs.window_id);

            if is_fs {
                if obs.suspended != Some(DockSuspendReason::HostFullScreen) {
                    obs.suspended = Some(DockSuspendReason::HostFullScreen);
                    let _ = self.shared.events_tx.send(DockEvent::HostSuspended {
                        window_id: obs.window_id,
                        reason: DockSuspendReason::HostFullScreen,
                    });
                }
            } else if is_min || !onscreen {
                if obs.suspended != Some(DockSuspendReason::HostHiddenOrStageManaged) {
                    obs.suspended = Some(DockSuspendReason::HostHiddenOrStageManaged);
                    let _ = self.shared.events_tx.send(DockEvent::HostSuspended {
                        window_id: obs.window_id,
                        reason: DockSuspendReason::HostHiddenOrStageManaged,
                    });
                }
            } else if obs.suspended.is_some() {
                obs.suspended = None;
                obs.record.display_id = disp.display_id;
                obs.current_live_frame = frame;
                if !host_matches_managed_frame(frame, &obs.record, obs.user_repositioned) {
                    obs.user_repositioned = true;
                    obs.record.user_repositioned = true;
                }
                let comp = align_companion_to_observed_host(
                    frame,
                    obs.record.side,
                    obs.desired_sidebar_width,
                    &disp,
                );
                let sliver = sliver_rect(Some(frame), obs.record.side, &disp);
                let _ = self.shared.events_tx.send(DockEvent::HostResumed {
                    window_id: obs.window_id,
                    observed_host_frame: frame,
                    companion_frame: comp,
                    sliver_frame: sliver,
                    display_id: disp.display_id,
                    user_repositioned: obs.user_repositioned,
                });
            } else if !frame.approx_eq(obs.current_live_frame, 1.5, 1.5) {
                // M3 + R2-M1: Watchdog geometry-drift catch-up if an app dropped an AX notification!
                // Never overwrite `obs.record.last_observed_frame` on user moves!
                let now = now_ms();
                obs.record.display_id = disp.display_id;
                obs.current_live_frame = frame;
                let pending_unverified_hit = obs
                    .pending_unverified_resize_deadline_ms
                    .is_some_and(|dl| now <= dl);
                if obs
                    .pending_unverified_resize_deadline_ms
                    .is_some_and(|dl| now > dl)
                {
                    obs.pending_unverified_resize_deadline_ms = None;
                }
                let is_self = suppressor.should_suppress(frame, now);
                let is_managed_echo = (is_self || pending_unverified_hit) && !obs.user_repositioned;
                if is_managed_echo {
                    obs.record.last_observed_frame = frame;
                    obs.pending_unverified_resize_deadline_ms = None;
                    if pending_unverified_hit && !is_self {
                        suppressor.record_post_snap(frame, now);
                    }
                } else if !is_self
                    && !host_matches_managed_frame(frame, &obs.record, obs.user_repositioned)
                {
                    obs.user_repositioned = true;
                    obs.record.user_repositioned = true;
                }
                let comp = align_companion_to_observed_host(
                    frame,
                    obs.record.side,
                    obs.desired_sidebar_width,
                    &disp,
                );
                let sliver = sliver_rect(Some(frame), obs.record.side, &disp);
                let _ = self.shared.events_tx.send(DockEvent::HostGeometryChanged {
                    window_id: obs.window_id,
                    observed_host_frame: frame,
                    companion_frame: comp,
                    sliver_frame: sliver,
                    display_id: disp.display_id,
                    is_managed_echo,
                    user_repositioned: obs.user_repositioned,
                });
            }
        }

        #[allow(clippy::too_many_lines)]
        fn drain_commands_and_resizes(&self) {
            // R2-L-d: Acquire `inner` borrow BEFORE draining pending commands so re-entrancy
            // can NEVER drop queued commands!
            let Ok(mut inner_guard) = self.inner.try_borrow_mut() else {
                self.shared.wake();
                return;
            };
            let pending_cmds: Vec<WorkerCmd> = {
                let mut g = self
                    .shared
                    .cmds
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                std::mem::take(&mut *g)
            };

            let WorkerInner {
                displays,
                active,
                deferred_drop_observers,
                suppressor,
                ..
            } = &mut *inner_guard;
            deferred_drop_observers.clear();

            for cmd in pending_cmds {
                match cmd {
                    WorkerCmd::UpdateDisplays(new_displays) => {
                        if !new_displays.is_empty() {
                            *displays = new_displays;
                        }
                    }
                    WorkerCmd::EnumerateWindows {
                        gui_apps,
                        enrich_with_ax,
                        cancelled,
                        reply,
                    } => {
                        if cancelled.load(Ordering::Acquire)
                            || self.shared.stopping.load(Ordering::Acquire)
                        {
                            continue;
                        }
                        let wins = enumerate_os_windows(
                            displays,
                            &gui_apps,
                            enrich_with_ax,
                            true,
                            None,
                            &[cancelled.as_ref(), &self.shared.stopping],
                            Some(Instant::now() + ENUMERATE_AX_BUDGET),
                        )
                        .unwrap_or_default();
                        let _ = reply.send(wins);
                    }
                    WorkerCmd::ReadActiveHostFrame { cancelled, reply } => {
                        if cancelled.load(Ordering::Acquire) {
                            continue;
                        }
                        let out = active.as_ref().map(|obs| {
                            let f = ax_read_frame(obs.win_el.as_ptr().cast_mut())
                                .unwrap_or(obs.current_live_frame);
                            let d = find_display_for_rect(f, displays)
                                .map_or(obs.record.display_id, |dd| dd.display_id);
                            (f, d)
                        });
                        let _ = reply.send(out);
                    }
                    WorkerCmd::Attach {
                        window,
                        side,
                        desired_sidebar_width,
                        mut record,
                        plan,
                        handshake,
                        reply,
                    } => {
                        if handshake.is_cancelled() {
                            continue;
                        }
                        // R2-M2 + R3-B: Keep any existing `active` observer intact until ALL AX
                        // operations and `handshake.try_commit()` succeed, and report honestly
                        // whether the host was untouched / verified rolled back!
                        let prev_same_win_frame = active
                            .as_ref()
                            .filter(|a| a.window_id == window.window_id)
                            .map(|a| a.current_live_frame);
                        let rollback_frame = prev_same_win_frame
                            .filter(|r| r.is_valid())
                            .unwrap_or(record.original_frame);

                        let try_rollback =
                            |win_el: AXUIElementRef, sup: &mut SelfEventSuppressor| -> bool {
                                if !plan.host_was_resized || !rollback_frame.is_valid() {
                                    return true;
                                }
                                sup.arm(rollback_frame, now_ms());
                                ax_set_frame_verified(win_el, rollback_frame).is_ok()
                            };

                        let res = (|| -> Result<(ManagedDockRecord, ScreenRect), AttachError> {
                            let app_cf = ax_create_app(window.pid).ok_or_else(|| {
                                AttachError::clean(format!(
                                    "AXUIElementCreateApplication({}) failed",
                                    window.pid
                                ))
                            })?;
                            let win_cf = ax_find_window(
                                app_cf.as_ptr().cast_mut(),
                                window.window_id,
                                Some(window.frame),
                            )
                            .ok_or_else(|| {
                                AttachError::clean(format!(
                                    "Could not locate accessibility window #{} for {}",
                                    window.window_id, window.app_name
                                ))
                            })?;

                            if handshake.is_cancelled() {
                                return Err(AttachError::clean(
                                    "Attach cancelled before resizing host.".to_string(),
                                ));
                            }

                            let observed = if plan.host_was_resized {
                                suppressor.arm(plan.host_frame, now_ms());
                                // Astra H4: Use `ax_set_frame_verified` consistently so partial /
                                // nonconvergent AX resizes roll back cleanly or preserve recovery!
                                match ax_set_frame_verified(
                                    win_cf.as_ptr().cast_mut(),
                                    plan.host_frame,
                                ) {
                                    Ok(obs_rect) => {
                                        suppressor.record_post_snap(obs_rect, now_ms());
                                        obs_rect
                                    }
                                    Err(err) => {
                                        let rb_ok =
                                            try_rollback(win_cf.as_ptr().cast_mut(), suppressor);
                                        return Err(AttachError {
                                            message: if rb_ok {
                                                err
                                            } else {
                                                format!(
                                                    "{err}; host rollback unverified (recovery record preserved)."
                                                )
                                            },
                                            host_untouched_or_rolled_back: rb_ok,
                                        });
                                    }
                                }
                            } else {
                                ax_read_frame_status(win_cf.as_ptr().cast_mut()).map_err(|rc| {
                                    AttachError::clean(format!(
                                        "Could not read frame for {} (AXError {rc}).",
                                        window.app_name
                                    ))
                                })?
                            };

                            if handshake.is_cancelled() {
                                let rb_ok = try_rollback(win_cf.as_ptr().cast_mut(), suppressor);
                                return Err(AttachError {
                                    message: "Attach rolled back after caller timeout.".to_string(),
                                    host_untouched_or_rolled_back: rb_ok,
                                });
                            }

                            let disp = find_display_for_rect(observed, displays)
                                .cloned()
                                .unwrap_or_else(DisplayInfo::fallback_primary);
                            let aligned_comp = align_companion_to_observed_host(
                                observed,
                                side,
                                desired_sidebar_width,
                                &disp,
                            );

                            record.display_id = disp.display_id;
                            record.last_applied_frame = plan.host_frame;
                            record.last_observed_frame = observed;

                            let pid_i32 = i32::try_from(window.pid).map_err(|_| {
                                let rb_ok = try_rollback(win_cf.as_ptr().cast_mut(), suppressor);
                                AttachError {
                                    message: "invalid target pid".to_string(),
                                    host_untouched_or_rolled_back: rb_ok,
                                }
                            })?;
                            let mut obs_raw: AXObserverRef = std::ptr::null_mut();
                            let rc = unsafe {
                                AXObserverCreate(pid_i32, ax_observer_callback, &raw mut obs_raw)
                            };
                            if rc != K_AX_ERROR_SUCCESS || obs_raw.is_null() {
                                let rb_ok = try_rollback(win_cf.as_ptr().cast_mut(), suppressor);
                                return Err(AttachError {
                                    message: format!(
                                        "AXObserverCreate failed (rc={rc}) for {}; staying in previous mode.",
                                        window.app_name
                                    ),
                                    host_untouched_or_rolled_back: rb_ok,
                                });
                            }
                            let ctx_ptr = std::ptr::from_ref(self).cast_mut().cast::<c_void>();
                            let mut geom_ok = false;
                            for notif in [
                                "AXMoved",
                                "AXResized",
                                "AXUIElementDestroyed",
                                "AXWindowMiniaturized",
                                "AXWindowDeminiaturized",
                            ] {
                                if let Some(n) = cf_str(notif) {
                                    let add_rc = unsafe {
                                        AXObserverAddNotification(
                                            obs_raw,
                                            win_cf.as_ptr().cast_mut(),
                                            n.as_ptr(),
                                            ctx_ptr,
                                        )
                                    };
                                    if add_rc == K_AX_ERROR_SUCCESS
                                        && matches!(notif, "AXMoved" | "AXResized")
                                    {
                                        geom_ok = true;
                                    }
                                }
                            }
                            if !geom_ok {
                                unsafe {
                                    CFRelease(obs_raw.cast::<c_void>());
                                }
                                let rb_ok = try_rollback(win_cf.as_ptr().cast_mut(), suppressor);
                                return Err(AttachError {
                                    message: format!(
                                        "AXObserverAddNotification failed for geometry events on {}; staying in previous mode.",
                                        window.app_name
                                    ),
                                    host_untouched_or_rolled_back: rb_ok,
                                });
                            }
                            for notif in ["AXApplicationHidden", "AXApplicationShown"] {
                                if let Some(n) = cf_str(notif) {
                                    unsafe {
                                        let _ = AXObserverAddNotification(
                                            obs_raw,
                                            app_cf.as_ptr().cast_mut(),
                                            n.as_ptr(),
                                            ctx_ptr,
                                        );
                                    }
                                }
                            }

                            // R2-M3: Atomic commit/cancel point AFTER all AX work succeeded!
                            if !handshake.try_commit() {
                                unsafe {
                                    CFRelease(obs_raw.cast::<c_void>());
                                }
                                let rb_ok = try_rollback(win_cf.as_ptr().cast_mut(), suppressor);
                                return Err(AttachError {
                                    message: "Attach rolled back after caller timeout.".to_string(),
                                    host_untouched_or_rolled_back: rb_ok,
                                });
                            }

                            let new_obs = ActiveAxObserver {
                                observer: obs_raw,
                                app_el: app_cf,
                                win_el: win_cf,
                                pid: window.pid,
                                window_id: window.window_id,
                                host_label: window.display_label(),
                                record: record.clone(),
                                current_live_frame: observed,
                                user_repositioned: false,
                                desired_sidebar_width,
                                suspended: None,
                                pending_unverified_resize_deadline_ms: None,
                            };

                            if reply.send(Ok((record, aligned_comp))).is_err() {
                                let rb_ok =
                                    try_rollback(new_obs.win_el.as_ptr().cast_mut(), suppressor);
                                drop(new_obs);
                                return Err(AttachError {
                                    message: "Attach reply channel closed; rolled back."
                                        .to_string(),
                                    host_untouched_or_rolled_back: rb_ok,
                                });
                            }

                            if let Some(mut old) = active.take() {
                                old.remove_from_runloop(self.runloop);
                                deferred_drop_observers.push(old);
                            }
                            let obs_src = unsafe { AXObserverGetRunLoopSource(new_obs.observer) };
                            if !obs_src.is_null() {
                                unsafe {
                                    CFRunLoopAddSource(
                                        self.runloop,
                                        obs_src,
                                        kCFRunLoopDefaultMode,
                                    );
                                }
                            }
                            *active = Some(new_obs);
                            // Reply already delivered cleanly above.
                            Err(AttachError::clean(String::new()))
                        })();

                        if let Err(err) = res
                            && !err.message.is_empty()
                        {
                            let _ = reply.send(Err(err));
                        }
                    }
                    WorkerCmd::SetCollapsed {
                        collapsed,
                        expand_plan,
                        handshake,
                        reply,
                    } => {
                        if handshake.is_cancelled() {
                            continue;
                        }
                        // R3-L1: Clear any stale queued split-divider resize before collapsing!
                        let _ = self
                            .shared
                            .resize_queue
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .take_latest();
                        let res = (|| -> SetCollapsedReply {
                            let Some(obs) = active.as_mut() else {
                                let disp = displays
                                    .first()
                                    .cloned()
                                    .unwrap_or_else(DisplayInfo::fallback_primary);
                                return Ok((
                                    compute_sliver_frame(None, DockMode::Floating, &disp),
                                    disp.visible_frame,
                                    None,
                                ));
                            };
                            let disp = displays
                                .iter()
                                .find(|d| d.display_id == obs.record.display_id)
                                .or_else(|| displays.first())
                                .cloned()
                                .unwrap_or_else(DisplayInfo::fallback_primary);
                            if collapsed {
                                // R4-M2: Refuse collapse if the host is suspended (full-screen or
                                // hidden/Stage Managed) so `collapsed = true` is NEVER saved over
                                // a still-shrunk host!
                                if obs.suspended.is_some() {
                                    return Err(AttachError::clean(
                                        "Cannot collapse while host window is full-screen or hidden; recovery record preserved."
                                            .to_string(),
                                    ));
                                }
                                // R2-H2 + R3-A: Propagate AX read/write & convergence failures!
                                let cur = ax_read_frame_status(obs.win_el.as_ptr().cast_mut())
                                    .map_err(|rc| {
                                        AttachError::clean(format!(
                                            "Failed reading host window frame before collapse (AXError {rc}); staying expanded."
                                        ))
                                    })?;
                                let cur_disp = find_display_for_rect(cur, displays)
                                    .cloned()
                                    .unwrap_or_else(|| disp.clone());
                                let is_fs =
                                    ax_read_bool(obs.win_el.as_ptr().cast_mut(), "AXFullScreen")
                                        .unwrap_or(false)
                                        || cur.approx_eq(cur_disp.frame, 6.0, 6.0);
                                let is_min =
                                    ax_read_bool(obs.win_el.as_ptr().cast_mut(), "AXMinimized")
                                        .unwrap_or(false);
                                let onscreen = is_window_onscreen_cg(obs.window_id);
                                // R3-L1 + R4-M2: Honor the 2000ms pending-unverified-resize window
                                // and refuse collapse while host is full-screen/minimized/offscreen!
                                let pending_unverified = obs
                                    .pending_unverified_resize_deadline_ms
                                    .is_some_and(|dl| now_ms() <= dl);
                                let restored_host = match classify_collapse_action(
                                    obs.suspended,
                                    is_fs,
                                    is_min,
                                    onscreen,
                                    cur,
                                    &obs.record,
                                    obs.user_repositioned,
                                    pending_unverified,
                                ) {
                                    CollapseDecision::RefuseHostUnavailable => {
                                        return Err(AttachError::clean(
                                            "Cannot collapse while host window is full-screen or hidden; recovery record preserved."
                                                .to_string(),
                                        ));
                                    }
                                    CollapseDecision::RestoreAndCollapse => true,
                                    CollapseDecision::CollapseWithoutRestore => false,
                                };
                                let observed = if restored_host {
                                    suppressor.arm(obs.record.original_frame, now_ms());
                                    match ax_set_frame_verified(
                                        obs.win_el.as_ptr().cast_mut(),
                                        obs.record.original_frame,
                                    ) {
                                        Ok(r) => {
                                            suppressor.record_post_snap(r, now_ms());
                                            r
                                        }
                                        Err(err) => {
                                            // Claude M1 + Astra H4: Attempt rollback to `cur`!
                                            // If rollback succeeds, host is cleanly back at `cur`;
                                            // if rollback fails, record live/unobserved frame &
                                            // clear `user_repositioned` so later Detach does NOT
                                            // misclassify the partial frame as `SkippedUserMoved`!
                                            suppressor.arm(cur, now_ms());
                                            let rb_ok = ax_set_frame_verified(
                                                obs.win_el.as_ptr().cast_mut(),
                                                cur,
                                            )
                                            .is_ok();
                                            if rb_ok {
                                                suppressor.record_post_snap(cur, now_ms());
                                                return Err(AttachError::clean(format!(
                                                    "Could not restore host window frame on collapse ({err}); rolled back cleanly."
                                                )));
                                            }
                                            let cur_live =
                                                ax_read_frame(obs.win_el.as_ptr().cast_mut())
                                                    .unwrap_or(ScreenRect::new(0.0, 0.0, 0.0, 0.0));
                                            obs.record.last_observed_frame = cur_live;
                                            obs.record.user_repositioned = false;
                                            obs.current_live_frame =
                                                if cur_live.is_valid() { cur_live } else { cur };
                                            obs.user_repositioned = false;
                                            return Err(AttachError::unverified(format!(
                                                "Collapse restore failed ({err}) and rollback was unverified (recovery record preserved)."
                                            )));
                                        }
                                    }
                                } else {
                                    cur
                                };
                                // R3-L7: If commit lost to caller timeout, roll host back to `cur`
                                // so host & expanded sidebar stay synchronized!
                                if !handshake.try_commit() {
                                    if restored_host && cur.is_valid() {
                                        suppressor.arm(cur, now_ms());
                                        let rb_ok = ax_set_frame_verified(
                                            obs.win_el.as_ptr().cast_mut(),
                                            cur,
                                        )
                                        .is_ok();
                                        if rb_ok {
                                            return Err(AttachError::clean(
                                                "Collapse rolled back after caller timeout."
                                                    .to_string(),
                                            ));
                                        }
                                        let cur_live =
                                            ax_read_frame(obs.win_el.as_ptr().cast_mut())
                                                .unwrap_or(ScreenRect::new(0.0, 0.0, 0.0, 0.0));
                                        obs.record.last_observed_frame = cur_live;
                                        obs.record.user_repositioned = false;
                                        obs.user_repositioned = false;
                                    }
                                    return Err(AttachError::unverified(
                                        "Collapse rolled back after caller timeout.",
                                    ));
                                }
                                if restored_host {
                                    obs.record.last_observed_frame = observed;
                                }
                                obs.record.collapsed = true;
                                obs.current_live_frame = observed;
                                obs.pending_unverified_resize_deadline_ms = None;
                                Ok((
                                    compute_sliver_frame(Some(observed), obs.record.side, &disp),
                                    observed,
                                    Some(obs.record.clone()),
                                ))
                            } else {
                                // H7 + R4-M1: Use pre-persisted fresh `original_frame` + `plan`
                                // saved atomically BEFORE shrinking, and verify rollback on ANY
                                // error so `collapsed=true` is NEVER saved over a still-shrunk host!
                                let (mut next_rec, plan) = if let Some((r, p)) = expand_plan {
                                    (r, p)
                                } else {
                                    let cur = ax_read_frame_status(obs.win_el.as_ptr().cast_mut())
                                        .map_err(|rc| {
                                            AttachError::clean(format!(
                                                "Failed reading host frame before expand (AXError {rc})."
                                            ))
                                        })?;
                                    let cur_disp = find_display_for_rect(cur, displays)
                                        .cloned()
                                        .unwrap_or(disp.clone());
                                    let p = compute_docked_layout(
                                        cur,
                                        obs.record.side,
                                        obs.desired_sidebar_width,
                                        &cur_disp,
                                    );
                                    let r = build_expand_staging_record(
                                        &obs.record,
                                        cur,
                                        &p,
                                        cur_disp.display_id,
                                        obs.record.docking_gen.saturating_add(1),
                                    );
                                    (r, p)
                                };
                                let rb_expand = |win_el: AXUIElementRef,
                                                 sup: &mut SelfEventSuppressor|
                                 -> bool {
                                    if !plan.host_was_resized || !next_rec.original_frame.is_valid()
                                    {
                                        return true;
                                    }
                                    sup.arm(next_rec.original_frame, now_ms());
                                    ax_set_frame_verified(win_el, next_rec.original_frame).is_ok()
                                };
                                let observed = if plan.host_was_resized {
                                    suppressor.arm(plan.host_frame, now_ms());
                                    // Astra H4: Require verified convergence on expand too!
                                    match ax_set_frame_verified(
                                        obs.win_el.as_ptr().cast_mut(),
                                        plan.host_frame,
                                    ) {
                                        Ok(r) => {
                                            suppressor.record_post_snap(r, now_ms());
                                            r
                                        }
                                        Err(err) => {
                                            let rb_ok = rb_expand(
                                                obs.win_el.as_ptr().cast_mut(),
                                                suppressor,
                                            );
                                            if !rb_ok {
                                                // R5-M1: Adopt staged record & clear user_repositioned
                                                // so subsequent Detach/Quit restores original_frame!
                                                let cur_live =
                                                    ax_read_frame(obs.win_el.as_ptr().cast_mut())
                                                        .unwrap_or(ScreenRect::new(
                                                            0.0, 0.0, 0.0, 0.0,
                                                        ));
                                                next_rec.last_observed_frame = cur_live;
                                                obs.record = next_rec;
                                                obs.current_live_frame = if cur_live.is_valid() {
                                                    cur_live
                                                } else {
                                                    plan.host_frame
                                                };
                                                obs.user_repositioned = false;
                                            }
                                            return Err(AttachError {
                                                message: if rb_ok {
                                                    err
                                                } else {
                                                    format!(
                                                        "{err}; host rollback unverified (recovery record preserved)."
                                                    )
                                                },
                                                host_untouched_or_rolled_back: rb_ok,
                                            });
                                        }
                                    }
                                } else {
                                    // R5-Low1 + R6: Read real live frame instead of original_frame;
                                    // return `unverified` on read failure so an expand retry never
                                    // discards a preserved recovery record!
                                    ax_read_frame_status(obs.win_el.as_ptr().cast_mut()).map_err(
                                        |rc| {
                                            AttachError::unverified(format!(
                                                "Failed reading live host frame on expand (AXError {rc})."
                                            ))
                                        },
                                    )?
                                };
                                // R2-M3 + R4-M1 + R5-M1: Atomic commit/cancel check AFTER shrinking!
                                if !handshake.try_commit() {
                                    let rb_ok =
                                        rb_expand(obs.win_el.as_ptr().cast_mut(), suppressor);
                                    if !rb_ok {
                                        let cur_live =
                                            ax_read_frame(obs.win_el.as_ptr().cast_mut())
                                                .unwrap_or(observed);
                                        next_rec.last_observed_frame = cur_live;
                                        obs.record = next_rec;
                                        obs.current_live_frame = cur_live;
                                        obs.user_repositioned = false;
                                    }
                                    return Err(AttachError {
                                        message: "Expand rolled back after timeout.".to_string(),
                                        host_untouched_or_rolled_back: rb_ok,
                                    });
                                }
                                let cur_disp = find_display_for_rect(observed, displays)
                                    .cloned()
                                    .unwrap_or(disp);
                                next_rec.display_id = cur_disp.display_id;
                                next_rec.last_observed_frame = observed;
                                next_rec.collapsed = false;
                                next_rec.user_repositioned = false;
                                let aligned = align_companion_to_observed_host(
                                    observed,
                                    obs.record.side,
                                    obs.desired_sidebar_width,
                                    &cur_disp,
                                );
                                if reply
                                    .send(Ok((aligned, observed, Some(next_rec.clone()))))
                                    .is_err()
                                {
                                    let rb_ok =
                                        rb_expand(obs.win_el.as_ptr().cast_mut(), suppressor);
                                    if !rb_ok {
                                        let cur_live =
                                            ax_read_frame(obs.win_el.as_ptr().cast_mut())
                                                .unwrap_or(observed);
                                        next_rec.last_observed_frame = cur_live;
                                        obs.record = next_rec;
                                        obs.current_live_frame = cur_live;
                                        obs.user_repositioned = false;
                                    }
                                    return Err(AttachError {
                                        message: "Expand reply channel closed; rolled back."
                                            .to_string(),
                                        host_untouched_or_rolled_back: rb_ok,
                                    });
                                }
                                obs.record = next_rec;
                                obs.record.user_repositioned = false;
                                obs.current_live_frame = observed;
                                obs.user_repositioned = false;
                                obs.pending_unverified_resize_deadline_ms = None;
                                Err(AttachError::clean(String::new()))
                            }
                        })();
                        match res {
                            Ok(val) => {
                                let _ = reply.send(Ok(val));
                            }
                            Err(err) if !err.message.is_empty() => {
                                let _ = reply.send(Err(err));
                            }
                            Err(_) => {}
                        }
                    }
                    WorkerCmd::Detach {
                        restore_frame,
                        fallback_record,
                        gui_apps,
                        cancelled,
                        reply,
                    } => {
                        if cancelled.load(Ordering::Acquire) {
                            continue;
                        }
                        // R3-L1: Clear any stale queued split-divider resize on detach!
                        let _ = self
                            .shared
                            .resize_queue
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .take_latest();
                        // R2-H2 + R2-M1 + R3-A + Claude H1: Verified restore or explicit Err
                        // preserving record! If a prior detach timed out after taking `active`,
                        // NEVER return a fake `Ok(WindowGone)` while `fallback_record`'s window
                        // is still alive — restore from `fallback_record` or preserve it on Err!
                        let outcome = if let Some(mut obs) = active.take() {
                            obs.remove_from_runloop(self.runloop);
                            let res = if !restore_frame
                                || obs.record.collapsed
                                || !obs.record.original_frame.is_valid()
                            {
                                Ok(RestoreOutcome::SkippedUserMoved)
                            } else if obs.suspended.is_some() {
                                // R2-M1: Host is currently full-screen or hidden/Stage Managed —
                                // do NOT treat full-screen geometry as a user move or delete
                                // `managed_dock`! Preserve it for manual recovery on exit.
                                Ok(RestoreOutcome::DeferredNotRestorableNow)
                            } else if !ax_is_trusted() {
                                Err(
                                    "Accessibility permission unavailable; could not restore host window frame (recovery record preserved)."
                                        .to_string(),
                                )
                            } else {
                                match ax_read_frame_status(obs.win_el.as_ptr().cast_mut()) {
                                    Ok(cur) => {
                                        let disp = find_display_for_rect(cur, displays)
                                            .cloned()
                                            .unwrap_or_else(DisplayInfo::fallback_primary);
                                        let is_fs = ax_read_bool(
                                            obs.win_el.as_ptr().cast_mut(),
                                            "AXFullScreen",
                                        )
                                        .unwrap_or(false)
                                            || cur.approx_eq(disp.frame, 6.0, 6.0);
                                        let is_min = ax_read_bool(
                                            obs.win_el.as_ptr().cast_mut(),
                                            "AXMinimized",
                                        )
                                        .unwrap_or(false);
                                        let onscreen = is_window_onscreen_cg(obs.window_id);
                                        let pending_unverified = obs
                                            .pending_unverified_resize_deadline_ms
                                            .is_some_and(|dl| now_ms() <= dl);
                                        match classify_detach_action(
                                            restore_frame,
                                            obs.suspended,
                                            is_fs,
                                            is_min,
                                            onscreen,
                                            cur,
                                            &obs.record,
                                            obs.user_repositioned,
                                            pending_unverified,
                                        ) {
                                            DetachDecision::RestoreOriginal => {
                                                ax_set_frame_verified(
                                                    obs.win_el.as_ptr().cast_mut(),
                                                    obs.record.original_frame,
                                                )
                                                .map(|_| RestoreOutcome::Restored)
                                                .map_err(|err| {
                                                    format!(
                                                        "Failed to restore host window frame on detach ({err}); recovery record preserved."
                                                    )
                                                })
                                            }
                                            DetachDecision::DeferredNotRestorableNow => {
                                                Ok(RestoreOutcome::DeferredNotRestorableNow)
                                            }
                                            DetachDecision::SkippedUserMoved => {
                                                Ok(RestoreOutcome::SkippedUserMoved)
                                            }
                                        }
                                    }
                                    Err(K_AX_ERROR_INVALID_UI_ELEMENT)
                                        if !is_window_present_in_cg_all_for_pid(
                                            obs.window_id,
                                            obs.pid,
                                            obs.record.pid_start_time,
                                        ) =>
                                    {
                                        Ok(RestoreOutcome::WindowGone)
                                    }
                                    Err(rc) => Err(format!(
                                        "Could not read host frame on detach (AXError {rc}); recovery record preserved."
                                    )),
                                }
                            };
                            deferred_drop_observers.push(obs);
                            res
                        } else if restore_frame
                            && let Some(rec) = fallback_record
                            && !rec.collapsed
                            && rec.original_frame.is_valid()
                        {
                            // Claude H1 + R2-M1: Retry after a timed-out detach (observer already
                            // taken) — verify via CG + AX before clearing, deferring, or restoring!
                            if !is_window_present_in_cg_all_for_pid(
                                rec.window_id,
                                rec.pid,
                                rec.pid_start_time,
                            ) {
                                Ok(RestoreOutcome::WindowGone)
                            } else if !ax_is_trusted() {
                                Err(
                                    "Accessibility permission unavailable on detach retry; recovery record preserved."
                                        .to_string(),
                                )
                            } else {
                                let all_live = enumerate_os_windows(
                                    displays,
                                    &gui_apps,
                                    true,
                                    false,
                                    Some(rec.pid),
                                    &[cancelled.as_ref(), &self.shared.stopping],
                                    Some(Instant::now() + ENUMERATE_AX_BUDGET),
                                );
                                match all_live {
                                    None => Err(
                                        "Could not inspect host windows on detach retry; recovery record preserved."
                                            .to_string(),
                                    ),
                                    Some(wins) => match classify_detach_retry_decision(&rec, &wins)
                                    {
                                        DetachRetryDecision::WindowGone => {
                                            Ok(RestoreOutcome::WindowGone)
                                        }
                                        DetachRetryDecision::DeferredNotRestorableNow => {
                                            Ok(RestoreOutcome::DeferredNotRestorableNow)
                                        }
                                        DetachRetryDecision::SkippedUserMoved => {
                                            Ok(RestoreOutcome::SkippedUserMoved)
                                        }
                                        DetachRetryDecision::AutoRestore {
                                            window_id,
                                            pid,
                                            restore_frame: orig,
                                        } => {
                                            let fb = wins
                                                .iter()
                                                .find(|w| w.window_id == window_id && w.pid == pid)
                                                .map(|w| w.frame);
                                            (|| -> Result<RestoreOutcome, String> {
                                                let app_cf = ax_create_app(pid).ok_or_else(|| {
                                                    "Could not open app AX handle on detach retry; recovery record preserved."
                                                        .to_string()
                                                })?;
                                                let win_cf = ax_find_window(
                                                    app_cf.as_ptr().cast_mut(),
                                                    window_id,
                                                    fb,
                                                )
                                                .ok_or_else(|| {
                                                    "Could not locate host window on detach retry; recovery record preserved."
                                                        .to_string()
                                                })?;
                                                let fresh = ax_read_frame_status(
                                                    win_cf.as_ptr().cast_mut(),
                                                )
                                                .map_err(|rc| {
                                                    format!(
                                                        "Could not read live frame on detach retry (AXError {rc}); recovery record preserved."
                                                    )
                                                })?;
                                                let disp = find_display_for_rect(fresh, displays)
                                                    .cloned()
                                                    .unwrap_or_else(DisplayInfo::fallback_primary);
                                                let is_fs = ax_read_bool(
                                                    win_cf.as_ptr().cast_mut(),
                                                    "AXFullScreen",
                                                )
                                                .unwrap_or(false)
                                                    || fresh.approx_eq(disp.frame, 6.0, 6.0);
                                                let is_min = ax_read_bool(
                                                    win_cf.as_ptr().cast_mut(),
                                                    "AXMinimized",
                                                )
                                                .unwrap_or(false);
                                                if is_fs
                                                    || is_min
                                                    || !is_window_onscreen_cg(window_id)
                                                {
                                                    return Ok(
                                                        RestoreOutcome::DeferredNotRestorableNow,
                                                    );
                                                }
                                                if !host_matches_managed_frame(fresh, &rec, false) {
                                                    return Ok(RestoreOutcome::SkippedUserMoved);
                                                }
                                                ax_set_frame_verified(
                                                    win_cf.as_ptr().cast_mut(),
                                                    orig,
                                                )
                                                .map(|_| RestoreOutcome::Restored)
                                                .map_err(|err| {
                                                    format!(
                                                        "Detach retry restore failed ({err}); recovery record preserved."
                                                    )
                                                })
                                            })()
                                        }
                                    },
                                }
                            }
                        } else {
                            Ok(RestoreOutcome::WindowGone)
                        };
                        suppressor.clear();
                        let _ = reply.send(outcome);
                    }
                    WorkerCmd::RestoreRecord {
                        record,
                        force,
                        gui_apps,
                        cancelled,
                        reply,
                    } => {
                        if cancelled.load(Ordering::Acquire) {
                            continue;
                        }
                        // R2-H2 + R2-H3 + R3-A + R3-D + R3-L4 + Astra B2: Query ONLY `record.pid`
                        // for AX metadata, require exact PID & valid non-zero `pid_start_time`,
                        // fail closed on null CG list or ambiguous window resolution, and verify
                        // fresh live AX geometry immediately before mutating!
                        let res = (|| -> Result<RestoreOutcome, String> {
                            if record.pid == 0 || record.pid_start_time <= 0 {
                                return Ok(RestoreOutcome::WindowGone);
                            }
                            let trusted = ax_is_trusted();
                            let all_live = enumerate_os_windows(
                                displays,
                                &gui_apps,
                                trusted,
                                false,
                                Some(record.pid),
                                &[cancelled.as_ref(), &self.shared.stopping],
                                Some(Instant::now() + ENUMERATE_AX_BUDGET),
                            )
                            .ok_or_else(|| {
                                "CGWindowListCopyWindowInfo failed during recovery; keeping recovery record."
                                    .to_string()
                            })?;
                            let matched_win = all_live.iter().find(|w| {
                                w.window_id == record.window_id
                                    && w.pid == record.pid
                                    && w.pid_start_time > 0
                                    && w.app_id_matches(&record.app_id)
                                    && (w.pid_start_time - record.pid_start_time).abs() <= 2
                            });

                            let Some(win) = matched_win else {
                                return Ok(RestoreOutcome::WindowGone);
                            };

                            if !trusted {
                                return Err(
                                    "Accessibility permission required to restore previous host window frame."
                                        .to_string(),
                                );
                            }

                            if force {
                                if !win.is_onscreen || win.is_minimized {
                                    return Err(format!(
                                        "{} is minimized, hidden, or on another Space; bring it on-screen and try Restore again.",
                                        win.app_name
                                    ));
                                }
                            } else {
                                match classify_recovery(
                                    &record,
                                    &all_live,
                                    &AccessibilityTrust::Trusted,
                                ) {
                                    RecoveryDecision::AutoRestore { .. } => {}
                                    RecoveryDecision::ManualRecoveryOnly { reason, record } => {
                                        let _ = self.shared.events_tx.send(
                                            DockEvent::ManualRecoverySuggested {
                                                reason,
                                                record: *record,
                                            },
                                        );
                                        return Ok(RestoreOutcome::SkippedUserMoved);
                                    }
                                    RecoveryDecision::WindowGone => {
                                        return Ok(RestoreOutcome::WindowGone);
                                    }
                                }
                            }

                            if cancelled.load(Ordering::Acquire)
                                || self.shared.stopping.load(Ordering::Acquire)
                            {
                                return Err("Restore cancelled after timeout.".to_string());
                            }

                            let app_cf = ax_create_app(win.pid).ok_or_else(|| {
                                format!(
                                    "Accessibility app handle failed for {}; keeping recovery record.",
                                    win.app_name
                                )
                            })?;
                            let win_cf = ax_find_window(
                                app_cf.as_ptr().cast_mut(),
                                win.window_id,
                                Some(win.frame),
                            )
                            .ok_or_else(|| {
                                format!(
                                    "Could not uniquely locate {} window #{} via Accessibility; keeping recovery record.",
                                    win.app_name, win.window_id
                                )
                            })?;
                            // Astra B2: Re-read fresh AX geometry on the resolved element right
                            // before mutating so automatic recovery NEVER moves a window whose
                            // geometry changed between enumeration and AX write!
                            if !force {
                                let fresh_ax =
                                    ax_read_frame_status(win_cf.as_ptr().cast_mut()).map_err(
                                        |rc| {
                                            format!(
                                                "Could not verify fresh frame for {} before restore (AXError {rc}); keeping recovery record.",
                                                win.app_name
                                            )
                                        },
                                    )?;
                                if !host_matches_managed_frame(fresh_ax, &record, false) {
                                    let _ = self.shared.events_tx.send(
                                        DockEvent::ManualRecoverySuggested {
                                            reason: format!(
                                                "{} moved before automatic recovery; keeping your current layout.",
                                                win.app_name
                                            ),
                                            record: record.clone(),
                                        },
                                    );
                                    return Ok(RestoreOutcome::SkippedUserMoved);
                                }
                            }
                            ax_set_frame_verified(
                                win_cf.as_ptr().cast_mut(),
                                record.original_frame,
                            )?;
                            Ok(RestoreOutcome::Restored)
                        })();
                        let _ = reply.send(res);
                    }
                    WorkerCmd::ApplyLayout {
                        layout,
                        plan,
                        cancelled,
                        reply,
                    } => {
                        if cancelled.load(Ordering::Acquire)
                            || self.shared.stopping.load(Ordering::Acquire)
                        {
                            continue;
                        }
                        let mut placed = 0usize;
                        let total = layout.slots.len();
                        for p in &plan.placements {
                            if cancelled.load(Ordering::Acquire)
                                || self.shared.stopping.load(Ordering::Acquire)
                            {
                                break;
                            }
                            if let Some(app_cf) = ax_create_app(p.pid)
                                && let Some(win_cf) =
                                    ax_find_window(app_cf.as_ptr().cast_mut(), p.window_id, None)
                                // R2-L5: Verify each placement actually converged before counting!
                                && ax_set_frame_verified(
                                    win_cf.as_ptr().cast_mut(),
                                    p.target_frame,
                                )
                                .is_ok()
                            {
                                placed += 1;
                            }
                        }
                        let _ = self.shared.events_tx.send(DockEvent::LayoutApplied {
                            layout_name: layout.name,
                            placed,
                            total,
                            unmatched: plan.unmatched_slots,
                            bound_group_id: layout.bound_group_id,
                        });
                        let _ = reply.send(Ok((placed, total)));
                    }
                    WorkerCmd::RaiseWindow {
                        pid,
                        window_id_hint,
                        title_hint,
                        reply,
                    } => {
                        let raised =
                            raise_ax_window_for_pid(pid, window_id_hint, title_hint.as_deref());
                        let _ = reply.send(raised);
                    }
                    WorkerCmd::Shutdown => {
                        if let Some(mut obs) = active.take() {
                            obs.remove_from_runloop(self.runloop);
                        }
                        deferred_drop_observers.clear();
                        self.shared.stopping.store(true, Ordering::Release);
                        unsafe {
                            CFRunLoopStop(self.runloop);
                        }
                        return;
                    }
                }
            }

            // Drain latest coalesced split-divider resize request (`M4.5b-02`, `M4.5b-03`).
            let latest_resize = self
                .shared
                .resize_queue
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take_latest();
            if let Some(req) = latest_resize {
                if let Some(obs) = active.as_mut()
                    && !obs.record.collapsed
                    && obs.pid == req.pid
                    && obs.window_id == req.window_id
                {
                    suppressor.arm(req.target_host_frame, now_ms());
                    match ax_set_frame(obs.win_el.as_ptr().cast_mut(), req.target_host_frame) {
                        Ok(observed) => {
                            suppressor.record_post_snap(observed, now_ms());
                            let disp = find_display_for_rect(observed, displays)
                                .cloned()
                                .unwrap_or_else(DisplayInfo::fallback_primary);
                            let aligned_comp = align_companion_to_observed_host(
                                observed,
                                req.side,
                                req.desired_sidebar_width,
                                &disp,
                            );
                            obs.desired_sidebar_width = aligned_comp.width;
                            obs.record.display_id = disp.display_id;
                            obs.current_live_frame = observed;
                            obs.record.last_applied_frame = req.target_host_frame;
                            if !obs.user_repositioned {
                                obs.record.last_observed_frame = observed;
                            }
                            obs.record.docking_gen = req.docking_gen;
                            obs.pending_unverified_resize_deadline_ms = None;
                            let _ = self.shared.events_tx.send(DockEvent::ResizeApplied {
                                window_id: obs.window_id,
                                docking_gen: req.docking_gen,
                                target_host_frame: req.target_host_frame,
                                observed_host_frame: observed,
                                companion_frame: aligned_comp,
                                display_id: disp.display_id,
                                user_repositioned: obs.user_repositioned,
                            });
                        }
                        Err(err) => {
                            // R2-H1 + Astra H3: Read back live frame, preserve `original_frame`,
                            // keep `user_repositioned == false` if it was false before, realign
                            // Companion, and arm an unverified-resize window if readback also fails!
                            let live_readback = ax_read_frame(obs.win_el.as_ptr().cast_mut());
                            let (observed, aligned_comp, display_id) =
                                reconcile_failed_split_resize(
                                    &mut obs.record,
                                    &mut obs.current_live_frame,
                                    obs.user_repositioned,
                                    req.target_host_frame,
                                    req.side,
                                    req.desired_sidebar_width,
                                    req.docking_gen,
                                    live_readback,
                                    displays,
                                );
                            if observed.is_valid() {
                                suppressor.record_post_snap(observed, now_ms());
                                if let Some(cf) = aligned_comp {
                                    obs.desired_sidebar_width = cf.width;
                                }
                                obs.pending_unverified_resize_deadline_ms = None;
                            } else {
                                obs.pending_unverified_resize_deadline_ms =
                                    Some(now_ms().saturating_add(2000));
                            }
                            let _ = self.shared.events_tx.send(DockEvent::ResizeFailed {
                                window_id: obs.window_id,
                                docking_gen: req.docking_gen,
                                target_host_frame: req.target_host_frame,
                                observed_host_frame: observed,
                                companion_frame: aligned_comp,
                                display_id,
                                user_repositioned: obs.user_repositioned,
                                observer_active: true,
                                reason: err,
                            });
                        }
                    }
                } else {
                    // R2-L3 + R3-L1: Emit ResizeFailed with `observer_active: false` so UI warns
                    // WITHOUT blanking `last_observed_frame` needed by a pending detach retry!
                    let _ = self.shared.events_tx.send(DockEvent::ResizeFailed {
                        window_id: req.window_id,
                        docking_gen: req.docking_gen,
                        target_host_frame: req.target_host_frame,
                        observed_host_frame: ScreenRect::new(0.0, 0.0, 0.0, 0.0),
                        companion_frame: None,
                        display_id: None,
                        user_repositioned: false,
                        observer_active: false,
                        reason: "Host dock observer is no longer active for this window"
                            .to_string(),
                    });
                }
            }
        }
    }

    fn is_window_present_in_cg_all(window_id: u32) -> bool {
        let arr_raw =
            unsafe { CGWindowListCopyWindowInfo(K_CG_WINDOW_LIST_EXCLUDE_DESKTOP_ELEMENTS, 0) };
        let Some(arr) = CfOwned::from_raw(arr_raw) else {
            return true;
        };
        let count = unsafe { CFArrayGetCount(arr.as_ptr()) };
        for idx in 0..count {
            let dict = unsafe { CFArrayGetValueAtIndex(arr.as_ptr(), idx) };
            if !dict.is_null() && cf_dict_u32(dict, "kCGWindowNumber") == Some(window_id) {
                return true;
            }
        }
        false
    }

    fn is_window_present_in_cg_all_for_pid(
        window_id: u32,
        expected_pid: u32,
        expected_start_time: i64,
    ) -> bool {
        let arr_raw =
            unsafe { CGWindowListCopyWindowInfo(K_CG_WINDOW_LIST_EXCLUDE_DESKTOP_ELEMENTS, 0) };
        let Some(arr) = CfOwned::from_raw(arr_raw) else {
            return true;
        };
        let count = unsafe { CFArrayGetCount(arr.as_ptr()) };
        for idx in 0..count {
            let dict = unsafe { CFArrayGetValueAtIndex(arr.as_ptr(), idx) };
            if dict.is_null() {
                continue;
            }
            if cf_dict_u32(dict, "kCGWindowNumber") == Some(window_id)
                && cf_dict_u32(dict, "kCGWindowOwnerPID") == Some(expected_pid)
            {
                if expected_start_time == 0 {
                    return true;
                }
                if sysctl_proc_info(expected_pid)
                    .is_some_and(|(_, st, _)| (st - expected_start_time).abs() <= 2)
                {
                    return true;
                }
            }
        }
        false
    }

    fn is_window_onscreen_cg(window_id: u32) -> bool {
        let arr_raw = unsafe {
            CGWindowListCopyWindowInfo(
                K_CG_WINDOW_LIST_OPTION_ON_SCREEN_ONLY | K_CG_WINDOW_LIST_EXCLUDE_DESKTOP_ELEMENTS,
                0,
            )
        };
        let Some(arr) = CfOwned::from_raw(arr_raw) else {
            return true;
        };
        let count = unsafe { CFArrayGetCount(arr.as_ptr()) };
        for idx in 0..count {
            let dict = unsafe { CFArrayGetValueAtIndex(arr.as_ptr(), idx) };
            if !dict.is_null() && cf_dict_u32(dict, "kCGWindowNumber") == Some(window_id) {
                return true;
            }
        }
        false
    }

    fn is_generic_term_program_hint(hint: &str) -> bool {
        matches!(
            hint.trim().to_ascii_lowercase().as_str(),
            "" | "apple_terminal" | "iterm.app" | "ghostty" | "wezterm" | "cmux" | "rex"
        )
    }

    /// Raises an exact matching window via AX ONLY when a numeric CG `window_id_hint` or a
    /// non-generic specific `title_hint` matches (`H9`, `L3`). Never guesses window[0] and
    /// falsely claims exact window raise!
    fn raise_ax_window_for_pid(
        pid: u32,
        window_id_hint: Option<u32>,
        title_hint: Option<&str>,
    ) -> bool {
        if !ax_is_trusted() {
            return false;
        }
        let specific_title = title_hint
            .map(str::trim)
            .filter(|s| !is_generic_term_program_hint(s));
        if window_id_hint.is_none() && specific_title.is_none() {
            return false;
        }
        let Some(app_cf) = ax_create_app(pid) else {
            return false;
        };
        let target_win = window_id_hint
            .and_then(|wid| ax_find_window(app_cf.as_ptr().cast_mut(), wid, None))
            .or_else(|| {
                let th = specific_title?;
                let wins_cf = ax_copy_attr(app_cf.as_ptr().cast_mut(), "AXWindows")?;
                if !cf_is_array(wins_cf.as_ptr()) {
                    return None;
                }
                let count = unsafe { CFArrayGetCount(wins_cf.as_ptr()) };
                for idx in 0..count {
                    let wp = unsafe { CFArrayGetValueAtIndex(wins_cf.as_ptr(), idx) };
                    if wp.is_null() {
                        continue;
                    }
                    unsafe {
                        let _ = AXUIElementSetMessagingTimeout(wp.cast_mut(), AX_TIMEOUT_SECS);
                    }
                    if let Some(t) = ax_copy_attr(wp.cast_mut(), "AXTitle")
                        .and_then(|c| cf_string_to_rust(c.as_ptr()))
                        && t.to_ascii_lowercase().contains(&th.to_ascii_lowercase())
                    {
                        return CfOwned::from_raw(unsafe { CFRetain(wp) });
                    }
                }
                None
            });

        let Some(win_cf) = target_win else {
            return false;
        };
        let mut ok = false;
        if let Some(main_key) = cf_str("AXMain") {
            let rc = unsafe {
                AXUIElementSetAttributeValue(
                    win_cf.as_ptr().cast_mut(),
                    main_key.as_ptr(),
                    kCFBooleanTrue,
                )
            };
            if rc == K_AX_ERROR_SUCCESS {
                ok = true;
            }
        }
        if let Some(raise_action) = cf_str("AXRaise") {
            let rc = unsafe {
                AXUIElementPerformAction(win_cf.as_ptr().cast_mut(), raise_action.as_ptr())
            };
            if rc == K_AX_ERROR_SUCCESS {
                ok = true;
            }
        }
        ok
    }

    extern "C" fn source_perform_callback(info: *mut c_void) {
        if info.is_null() {
            return;
        }
        let ctx = unsafe { &*info.cast::<WorkerContext>() };
        ctx.drain_commands_and_resizes();
    }

    extern "C" fn watchdog_timer_callback(_timer: CFRunLoopTimerRef, info: *mut c_void) {
        if info.is_null() {
            return;
        }
        let ctx = unsafe { &*info.cast::<WorkerContext>() };
        ctx.handle_watchdog_tick();
    }

    extern "C" fn ax_observer_callback(
        _observer: AXObserverRef,
        _element: AXUIElementRef,
        notification: CFStringRef,
        refcon: *mut c_void,
    ) {
        if refcon.is_null() {
            return;
        }
        let Some(notif_name) = cf_string_to_rust(notification) else {
            return;
        };
        let ctx = unsafe { &*refcon.cast::<WorkerContext>() };
        ctx.handle_ax_notification(&notif_name);
    }

    /// Production macOS `AXUIElement` / `AXObserver` / `CGWindowList` docking backend (`M4.5b`).
    pub struct MacOsDockingBackend {
        shared: Arc<WorkerShared>,
        events_rx: Receiver<DockEvent>,
        worker_done_rx: Receiver<()>,
        worker_thread: Option<JoinHandle<()>>,
        status: DockStatus,
        displays: Vec<DisplayInfo>,
        current_stamp: Option<String>,
        last_trusted_stamp: Option<String>,
        active_record: Option<ManagedDockRecord>,
        active_user_repositioned: bool,
        /// Preserved staged expand record after an unverified failed expand; its `original_frame`
        /// is reused on retry ONLY when live `fresh_frame` still matches the staged shrunk or
        /// partial-origin frame (`R5-M1`).
        unverified_expand_record: Option<ManagedDockRecord>,
        last_desired_width: f64,
        frozen_drag: Option<FrozenDragBounds>,
    }

    impl MacOsDockingBackend {
        #[allow(clippy::too_many_lines)]
        pub fn new(last_trusted_stamp: Option<&str>) -> Self {
            let (events_tx, events_rx) = mpsc::channel();
            let shared = Arc::new(WorkerShared {
                runloop_state: Mutex::new(None),
                cmds: Mutex::new(Vec::new()),
                resize_queue: Mutex::new(CoalescedResizeQueue::default()),
                events_tx,
                stopping: AtomicBool::new(false),
            });

            let (ready_tx, ready_rx) = mpsc::sync_channel::<()>(1);
            let (done_tx, worker_done_rx) = mpsc::channel::<()>();
            let shared_bg = Arc::clone(&shared);
            let handle = thread::Builder::new()
                .name("callyard-ax-dock".to_string())
                .spawn(move || {
                    let rl = unsafe { CFRunLoopGetCurrent() };
                    let ctx = Box::new(WorkerContext {
                        shared: Arc::clone(&shared_bg),
                        runloop: rl,
                        inner: RefCell::new(WorkerInner {
                            displays: vec![DisplayInfo::fallback_primary()],
                            active: None,
                            deferred_drop_observers: Vec::new(),
                            suppressor: SelfEventSuppressor::default(),
                            permission_lost_notified: false,
                        }),
                    });
                    let ctx_ptr = Box::into_raw(ctx);

                    let mut src_ctx = CFRunLoopSourceContext {
                        version: 0,
                        info: ctx_ptr.cast::<c_void>(),
                        retain: None,
                        release: None,
                        copy_description: None,
                        equal: None,
                        hash: None,
                        schedule: None,
                        cancel: None,
                        perform: Some(source_perform_callback),
                    };
                    let src =
                        unsafe { CFRunLoopSourceCreate(std::ptr::null(), 0, &raw mut src_ctx) };
                    if !src.is_null() {
                        unsafe {
                            CFRunLoopAddSource(rl, src, kCFRunLoopDefaultMode);
                        }
                    }

                    let mut timer_ctx = CFRunLoopTimerContext {
                        version: 0,
                        info: ctx_ptr.cast::<c_void>(),
                        retain: None,
                        release: None,
                        copy_description: None,
                    };
                    let fire = unsafe { CFAbsoluteTimeGetCurrent() } + WATCHDOG_INTERVAL_SECS;
                    let timer = unsafe {
                        CFRunLoopTimerCreate(
                            std::ptr::null(),
                            fire,
                            WATCHDOG_INTERVAL_SECS,
                            0,
                            0,
                            watchdog_timer_callback,
                            &raw mut timer_ctx,
                        )
                    };
                    if !timer.is_null() {
                        unsafe {
                            CFRunLoopAddTimer(rl, timer, kCFRunLoopDefaultMode);
                        }
                    }

                    {
                        let mut guard = shared_bg
                            .runloop_state
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        if !shared_bg.stopping.load(Ordering::Acquire) {
                            *guard = Some((rl as usize, src as usize));
                        }
                    }
                    let _ = ready_tx.send(());

                    // M6: Guard against `Drop` setting `stopping` before worker reached `CFRunLoopRun`.
                    if !shared_bg.stopping.load(Ordering::Acquire) {
                        unsafe {
                            CFRunLoopRun();
                        }
                    }

                    // M6: Atomically clear runloop pointers under lock BEFORE invalidating/releasing!
                    {
                        let mut guard = shared_bg
                            .runloop_state
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        *guard = None;
                    }
                    if !timer.is_null() {
                        unsafe {
                            CFRunLoopRemoveTimer(rl, timer, kCFRunLoopDefaultMode);
                            CFRunLoopTimerInvalidate(timer);
                            CFRelease(timer.cast::<c_void>());
                        }
                    }
                    if !src.is_null() {
                        unsafe {
                            CFRunLoopRemoveSource(rl, src, kCFRunLoopDefaultMode);
                            CFRunLoopSourceInvalidate(src);
                            CFRelease(src.cast::<c_void>());
                        }
                    }
                    unsafe {
                        drop(Box::from_raw(ctx_ptr));
                    }
                    let _ = done_tx.send(());
                })
                .ok();
            let _ = ready_rx.recv_timeout(Duration::from_millis(500));

            let current_stamp = current_binary_stamp();
            let trust = AccessibilityTrust::classify(
                ax_is_trusted(),
                last_trusted_stamp,
                current_stamp.as_deref(),
            );
            let status = DockStatus {
                supports_magnetic_docking: true,
                trust,
                ..DockStatus::default()
            };

            Self {
                shared,
                events_rx,
                worker_done_rx,
                worker_thread: handle,
                status,
                displays: vec![DisplayInfo::fallback_primary()],
                current_stamp,
                last_trusted_stamp: last_trusted_stamp.map(ToString::to_string),
                active_record: None,
                active_user_repositioned: false,
                unverified_expand_record: None,
                last_desired_width: 380.0,
                frozen_drag: None,
            }
        }

        fn send_cmd(&self, cmd: WorkerCmd) {
            self.shared
                .cmds
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(cmd);
            self.shared.wake();
        }
    }

    impl WindowDockingBackend for MacOsDockingBackend {
        fn status(&self) -> DockStatus {
            self.status.clone()
        }

        fn accessibility_trust(&self) -> AccessibilityTrust {
            self.status.trust.clone()
        }

        fn refresh_trust(&mut self, last_trusted_stamp: Option<&str>) -> AccessibilityTrust {
            if let Some(s) = last_trusted_stamp {
                self.last_trusted_stamp = Some(s.to_string());
            }
            let trust = AccessibilityTrust::classify(
                ax_is_trusted(),
                self.last_trusted_stamp.as_deref(),
                self.current_stamp.as_deref(),
            );
            self.status.trust = trust.clone();
            trust
        }

        fn update_displays(&mut self, displays: Vec<DisplayInfo>) {
            if displays.is_empty() {
                return;
            }
            self.displays.clone_from(&displays);
            self.send_cmd(WorkerCmd::UpdateDisplays(displays));
        }

        /// Offloads AX window metadata enrichment onto the dedicated AX worker thread (`M8`).
        fn enumerate_windows(&mut self) -> Vec<AttachableWindow> {
            let gui_apps = running_gui_apps_snapshot();
            // Never blanket-probe `AXWindows` across every running app during dock picker
            // enumeration: on macOS Tahoe (per-app Protection Override), touching AX on un-targeted
            // background apps fires an "Allow Until Tomorrow" modal for every running harness.
            // `CGWindowListCopyWindowInfo` provides candidate discovery with zero AX prompts, and
            // AX is only touched for the single window the operator explicitly attaches/recovers.
            let enrich = false;
            let cancelled = Arc::new(AtomicBool::new(false));
            let (tx, rx) = mpsc::sync_channel(1);
            self.send_cmd(WorkerCmd::EnumerateWindows {
                gui_apps: gui_apps.clone(),
                enrich_with_ax: enrich,
                cancelled: Arc::clone(&cancelled),
                reply: tx,
            });
            if let Ok(wins) = rx.recv_timeout(WORKER_REPLY_TIMEOUT) {
                wins
            } else {
                cancelled.store(true, Ordering::Release);
                // Non-blocking CGWindowList fallback (zero AX IPC on main thread).
                enumerate_os_windows(&self.displays, &gui_apps, false, true, None, &[], None)
                    .unwrap_or_default()
            }
        }

        #[allow(clippy::too_many_lines)]
        fn attach(
            &mut self,
            window_id: u32,
            side: DockMode,
            desired_sidebar_width: f64,
            recovery_hint: Option<&ManagedDockRecord>,
            before_shrink: &mut dyn FnMut(&ManagedDockRecord) -> Result<(), String>,
        ) -> Result<DockedGeometryPlan, AttachError> {
            self.frozen_drag = None;
            if !side.is_docked() {
                let _ = self
                    .detach_and_restore(true)
                    .map_err(AttachError::unverified)?;
                let disp = self
                    .displays
                    .first()
                    .cloned()
                    .unwrap_or_else(DisplayInfo::fallback_primary);
                return Ok(compute_docked_layout(
                    disp.visible_frame,
                    DockMode::Floating,
                    desired_sidebar_width,
                    &disp,
                ));
            }

            if !ax_is_trusted() {
                self.status.trust = AccessibilityTrust::classify(
                    false,
                    self.last_trusted_stamp.as_deref(),
                    self.current_stamp.as_deref(),
                );
                return Err(AttachError::clean(
                    self.status.trust.guidance_message().unwrap_or_else(|| {
                        "Accessibility permission required for docking.".to_string()
                    }),
                ));
            }
            self.status.trust = AccessibilityTrust::Trusted;

            // H3 + R3-C: If docked to a DIFFERENT window, restore & detach it FIRST. If re-docking
            // the SAME window, preserve its pre-dock `original_frame` ONLY if it still matches
            // managed geometry (so user's manual moves are NEVER undone on side-switch or layout!).
            let prev_same_record = self
                .active_record
                .as_ref()
                .filter(|p| p.window_id == window_id)
                .cloned();
            if self
                .active_record
                .as_ref()
                .is_some_and(|p| p.window_id != window_id)
            {
                // R3-M1: If the currently docked host is full-screen / hidden / minimized and
                // cannot be restored yet, refuse to overwrite its disk recovery record with B!
                // Return `AttachError::unverified(...)` before staging B so A stays on disk and
                // surfaces its recovery banner cleanly.
                match self.detach_and_restore(true) {
                    Ok(RestoreOutcome::DeferredNotRestorableNow) => {
                        return Err(AttachError::unverified(
                            "Previous docked host is full-screen or hidden; detached while preserving its recovery record (restore or dismiss it from the banner, or click Dock again to attach a different window)."
                                .to_string(),
                        ));
                    }
                    Ok(_) => {}
                    Err(err) => return Err(AttachError::unverified(err)),
                }
            }

            let live = self.enumerate_windows();
            let win = live
                .into_iter()
                .find(|w| w.window_id == window_id)
                .ok_or_else(|| {
                    AttachError::clean(format!(
                        "Selected window #{window_id} is no longer visible."
                    ))
                })?;
            if win.is_fullscreen {
                return Err(AttachError::clean(format!(
                    "{} is in Native Full Screen; exit Full Screen before docking.",
                    win.app_name
                )));
            }

            // R3-C & R3-E: Carry forward `original_frame` ONLY when the host still matches managed
            // geometry (either from active same-window dock or a pending recovery record for THIS
            // exact window)! If the user moved it manually, plan from live `win.frame`!
            let preserved_original = prev_same_record
                .as_ref()
                .filter(|prev| {
                    !self.active_user_repositioned
                        && host_matches_managed_frame(win.frame, prev, false)
                        && prev.original_frame.is_valid()
                })
                .map(|p| p.original_frame)
                .or_else(|| {
                    recovery_hint
                        .filter(|rec| {
                            rec.window_id == win.window_id
                                && rec.pid == win.pid
                                && (rec.pid_start_time - win.pid_start_time).abs() <= 2
                                && host_matches_managed_frame(win.frame, rec, false)
                                && rec.original_frame.is_valid()
                        })
                        .map(|r| r.original_frame)
                });
            let base_frame = preserved_original.unwrap_or(win.frame);
            let disp = find_display_for_rect(base_frame, &self.displays)
                .cloned()
                .unwrap_or_else(DisplayInfo::fallback_primary);
            let mut plan = compute_docked_layout(base_frame, side, desired_sidebar_width, &disp);
            // R4-L1: Compare target host frame against live `win.frame` (not just `base_frame`)
            // so switching sides on an already-shrunk window always moves/resizes the host!
            plan.host_was_resized = !plan.host_frame.approx_eq(win.frame, 2.0, 2.0);
            let next_gen = self.status.docking_gen.saturating_add(1);
            let app_id = if win.bundle_id.is_empty() {
                win.app_name.clone()
            } else {
                win.bundle_id.clone()
            };
            let initial_record = ManagedDockRecord {
                app_id,
                pid: win.pid,
                pid_start_time: win.pid_start_time,
                window_id: win.window_id,
                display_id: disp.display_id,
                side,
                original_frame: base_frame,
                last_applied_frame: plan.host_frame,
                // Stage unobserved frame BEFORE AX write (`Astra H3`/`H5`); replaced with exact
                // post-snap readback once AX completes so deliberate later manual resizes cannot
                // hide inside cell-snap tolerances!
                last_observed_frame: ScreenRect::new(0.0, 0.0, 0.0, 0.0),
                docking_gen: next_gen,
                collapsed: false,
                user_repositioned: false,
            };

            // Persist ownership-aware recovery record atomically BEFORE shrinking host (`M4.5b-02`)!
            before_shrink(&initial_record).map_err(AttachError::clean)?;

            let label = win.display_label();
            let handshake = CmdHandshake::new();
            let (tx, rx) = mpsc::sync_channel(1);
            self.send_cmd(WorkerCmd::Attach {
                window: win,
                side,
                desired_sidebar_width,
                record: initial_record,
                plan,
                handshake: Arc::clone(&handshake),
                reply: tx,
            });
            let (updated_record, aligned_comp) = if let Ok(res) =
                rx.recv_timeout(WORKER_REPLY_TIMEOUT)
            {
                res?
            } else {
                if handshake.try_cancel() {
                    return Err(AttachError::unverified(
                            "Timed out waiting for macOS Accessibility attach; recovery record preserved."
                                .to_string(),
                        ));
                }
                // R2-M3: Worker won COMMITTED right at the timeout boundary; receive reply!
                let Ok(res) = rx.recv_timeout(Duration::from_millis(500)) else {
                    return Err(AttachError::unverified(
                            "Timed out receiving committed macOS Accessibility attach; recovery record preserved."
                                .to_string(),
                        ));
                };
                res?
            };

            let _ = before_shrink(&updated_record);

            self.last_desired_width = aligned_comp.width;
            self.active_user_repositioned = false;
            self.unverified_expand_record = None;
            self.status.mode = side;
            self.status.attached_window_id = Some(updated_record.window_id);
            self.status.attached_pid = Some(updated_record.pid);
            self.status.attached_host_label = Some(label.clone());
            self.status.attached_host_frame = Some(updated_record.last_observed_frame);
            self.status.companion_frame = Some(aligned_comp);
            self.status.display_id = Some(updated_record.display_id);
            self.status.collapsed_to_sliver = false;
            self.status.suspended = None;
            self.status.docking_gen = next_gen;
            self.active_record = Some(updated_record.clone());

            Ok(DockedGeometryPlan {
                host_frame: updated_record.last_observed_frame,
                companion_frame: aligned_comp,
                effective_sidebar_width: aligned_comp.width,
                host_was_resized: plan.host_was_resized,
            })
        }

        fn begin_split_drag(&mut self) {
            if !self.status.mode.is_docked() {
                self.frozen_drag = None;
                return;
            }
            if let (Some(comp), Some(host)) =
                (self.status.companion_frame, self.status.attached_host_frame)
            {
                let disp = self
                    .status
                    .display_id
                    .and_then(|did| self.displays.iter().find(|d| d.display_id == did))
                    .or_else(|| find_display_for_rect(host, &self.displays))
                    .cloned()
                    .unwrap_or_else(DisplayInfo::fallback_primary);
                self.frozen_drag = Some(FrozenDragBounds::from_pair(
                    comp,
                    host,
                    self.status.mode,
                    &disp,
                ));
            }
        }

        fn end_split_drag(&mut self) {
            self.frozen_drag = None;
        }

        fn request_split_resize(
            &mut self,
            desired_sidebar_width: f64,
        ) -> Result<DockedGeometryPlan, String> {
            if !self.status.mode.is_docked() {
                return Err("Not currently docked to a host window.".to_string());
            }
            let Some(ref rec) = self.active_record else {
                return Err("No active docked host record.".to_string());
            };
            let cur_comp = self
                .status
                .companion_frame
                .ok_or_else(|| "Missing companion frame.".to_string())?;
            let cur_host = self
                .status
                .attached_host_frame
                .unwrap_or(rec.last_observed_frame);
            let disp = self
                .displays
                .iter()
                .find(|d| d.display_id == rec.display_id)
                .or_else(|| find_display_for_rect(cur_host, &self.displays))
                .cloned()
                .unwrap_or_else(DisplayInfo::fallback_primary);

            // M2: Use frozen drag outer bounds so character-cell snapping never drifts the pair!
            let frozen = *self.frozen_drag.get_or_insert_with(|| {
                FrozenDragBounds::from_pair(cur_comp, cur_host, self.status.mode, &disp)
            });
            let plan = compute_split_divider_drag_from_frozen(
                frozen,
                cur_host,
                self.status.mode,
                desired_sidebar_width,
                &disp,
            );
            let next_gen = self.status.docking_gen.saturating_add(1);
            self.status.docking_gen = next_gen;
            self.status.companion_frame = Some(plan.companion_frame);
            self.status.attached_host_frame = Some(plan.host_frame);
            self.last_desired_width = plan.effective_sidebar_width;
            let (target_pid, target_window_id) = (rec.pid, rec.window_id);
            if let Some(ref mut active_rec) = self.active_record {
                active_rec.last_applied_frame = plan.host_frame;
                active_rec.docking_gen = next_gen;
            }

            // Coalesce async AX resize into latest-wins slot — NEVER blocks GPUI main thread!
            self.shared
                .resize_queue
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(PendingHostResize {
                    pid: target_pid,
                    window_id: target_window_id,
                    target_host_frame: plan.host_frame,
                    side: self.status.mode,
                    desired_sidebar_width: plan.effective_sidebar_width,
                    docking_gen: next_gen,
                });
            self.shared.wake();
            Ok(plan)
        }

        #[allow(clippy::too_many_lines)]
        fn set_collapsed(
            &mut self,
            collapsed: bool,
            before_shrink: &mut dyn FnMut(&ManagedDockRecord) -> Result<(), String>,
        ) -> Result<ScreenRect, String> {
            self.frozen_drag = None;
            let expand_plan = if collapsed {
                None
            } else if let Some(cur_rec) = self.active_record.clone() {
                // H7: Read fresh live frame & persist updated `original_frame` + `collapsed: false`
                // atomically to `companion.json` BEFORE shrinking the host window!
                let read_cancel = Arc::new(AtomicBool::new(false));
                let (rtx, rrx) = mpsc::sync_channel(1);
                self.send_cmd(WorkerCmd::ReadActiveHostFrame {
                    cancelled: Arc::clone(&read_cancel),
                    reply: rtx,
                });
                let (fresh_frame, fresh_did) = match rrx.recv_timeout(WORKER_REPLY_TIMEOUT) {
                    Ok(Some((f, d))) => (f, d),
                    Ok(None) => (cur_rec.original_frame, cur_rec.display_id),
                    Err(_) => {
                        read_cancel.store(true, Ordering::Release);
                        return Err("Timed out reading host frame before expand.".to_string());
                    }
                };
                // R4-M1 + R5-M1: Reuse preserved original_frame ONLY if live `fresh_frame` still
                // matches the staged shrunk or partial-position frame; otherwise respect user moves
                // or an already-completed rollback!
                let base_original = resolve_expand_original_frame(
                    fresh_frame,
                    self.unverified_expand_record.as_ref(),
                );
                let disp = self
                    .displays
                    .iter()
                    .find(|d| d.display_id == fresh_did)
                    .or_else(|| find_display_for_rect(base_original, &self.displays))
                    .cloned()
                    .unwrap_or_else(DisplayInfo::fallback_primary);
                let mut plan = compute_docked_layout(
                    base_original,
                    cur_rec.side,
                    self.last_desired_width,
                    &disp,
                );
                plan.host_was_resized = !plan.host_frame.approx_eq(fresh_frame, 2.0, 2.0);
                // Stage unobserved frame before AX write (`Astra H3`/`H5`/`R4-M1`); reset
                // `user_repositioned = false` so post-expand ownership & recovery stay valid!
                let next_rec = build_expand_staging_record(
                    &cur_rec,
                    base_original,
                    &plan,
                    disp.display_id,
                    self.status.docking_gen.saturating_add(1),
                );
                before_shrink(&next_rec)?;
                Some((next_rec, plan))
            } else {
                None
            };

            let prev_collapsed_record = if collapsed {
                None
            } else {
                self.active_record.clone()
            };
            let staged_expand_record = expand_plan.as_ref().map(|(r, _)| r.clone());
            let handle_set_collapsed_err =
                |this: &mut Self,
                 err: AttachError,
                 before_shrink: &mut dyn FnMut(&ManagedDockRecord) -> Result<(), String>|
                 -> String {
                    if !collapsed {
                        if err.host_untouched_or_rolled_back {
                            this.unverified_expand_record = None;
                            if let Some(ref prev_rec) = prev_collapsed_record
                                && prev_rec.collapsed
                            {
                                let _ = before_shrink(prev_rec);
                            }
                        } else if let Some(ref staged) = staged_expand_record {
                            this.unverified_expand_record = Some(staged.clone());
                            let _ =
                                this.shared
                                    .events_tx
                                    .send(DockEvent::ManualRecoverySuggested {
                                        reason: err.message.clone(),
                                        record: staged.clone(),
                                    });
                        }
                    } else if !err.host_untouched_or_rolled_back
                        && let Some(mut partial_rec) = this.active_record.clone()
                    {
                        // Claude M1 + Astra H4: Partial collapse left host at an unverified frame;
                        // mark `last_observed_frame` invalid, persist recovery record, and clear
                        // `active_user_repositioned` so later Detach will NOT classify it as
                        // `SkippedUserMoved` and delete the record!
                        partial_rec.last_observed_frame = ScreenRect::new(0.0, 0.0, 0.0, 0.0);
                        partial_rec.user_repositioned = false;
                        this.active_record = Some(partial_rec.clone());
                        this.active_user_repositioned = false;
                        let _ = before_shrink(&partial_rec);
                        let _ = this
                            .shared
                            .events_tx
                            .send(DockEvent::ManualRecoverySuggested {
                                reason: err.message.clone(),
                                record: partial_rec,
                            });
                    }
                    err.message
                };
            let handshake = CmdHandshake::new();
            let (tx, rx) = mpsc::sync_channel(1);
            self.send_cmd(WorkerCmd::SetCollapsed {
                collapsed,
                expand_plan,
                handshake: Arc::clone(&handshake),
                reply: tx,
            });
            let (rect, live_host_frame, updated_rec) = if let Ok(res) =
                rx.recv_timeout(WORKER_REPLY_TIMEOUT)
            {
                match res {
                    Ok(v) => v,
                    Err(err) => {
                        return Err(handle_set_collapsed_err(self, err, before_shrink));
                    }
                }
            } else {
                if handshake.try_cancel() {
                    let timeout_err = AttachError::unverified(
                        "Timed out toggling docked sidebar collapse; recovery record preserved."
                            .to_string(),
                    );
                    return Err(handle_set_collapsed_err(self, timeout_err, before_shrink));
                }
                let Ok(res) = rx.recv_timeout(Duration::from_millis(500)) else {
                    let timeout_err = AttachError::unverified(
                            "Timed out receiving committed docked sidebar collapse; recovery record preserved."
                                .to_string(),
                        );
                    return Err(handle_set_collapsed_err(self, timeout_err, before_shrink));
                };
                match res {
                    Ok(v) => v,
                    Err(err) => {
                        return Err(handle_set_collapsed_err(self, err, before_shrink));
                    }
                }
            };
            self.status.collapsed_to_sliver = collapsed;
            self.unverified_expand_record = None;
            if !collapsed {
                self.active_user_repositioned = false;
            }
            if let Some(rec) = updated_rec {
                self.status.attached_host_frame = Some(live_host_frame);
                self.status.display_id = Some(rec.display_id);
                self.status.docking_gen = rec.docking_gen;
                self.active_record = Some(rec.clone());
                let _ = before_shrink(&rec);
            }
            if !collapsed {
                self.status.companion_frame = Some(rect);
            }
            Ok(rect)
        }

        fn detach_and_restore(&mut self, restore_frame: bool) -> Result<RestoreOutcome, String> {
            self.frozen_drag = None;
            let gui_apps = running_gui_apps_snapshot();
            let fallback_record = self
                .active_record
                .clone()
                .or_else(|| self.unverified_expand_record.clone());
            let cancelled = Arc::new(AtomicBool::new(false));
            let (tx, rx) = mpsc::sync_channel(1);
            self.send_cmd(WorkerCmd::Detach {
                restore_frame,
                fallback_record,
                gui_apps,
                cancelled: Arc::clone(&cancelled),
                reply: tx,
            });
            let Ok(outcome_res) = rx.recv_timeout(WORKER_REPLY_TIMEOUT) else {
                cancelled.store(true, Ordering::Release);
                // Claude H1: Keep `self.active_record` & docked status intact on timeout so a
                // subsequent Detach or Quit retry has `fallback_record` and NEVER gets a fake
                // `Ok(WindowGone)` that deletes the recovery record!
                return Err(
                    "Timed out detaching docked host; recovery record preserved.".to_string(),
                );
            };
            // Observer has been detached on the worker regardless of whether AX restore succeeded.
            self.status.mode = DockMode::Floating;
            self.status.attached_window_id = None;
            self.status.attached_pid = None;
            self.status.attached_host_label = None;
            self.status.attached_host_frame = None;
            self.status.companion_frame = None;
            self.status.collapsed_to_sliver = false;
            self.status.suspended = None;
            self.active_record = None;
            self.active_user_repositioned = false;
            self.unverified_expand_record = None;
            outcome_res
        }

        fn restore_managed_record(
            &mut self,
            record: &ManagedDockRecord,
            force: bool,
        ) -> Result<RestoreOutcome, String> {
            let gui_apps = running_gui_apps_snapshot();
            let cancelled = Arc::new(AtomicBool::new(false));
            let (tx, rx) = mpsc::sync_channel(1);
            self.send_cmd(WorkerCmd::RestoreRecord {
                record: record.clone(),
                force,
                gui_apps,
                cancelled: Arc::clone(&cancelled),
                reply: tx,
            });
            if let Ok(res) = rx.recv_timeout(WORKER_REPLY_TIMEOUT) {
                res
            } else {
                cancelled.store(true, Ordering::Release);
                Err("Timed out restoring previous host frame.".to_string())
            }
        }

        fn apply_layout(&mut self, layout: &SavedLayout) -> Result<LayoutApplyPlan, String> {
            if !ax_is_trusted() {
                self.status.trust = AccessibilityTrust::classify(
                    false,
                    self.last_trusted_stamp.as_deref(),
                    self.current_stamp.as_deref(),
                );
                return Err(self.status.trust.guidance_message().unwrap_or_else(|| {
                    "Accessibility permission required to apply multi-window layouts.".to_string()
                }));
            }
            let live = self.enumerate_windows();
            let mut plan = plan_layout_apply(layout, &live, &self.displays);
            let cancelled = Arc::new(AtomicBool::new(false));
            let (tx, rx) = mpsc::sync_channel(1);
            let layout_timeout_ms = 1200u64
                .saturating_add((plan.placements.len() as u64).saturating_mul(300))
                .min(8000);
            self.send_cmd(WorkerCmd::ApplyLayout {
                layout: layout.clone(),
                plan: plan.clone(),
                cancelled: Arc::clone(&cancelled),
                reply: tx,
            });
            let (placed, _total) =
                if let Ok(res) = rx.recv_timeout(Duration::from_millis(layout_timeout_ms)) {
                    res?
                } else {
                    cancelled.store(true, Ordering::Release);
                    return Err("Timed out applying multi-window layout.".to_string());
                };
            plan.placed_count = placed;
            Ok(plan)
        }

        fn raise_host_window(&mut self, hint: &FocusedWindowHint) -> OsRaiseOutcome {
            let gui_apps = running_gui_apps_snapshot();
            let mut seeds = Vec::new();
            if let Some(p) = hint.tmux_client_pid {
                seeds.push(p);
            }
            if let Some(p) = hint.app_pid {
                seeds.push(p);
            }
            if let Some(p) = hint.root_pid {
                seeds.push(p);
            }
            let procs = collect_ancestry_map(&seeds);
            let Some(gui_pid) = resolve_gui_app_pid(hint, &procs, &gui_apps) else {
                return OsRaiseOutcome::NoGuiWindow {
                    reason: "No enclosing GUI terminal application found for session".to_string(),
                };
            };
            let Some(app_name) = activate_gui_app(gui_pid) else {
                return OsRaiseOutcome::NoGuiWindow {
                    reason: format!("Could not activate GUI application pid {gui_pid}"),
                };
            };

            let wid_hint = hint
                .window_id
                .as_deref()
                .and_then(|raw| raw.trim().parse::<u32>().ok());
            if ax_is_trusted() {
                let (tx, rx) = mpsc::sync_channel(1);
                self.send_cmd(WorkerCmd::RaiseWindow {
                    pid: gui_pid,
                    window_id_hint: wid_hint,
                    title_hint: hint.title.clone(),
                    reply: tx,
                });
                if rx.recv_timeout(Duration::from_millis(500)).unwrap_or(false) {
                    return OsRaiseOutcome::RaisedAppAndWindow {
                        pid: gui_pid,
                        app_name,
                    };
                }
            }
            OsRaiseOutcome::ActivatedAppOnly {
                pid: gui_pid,
                app_name,
            }
        }

        #[allow(clippy::too_many_lines)]
        fn drain_events(&mut self) -> Vec<DockEvent> {
            let mut out = Vec::new();
            while let Ok(ev) = self.events_rx.try_recv() {
                match &ev {
                    DockEvent::ResizeApplied {
                        window_id,
                        docking_gen,
                        target_host_frame,
                        observed_host_frame,
                        companion_frame,
                        display_id,
                        user_repositioned,
                    } => {
                        // Claude L1 + R2-L4: Ignore stale ResizeApplied events after detach or
                        // window switch, and NEVER overwrite `last_observed_frame` if the worker
                        // already flagged a user move!
                        if !self.status.mode.is_docked()
                            || self.status.attached_window_id != Some(*window_id)
                        {
                            continue;
                        }
                        self.status.attached_host_frame = Some(*observed_host_frame);
                        self.status.companion_frame = Some(*companion_frame);
                        self.status.display_id = Some(*display_id);
                        self.active_user_repositioned = *user_repositioned;
                        if let Some(ref mut rec) = self.active_record {
                            rec.last_applied_frame = *target_host_frame;
                            if *user_repositioned {
                                rec.user_repositioned = true;
                            } else {
                                rec.last_observed_frame = *observed_host_frame;
                            }
                            rec.display_id = *display_id;
                            rec.docking_gen = *docking_gen;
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
                        ..
                    } => {
                        // R2-H1 + R3-L1: Keep main-side managed record synchronized with
                        // failed-resize readback ONLY when the worker still had an active observer
                        // (so an unattached resize after a timed-out detach never blanks the
                        // detach-retry `last_observed_frame`!).
                        if !self.status.mode.is_docked()
                            || self.status.attached_window_id != Some(*window_id)
                        {
                            continue;
                        }
                        if *observer_active {
                            if observed_host_frame.is_valid() {
                                self.status.attached_host_frame = Some(*observed_host_frame);
                            }
                            if let Some(cf) = companion_frame {
                                self.status.companion_frame = Some(*cf);
                            }
                            if let Some(did) = display_id {
                                self.status.display_id = Some(*did);
                            }
                            self.active_user_repositioned = *user_repositioned;
                            if let Some(ref mut rec) = self.active_record {
                                rec.last_applied_frame = *target_host_frame;
                                rec.docking_gen = *docking_gen;
                                if let Some(did) = display_id {
                                    rec.display_id = *did;
                                }
                                if *user_repositioned {
                                    rec.user_repositioned = true;
                                } else {
                                    rec.last_observed_frame = *observed_host_frame;
                                }
                            }
                        }
                    }
                    DockEvent::HostGeometryChanged {
                        window_id,
                        observed_host_frame,
                        companion_frame,
                        display_id,
                        is_managed_echo,
                        user_repositioned,
                        ..
                    } => {
                        if self.status.attached_window_id != Some(*window_id) {
                            continue;
                        }
                        self.status.suspended = None;
                        self.status.attached_host_frame = Some(*observed_host_frame);
                        self.status.companion_frame = Some(*companion_frame);
                        self.status.display_id = Some(*display_id);
                        if *user_repositioned {
                            self.active_user_repositioned = true;
                        }
                        if let Some(ref mut rec) = self.active_record {
                            rec.display_id = *display_id;
                            if *user_repositioned {
                                rec.user_repositioned = true;
                            } else if *is_managed_echo && !self.active_user_repositioned {
                                // R2-L1: Propagate late character-cell snap echo to main-thread
                                // record too!
                                rec.last_observed_frame = *observed_host_frame;
                            } else if !*is_managed_echo
                                && !host_matches_managed_frame(
                                    *observed_host_frame,
                                    rec,
                                    self.active_user_repositioned,
                                )
                            {
                                self.active_user_repositioned = true;
                                rec.user_repositioned = true;
                            }
                        }
                    }
                    DockEvent::HostResumed {
                        window_id,
                        observed_host_frame,
                        companion_frame,
                        display_id,
                        user_repositioned,
                        ..
                    } => {
                        if self.status.attached_window_id != Some(*window_id) {
                            continue;
                        }
                        self.status.suspended = None;
                        self.status.attached_host_frame = Some(*observed_host_frame);
                        self.status.companion_frame = Some(*companion_frame);
                        self.status.display_id = Some(*display_id);
                        if *user_repositioned {
                            self.active_user_repositioned = true;
                        }
                        if let Some(ref mut rec) = self.active_record {
                            rec.display_id = *display_id;
                            if *user_repositioned {
                                rec.user_repositioned = true;
                            } else if !host_matches_managed_frame(
                                *observed_host_frame,
                                rec,
                                self.active_user_repositioned,
                            ) {
                                self.active_user_repositioned = true;
                                rec.user_repositioned = true;
                            }
                        }
                    }
                    DockEvent::HostSuspended {
                        window_id, reason, ..
                    } => {
                        if self.status.attached_window_id != Some(*window_id) {
                            continue;
                        }
                        self.status.suspended = Some(*reason);
                    }
                    DockEvent::HostClosed { window_id, .. } => {
                        // R3-L5: Ignore stale HostClosed events that do not match the currently
                        // attached window!
                        if self.status.attached_window_id != Some(*window_id) {
                            continue;
                        }
                        self.status.mode = DockMode::Floating;
                        self.status.attached_window_id = None;
                        self.status.attached_pid = None;
                        self.status.attached_host_label = None;
                        self.status.attached_host_frame = None;
                        self.status.companion_frame = None;
                        self.status.collapsed_to_sliver = false;
                        self.status.suspended = None;
                        self.active_record = None;
                        self.active_user_repositioned = false;
                        self.unverified_expand_record = None;
                    }
                    _ => {}
                }
                out.push(ev);
            }
            out
        }

        fn open_accessibility_settings(&self) -> Result<(), String> {
            open_accessibility_settings_pane()
        }
    }

    impl Drop for MacOsDockingBackend {
        fn drop(&mut self) {
            self.shared.stopping.store(true, Ordering::Release);
            self.send_cmd(WorkerCmd::Shutdown);
            // Astra M5: Bound shutdown join wait so a wedged target app in an AX IPC call never
            // hangs UI teardown for many seconds; join cleanly once worker signals exit!
            if self
                .worker_done_rx
                .recv_timeout(SHUTDOWN_JOIN_TIMEOUT)
                .is_ok()
                && let Some(handle) = self.worker_thread.take()
            {
                let _ = handle.join();
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn m45b_docking_macos_cfrunloop_worker_enumerates_and_drops_cleanly() {
            // Directly exercises `M6` (dedicated CFRunLoop worker start, `wake()`,
            // `EnumerateWindows` off-main-thread dispatch, and deadlock-free `Drop` join)
            // plus `M4`/`L4` dynamic `_AXUIElementGetWindow` resolution without mutating any OS window!
            let mut backend = MacOsDockingBackend::new(Some("previous-stamp-test"));
            let _wins = backend.enumerate_windows();
            let _events = backend.drain_events();
            drop(backend);
        }

        #[test]
        fn m45b_docking_macos_detach_retry_fallback_and_unattached_resize_emit_real_worker_outcomes()
         {
            // R2-L8 + R2-L3: Exercise the REAL `MacOsDockingBackend` CFRunLoop worker on:
            // 1. `WorkerCmd::Detach` fallback_record path when observer is absent (`active == None`)
            //    and target window is absent -> returns definitive `Ok(RestoreOutcome::WindowGone)`.
            // 2. Queued split-divider resize when no active observer exists -> emits explicit
            //    `DockEvent::ResizeFailed` instead of silently dropping!
            let mut backend = MacOsDockingBackend::new(None);
            let ghost_rec = ManagedDockRecord {
                app_id: "com.example.nonexistent-callyard-test".to_string(),
                pid: u32::MAX - 1,
                pid_start_time: 1_700_000_000,
                window_id: u32::MAX - 7,
                display_id: 1,
                side: DockMode::DockedLeft,
                original_frame: ScreenRect::new(40.0, 80.0, 1000.0, 600.0),
                last_applied_frame: ScreenRect::new(400.0, 80.0, 640.0, 600.0),
                last_observed_frame: ScreenRect::new(400.0, 80.0, 640.0, 600.0),
                docking_gen: 1,
                collapsed: false,
                user_repositioned: false,
            };
            backend.status.mode = DockMode::DockedLeft;
            backend.status.attached_window_id = Some(ghost_rec.window_id);
            backend.status.attached_pid = Some(ghost_rec.pid);
            backend.active_record = Some(ghost_rec.clone());

            // Push a resize with no worker-side active observer and verify ResizeFailed is emitted.
            backend
                .shared
                .resize_queue
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(PendingHostResize {
                    pid: ghost_rec.pid,
                    window_id: ghost_rec.window_id,
                    target_host_frame: ScreenRect::new(360.0, 80.0, 680.0, 600.0),
                    side: DockMode::DockedLeft,
                    desired_sidebar_width: 360.0,
                    docking_gen: 2,
                });
            backend.shared.wake();
            let mut saw_resize_failed = false;
            for _ in 0..30 {
                for ev in backend.drain_events() {
                    if matches!(
                        ev,
                        DockEvent::ResizeFailed {
                            window_id,
                            observer_active: false,
                            ..
                        } if window_id == ghost_rec.window_id
                    ) {
                        saw_resize_failed = true;
                    }
                }
                if saw_resize_failed {
                    break;
                }
                thread::sleep(Duration::from_millis(15));
            }
            assert!(
                saw_resize_failed,
                "R2-L3 + R3-L1: real worker must emit ResizeFailed(observer_active=false) without blanking last_observed_frame"
            );
            assert_eq!(
                backend
                    .active_record
                    .as_ref()
                    .map(|r| r.last_observed_frame),
                Some(ghost_rec.last_observed_frame),
                "R3-L1: unattached ResizeFailed must preserve active_record.last_observed_frame for detach retry"
            );

            // Now run real `detach_and_restore(true)` with `fallback_record = Some(ghost_rec)`!
            let outcome = backend
                .detach_and_restore(true)
                .expect("ghost window detach retry succeeds");
            assert_eq!(
                outcome,
                RestoreOutcome::WindowGone,
                "R2-L8: real worker fallback_record path resolves absent window to WindowGone"
            );
            assert_eq!(backend.status().mode, DockMode::Floating);
            drop(backend);
        }
    }
}
