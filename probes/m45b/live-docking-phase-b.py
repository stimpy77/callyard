#!/usr/bin/env python3
"""
Milestone M4.5b Live Verification Probe (`M4.5b-05`):
Exercises real macOS magnetic docking, `~14px` edge sliver, lockstep split-divider,
Vorssaint-plus named multi-window layouts, ownership-aware crash recovery, Accessibility
denied/stale-grant fallback, and deep click-to-focus across BOTH signed release and debug
driver domains using 100% disposable windows & daemon state (NEVER touching Jon's live
terminal/cmux/rex sessions or `~/.config/callyard/companion.json`):

  Case 1 (`m45b-live-release-bundle-ax-fallback-hotkey-and-enumeration`):
    - Proves root workspace zero-GUI isolation (`cargo tree --workspace`).
    - Verifies `~/.local/share/callyard/CallyardCompanion.app` strict deep codesign, bundle ID
      `dev.callyard.companion`, `LSUIElement=true`, zero entitlements, hardened runtime, exact
      binary SHA-256 provenance, and Cargo `--message-format=json` proof of zero `driver`/
      `driver-in-release`/`test-support` features.
    - Launches the REAL signed release `CallyardCompanion.app` via macOS LaunchServices
      (`open -n -g -a`) with isolated `CALLYARD_COMPANION_CONFIG` & `CALLYARD_COMPANION_OPEN_SLIVER=1`:
        * Proves real `event=dock_init` (`displays >= 1`, `attachable_windows >= 1` WITHOUT Screen
          Recording permission, Carbon `RegisterEventHotKey` `hotkey_registered >= 1`, `⌃⌥Space`).
        * Proves `event=sliver_opened panel=class=GPUIPanel nonactivating=true ... policy=accessory`.
        * Verifies denied Accessibility fallback stays cleanly in Floating mode.

  Case 2 (`m45b-live-driver-dock-modal-split-divider-and-sliver-ui`):
    - Uses build-time debug `driver` binary (`scripts/build-driver.sh` manifest) with
      `GPUI_KIT_DRIVER=stdin`.
    - Captures GPU-rendered Metal PNG screenshots + AccessKit assertions for:
        1. `StaleGrant` Accessibility UX + Docking & Layouts modal + Crash Recovery Banner
           (`shot-m45b-dock-modal-stale-grant.png`).
        2. Docked Left rail with split-divider + collapse-to-sliver
           (`shot-m45b-docked-rail-divider.png`).

  Case 3 (`m45b-live-macos-ax-hosts-docking-resize-layout-and-deep-focus`):
    - FAILS CLOSED if live Accessibility trust (`AXIsProcessTrusted()`) is not granted.
    - Snapshots ALL preexisting macOS windows (including off-screen/minimized/other-Space via
      `kCGWindowListExcludeDesktopElements` WITHOUT `OnScreenOnly`) and preexisting `Terminal.app`
      frames BEFORE spawning disposable `Terminal.app`, `cmux 2`, and `Rex` windows (`C2`/`C3`/`H11`).
    - Never uses `System Events` `keystroke`; requires `/Applications/Rex.app` to already be open
      with its windows loaded, uses Rex's native AppleScript dictionary (`client.window.new` /
      `new session`), and NEVER quits Rex or touches preexisting windows (`C3`, `R4-P1`, `R4-P2`).
    - Uses interactive line-by-line driver IPC (`InteractiveDriverSession`) to MEASURE actual live
      frames at EVERY step (`H10`):
        * For ALL 3 hosts (`terminal`, `cmux2`, `rex`): measures `before_attach_frame`,
          `while_docked_frame` (proving genuine shrink >= 180px!), `managed_dock` on disk while
          docked (`!= null`), `after_detach_frame` (proving restore within <= 32px), and
          `managed_dock == null` after detach!
        * Interactive lockstep split-divider `drag` narrowing Companion (`460 -> ~340`) AND
          measuring `after_drag_host_frame` proving `Terminal.app` widened in lockstep (>= 50px)
          and `companion.json` (`0600`) persisted the new width!
        * Collapse to `14px` non-activating sliver measuring live `NSWorkspace` frontmost PID
          (proving Companion did NOT steal frontmost focus!) + host width restoration!
        * Vorssaint-plus named layout with strict unique `title_hint` (`C2`) restoring scrambled
          disposable `Terminal.app` while asserting EVERY preexisting operator `Terminal.app`
          window frame remained untouched!
        * Ownership-aware crash recovery measuring both positive auto-restore AND negative
          manual-rearrangement preservation frames!
        * Deep click-to-focus: genuine `codex app-server` inside disposable `Terminal.app` ->
          `FocusMember` positive (`os_window_hint` with matching `root_pid` + `com.apple.Terminal`),
          stale negative (`stale_member_identity`, `os_window_hint: null`), AND live OS window
          raise verified via `NSWorkspace.frontmostApplication`!
"""

from __future__ import annotations

import ctypes
import hashlib
import json
import os
import plistlib
import re
import select
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
CALLYARD_BIN = REPO_ROOT / "target" / "debug" / "callyard"
COMPANION_DIR = REPO_ROOT / "apps" / "callyard-companion"
COMPANION_RAW_REL = COMPANION_DIR / "target" / "release" / "callyard-companion"
COMPANION_DRIVER_BIN = COMPANION_DIR / "target" / "debug" / "callyard-companion"
COMPANION_DRIVER_MANIFEST = (
    COMPANION_DIR / "target" / "debug" / "callyard-companion.driver-manifest.json"
)
COMPANION_APP = Path.home() / ".local" / "share" / "callyard" / "CallyardCompanion.app"
COMPANION_BIN = COMPANION_APP / "Contents" / "MacOS" / "callyard-companion"
COMPANION_MANIFEST = Path.home() / ".local" / "share" / "callyard" / "CallyardCompanion.app.manifest.json"
CMUX_BIN = "/Applications/cmux.app/Contents/Resources/bin/cmux"
PROBE_SCRIPT = Path(__file__).resolve()
EVIDENCE_DIR = REPO_ROOT / "docs" / "evidence" / "M4.5b"
RESULTS_JSON = EVIDENCE_DIR / "live-results.json"
REPORT_MD = EVIDENCE_DIR / "live-docking-phase-b.md"


# --- macOS CoreFoundation / CoreGraphics / ApplicationServices / ObjC / libSystem helpers ---
_CF = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
_CG = ctypes.CDLL("/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics")
_AS = ctypes.CDLL("/System/Library/Frameworks/ApplicationServices.framework/ApplicationServices")
_APPKIT = ctypes.CDLL("/System/Library/Frameworks/AppKit.framework/AppKit")
_OBJC = ctypes.CDLL("/usr/lib/libobjc.A.dylib")
_LIBC = ctypes.CDLL("/usr/lib/libSystem.B.dylib")

_CF.CFArrayGetCount.argtypes = [ctypes.c_void_p]
_CF.CFArrayGetCount.restype = ctypes.c_long
_CF.CFArrayGetValueAtIndex.argtypes = [ctypes.c_void_p, ctypes.c_long]
_CF.CFArrayGetValueAtIndex.restype = ctypes.c_void_p
_CF.CFDictionaryGetValue.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
_CF.CFDictionaryGetValue.restype = ctypes.c_void_p
_CF.CFStringCreateWithCString.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint32]
_CF.CFStringCreateWithCString.restype = ctypes.c_void_p
_CF.CFStringGetCString.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_long, ctypes.c_uint32]
_CF.CFStringGetCString.restype = ctypes.c_bool
_CF.CFNumberGetValue.argtypes = [ctypes.c_void_p, ctypes.c_long, ctypes.c_void_p]
_CF.CFNumberGetValue.restype = ctypes.c_bool
_CF.CFRelease.argtypes = [ctypes.c_void_p]
_CF.CFRelease.restype = None
_CF.CFRunLoopRunInMode.argtypes = [ctypes.c_void_p, ctypes.c_double, ctypes.c_bool]
_CF.CFRunLoopRunInMode.restype = ctypes.c_int32
_K_CF_RUN_LOOP_DEFAULT_MODE = ctypes.c_void_p.in_dll(_CF, "kCFRunLoopDefaultMode").value

_CG.CGWindowListCopyWindowInfo.argtypes = [ctypes.c_uint32, ctypes.c_uint32]
_CG.CGWindowListCopyWindowInfo.restype = ctypes.c_void_p
_CG.CGGetActiveDisplayList.argtypes = [
    ctypes.c_uint32,
    ctypes.POINTER(ctypes.c_uint32),
    ctypes.POINTER(ctypes.c_uint32),
]
_CG.CGGetActiveDisplayList.restype = ctypes.c_int32
_CG.CGMainDisplayID.argtypes = []
_CG.CGMainDisplayID.restype = ctypes.c_uint32


class _CGPoint(ctypes.Structure):
    _fields_ = [("x", ctypes.c_double), ("y", ctypes.c_double)]


class _CGSize(ctypes.Structure):
    _fields_ = [("width", ctypes.c_double), ("height", ctypes.c_double)]


class _CGRect(ctypes.Structure):
    _fields_ = [("origin", _CGPoint), ("size", _CGSize)]


_CG.CGRectMakeWithDictionaryRepresentation.argtypes = [ctypes.c_void_p, ctypes.POINTER(_CGRect)]
_CG.CGRectMakeWithDictionaryRepresentation.restype = ctypes.c_bool
_CG.CGDisplayBounds.argtypes = [ctypes.c_uint32]
_CG.CGDisplayBounds.restype = _CGRect

_AS.AXIsProcessTrusted.argtypes = []
_AS.AXIsProcessTrusted.restype = ctypes.c_bool
_AS.AXUIElementCreateApplication.argtypes = [ctypes.c_int32]
_AS.AXUIElementCreateApplication.restype = ctypes.c_void_p
_AS.AXUIElementCopyAttributeValue.argtypes = [
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.POINTER(ctypes.c_void_p),
]
_AS.AXUIElementCopyAttributeValue.restype = ctypes.c_int32
_AS.AXUIElementSetAttributeValue.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
_AS.AXUIElementSetAttributeValue.restype = ctypes.c_int32
_AS.AXUIElementPerformAction.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
_AS.AXUIElementPerformAction.restype = ctypes.c_int32
_AS.AXValueCreate.argtypes = [ctypes.c_uint32, ctypes.c_void_p]
_AS.AXValueCreate.restype = ctypes.c_void_p
_AS._AXUIElementGetWindow.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]
_AS._AXUIElementGetWindow.restype = ctypes.c_int32

_OBJC.objc_getClass.argtypes = [ctypes.c_char_p]
_OBJC.objc_getClass.restype = ctypes.c_void_p
_OBJC.sel_registerName.argtypes = [ctypes.c_char_p]
_OBJC.sel_registerName.restype = ctypes.c_void_p
_OBJC.objc_msgSend.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
_OBJC.objc_msgSend.restype = ctypes.c_void_p

_LIBC.proc_pidinfo.argtypes = [
    ctypes.c_int32,
    ctypes.c_int32,
    ctypes.c_uint64,
    ctypes.c_void_p,
    ctypes.c_int32,
]
_LIBC.proc_pidinfo.restype = ctypes.c_int32


def pump_runloop(seconds: float = 0.05) -> None:
    """Pumps CoreFoundation's default run loop so `NSWorkspace` AppKit caches refresh (`R2-M6`)."""
    _CF.CFRunLoopRunInMode(_K_CF_RUN_LOOP_DEFAULT_MODE, float(seconds), False)


def frontmost_app_pid() -> int:
    """Reads live macOS frontmost application PID directly from `NSWorkspace` after pumping the
    CFRunLoop so the value is never stale (`R2-M6`)."""
    pump_runloop(0.05)
    ws_cls = _OBJC.objc_getClass(b"NSWorkspace")
    if not ws_cls:
        return -1
    msg_ptr = ctypes.CFUNCTYPE(ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p)(
        ("objc_msgSend", _OBJC)
    )
    msg_int = ctypes.CFUNCTYPE(ctypes.c_int32, ctypes.c_void_p, ctypes.c_void_p)(
        ("objc_msgSend", _OBJC)
    )
    ws = msg_ptr(ws_cls, _OBJC.sel_registerName(b"sharedWorkspace"))
    if not ws:
        return -1
    app = msg_ptr(ws, _OBJC.sel_registerName(b"frontmostApplication"))
    if not app:
        return -1
    return int(msg_int(app, _OBJC.sel_registerName(b"processIdentifier")))


def enclosing_gui_app_bundle() -> str:
    """Walks ancestor PIDs starting from `os.getppid()` (skipping `Python.app` framework bundles)
    to identify the REAL enclosing macOS GUI host app (e.g. `/Applications/cmux.app`). Fails closed
    if no non-Python `.app` bundle is found (`R3-H1`)."""
    cur = os.getppid()
    for _ in range(16):
        r = run_cmd(["ps", "-o", "ppid=,comm=", "-p", str(cur)], timeout=3.0)
        line = (r.stdout or "").strip()
        if not line:
            break
        parts = line.split(None, 1)
        if len(parts) < 2:
            break
        ppid_s, comm = parts[0], parts[1].strip()
        if ".app/" in comm:
            bundle = comm.split(".app/", 1)[0] + ".app"
            if Path(bundle).name.lower() != "python.app":
                return bundle
        if not ppid_s.isdigit():
            break
        nxt = int(ppid_s)
        if nxt <= 1 or nxt == cur:
            break
        cur = nxt
    raise RuntimeError(
        "Could not resolve enclosing GUI terminal .app bundle from parent process tree (`R3-H1`). "
        "Run this probe from inside cmux.app or Terminal.app."
    )


def activate_app_pid_ns(pid: int) -> bool:
    """Activates a running macOS regular GUI app via `NSRunningApplication`."""
    cls = _OBJC.objc_getClass(b"NSRunningApplication")
    if not cls:
        return False
    msg_by_pid = ctypes.CFUNCTYPE(
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_int32
    )(("objc_msgSend", _OBJC))
    msg_activate = ctypes.CFUNCTYPE(
        ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint64
    )(("objc_msgSend", _OBJC))
    app = msg_by_pid(
        cls,
        _OBJC.sel_registerName(b"runningApplicationWithProcessIdentifier:"),
        int(pid),
    )
    if not app:
        return False
    # NSApplicationActivateAllWindows | NSApplicationActivateIgnoringOtherApps = 3
    return bool(msg_activate(app, _OBJC.sel_registerName(b"activateWithOptions:"), 3))


def display_id_for_frame(frame: dict[str, float]) -> int:
    ids = (ctypes.c_uint32 * 16)()
    count = ctypes.c_uint32(0)
    if _CG.CGGetActiveDisplayList(16, ids, ctypes.byref(count)) != 0 or count.value == 0:
        return int(_CG.CGMainDisplayID())
    fx, fy, fw, fh = frame["x"], frame["y"], frame["width"], frame["height"]
    best_id = int(ids[0])
    best_area = -1.0
    for idx in range(min(int(count.value), 16)):
        did = int(ids[idx])
        b = _CG.CGDisplayBounds(did)
        ix = max(fx, float(b.origin.x))
        iy = max(fy, float(b.origin.y))
        ax = min(fx + fw, float(b.origin.x + b.size.width))
        ay = min(fy + fh, float(b.origin.y + b.size.height))
        area = max(0.0, ax - ix) * max(0.0, ay - iy)
        if area > best_area:
            best_area = area
            best_id = did
    return best_id


def proc_start_time_secs(pid: int) -> int:
    buf = ctypes.create_string_buffer(256)
    rc = _LIBC.proc_pidinfo(int(pid), 3, 0, buf, 136)
    if rc == 136:
        return int(struct.unpack_from("<Q", buf.raw, 120)[0])
    return 0


def proc_parent_pid(pid: int) -> int:
    buf = ctypes.create_string_buffer(256)
    rc = _LIBC.proc_pidinfo(int(pid), 3, 0, buf, 136)
    if rc == 136:
        # struct proc_bsdinfo: pbi_ppid is u32 at offset 16
        return int(struct.unpack_from("<I", buf.raw, 16)[0])
    # Fallback via `ps` (`sysctl KERN_PROC_PID`) so setuid-root `/usr/bin/login` parents in
    # Terminal.app ancestry (where `proc_pidinfo` returns EPERM) resolve cleanly to `Terminal.app`.
    r = subprocess.run(
        ["/bin/ps", "-o", "ppid=", "-p", str(int(pid))],
        capture_output=True,
        text=True,
        timeout=3.0,
        check=False,
    )
    txt = (r.stdout or "").strip()
    return int(txt) if txt.isdigit() else 0


def _cf_str(text: str) -> ctypes.c_void_p:
    return _CF.CFStringCreateWithCString(None, text.encode("utf-8"), 0x08000100)


def list_cg_windows(*, on_screen_only: bool = True) -> list[dict[str, Any]]:
    k_layer = _cf_str("kCGWindowLayer")
    k_owner = _cf_str("kCGWindowOwnerName")
    k_pid = _cf_str("kCGWindowOwnerPID")
    k_num = _cf_str("kCGWindowNumber")
    k_bounds = _cf_str("kCGWindowBounds")
    opts = (1 | 16) if on_screen_only else 16
    arr = _CG.CGWindowListCopyWindowInfo(opts, 0)
    out: list[dict[str, Any]] = []
    if not arr:
        return out
    try:
        n = _CF.CFArrayGetCount(arr)
        for idx in range(n):
            d = _CF.CFArrayGetValueAtIndex(arr, idx)
            lv = _CF.CFDictionaryGetValue(d, k_layer)
            layer = ctypes.c_int32(-1)
            if not lv or not _CF.CFNumberGetValue(lv, 3, ctypes.byref(layer)) or layer.value != 0:
                continue
            nv = _CF.CFDictionaryGetValue(d, k_num)
            pv = _CF.CFDictionaryGetValue(d, k_pid)
            ov = _CF.CFDictionaryGetValue(d, k_owner)
            bv = _CF.CFDictionaryGetValue(d, k_bounds)
            wid = ctypes.c_int64(0)
            pid = ctypes.c_int64(0)
            rect = _CGRect()
            if not (nv and pv and bv):
                continue
            if not _CF.CFNumberGetValue(nv, 4, ctypes.byref(wid)):
                continue
            if not _CF.CFNumberGetValue(pv, 4, ctypes.byref(pid)):
                continue
            if not _CG.CGRectMakeWithDictionaryRepresentation(bv, ctypes.byref(rect)):
                continue
            buf = ctypes.create_string_buffer(256)
            owner = (
                buf.value.decode("utf-8", errors="replace")
                if (ov and _CF.CFStringGetCString(ov, buf, 256, 0x08000100))
                else ""
            )
            out.append(
                {
                    "window_id": int(wid.value),
                    "pid": int(pid.value),
                    "owner": owner,
                    "frame": {
                        "x": float(rect.origin.x),
                        "y": float(rect.origin.y),
                        "width": float(rect.size.width),
                        "height": float(rect.size.height),
                    },
                }
            )
    finally:
        _CF.CFRelease(arr)
        for k in (k_layer, k_owner, k_pid, k_num, k_bounds):
            _CF.CFRelease(k)
    return out


def find_cg_window(window_id: int, *, on_screen_only: bool = True) -> dict[str, Any] | None:
    for w in list_cg_windows(on_screen_only=on_screen_only):
        if w["window_id"] == window_id:
            return w
    return None


def ax_set_window_frame(pid: int, window_id: int, x: float, y: float, w: float, h: float) -> bool:
    app = _AS.AXUIElementCreateApplication(int(pid))
    if not app:
        return False
    k_wins = _cf_str("AXWindows")
    k_pos = _cf_str("AXPosition")
    k_size = _cf_str("AXSize")
    wins_ptr = ctypes.c_void_p(0)
    try:
        if _AS.AXUIElementCopyAttributeValue(app, k_wins, ctypes.byref(wins_ptr)) != 0 or not wins_ptr.value:
            return False
        n = _CF.CFArrayGetCount(wins_ptr.value)
        for idx in range(n):
            el = _CF.CFArrayGetValueAtIndex(wins_ptr.value, idx)
            wid = ctypes.c_uint32(0)
            if _AS._AXUIElementGetWindow(el, ctypes.byref(wid)) == 0 and wid.value == window_id:
                pt = _CGPoint(x, y)
                sz = _CGSize(w, h)
                pv = _AS.AXValueCreate(1, ctypes.byref(pt))
                sv = _AS.AXValueCreate(2, ctypes.byref(sz))
                try:
                    rc1 = _AS.AXUIElementSetAttributeValue(el, k_pos, pv)
                    rc2 = _AS.AXUIElementSetAttributeValue(el, k_size, sv)
                    rc3 = _AS.AXUIElementSetAttributeValue(el, k_pos, pv)
                    return rc1 == 0 or rc2 == 0 or rc3 == 0
                finally:
                    if pv:
                        _CF.CFRelease(pv)
                    if sv:
                        _CF.CFRelease(sv)
        return False
    finally:
        if wins_ptr.value:
            _CF.CFRelease(wins_ptr.value)
        _CF.CFRelease(app)
        for k in (k_wins, k_pos, k_size):
            _CF.CFRelease(k)


def ax_raise_window(pid: int, window_id: int) -> bool:
    app = _AS.AXUIElementCreateApplication(int(pid))
    if not app:
        return False
    k_wins = _cf_str("AXWindows")
    k_raise = _cf_str("AXRaise")
    wins_ptr = ctypes.c_void_p(0)
    try:
        if _AS.AXUIElementCopyAttributeValue(app, k_wins, ctypes.byref(wins_ptr)) != 0 or not wins_ptr.value:
            return False
        n = _CF.CFArrayGetCount(wins_ptr.value)
        for idx in range(n):
            el = _CF.CFArrayGetValueAtIndex(wins_ptr.value, idx)
            wid = ctypes.c_uint32(0)
            if _AS._AXUIElementGetWindow(el, ctypes.byref(wid)) == 0 and wid.value == window_id:
                return _AS.AXUIElementPerformAction(el, k_raise) == 0
        return False
    finally:
        if wins_ptr.value:
            _CF.CFRelease(wins_ptr.value)
        _CF.CFRelease(app)
        for k in (k_wins, k_raise):
            _CF.CFRelease(k)


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def compute_companion_sources_sha256(comp_dir: Path) -> str:
    h = hashlib.sha256()
    repo_root = comp_dir.parent.parent
    entries: list[tuple[str, Path]] = []
    for rel in ("Cargo.toml", "Cargo.lock", "VERSION", "scripts/bundle-app.sh", "scripts/build-driver.sh"):
        p = comp_dir / rel
        if p.is_file():
            entries.append((f"companion/{rel}", p))
    for sub in ("src", "Resources"):
        d = comp_dir / sub
        if d.is_dir():
            for p in sorted(d.rglob("*")):
                if p.is_file() and not p.name.startswith("."):
                    entries.append((f"companion/{p.relative_to(comp_dir).as_posix()}", p))
    proto_dir = repo_root / "crates" / "callyard-protocol"
    if (proto_dir / "Cargo.toml").is_file():
        entries.append(("callyard-protocol/Cargo.toml", proto_dir / "Cargo.toml"))
    if (proto_dir / "src").is_dir():
        for p in sorted((proto_dir / "src").rglob("*")):
            if p.is_file() and not p.name.startswith("."):
                entries.append((f"callyard-protocol/{p.relative_to(proto_dir).as_posix()}", p))
    entries = sorted(set(entries), key=lambda kv: kv[0])
    for rel, p in entries:
        h.update(rel.encode("utf-8"))
        h.update(b"\x00")
        h.update(p.read_bytes())
        h.update(b"\x00")
    return h.hexdigest()


def run_cmd(
    argv: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    input_text: str | None = None,
    timeout: float = 20.0,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        argv,
        cwd=str(cwd) if cwd else None,
        env=env,
        input=input_text,
        text=True,
        capture_output=True,
        timeout=timeout,
        check=False,
    )


def redact(text: str) -> str:
    home = str(Path.home())
    out = text.replace(home, "<HOME>")
    out = out.replace(str(REPO_ROOT), "<REPO>")
    out = re.sub(r"/var/folders/[A-Za-z0-9_./-]+", "<TMPDIR>", out)
    out = re.sub(r"/Users/[A-Za-z0-9._-]+", "<HOME>", out)
    return out


def extract_cdhash(app_path: Path) -> str:
    r = run_cmd(["codesign", "-dvvv", str(app_path)])
    combined = (r.stdout or "") + "\n" + (r.stderr or "")
    for line in combined.splitlines():
        if line.startswith("CDHash="):
            return line.split("=", 1)[1].strip()
    raise RuntimeError(f"CDHash not found in codesign -dvvv output:\n{combined}")


def wait_for_file_pattern(path: Path, pattern: str, timeout: float = 12.0) -> str | None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if path.is_file():
            txt = path.read_text(errors="replace")
            if re.search(pattern, txt):
                return txt
        time.sleep(0.15)
    return path.read_text(errors="replace") if path.is_file() else None


def mock_snapshot_json() -> dict[str, Any]:
    now = int(time.time())
    return {
        "machine_id": "probe-mac",
        "daemon_gen": 1,
        "guardrails_mode": "standard",
        "persisted_guardrails_mode": "standard",
        "process_yolo_override": False,
        "paused": False,
        "alerts_muted": False,
        "quiet_hours_active": False,
        "urgent_sound": "default",
        "members": [
            {
                "name": "alpha",
                "description": "backend worker",
                "status": "active",
                "harness": "claude",
                "harness_version": "2.1.352",
                "sandbox_mode": "sandboxed",
                "permission_mode": "default",
                "isolation": "os_isolated_write_confined",
                "conversation_id": "conv-alpha",
                "native_session_id": "sid-alpha",
                "membership_epoch": 1,
                "attachment_gen": 1,
                "cwd": "/tmp/ws",
                "machine_id": "probe-mac",
                "git_branch": "main",
                "attachment_state": "idle",
                "joined_at": now - 120,
                "last_seen_at": now,
                "urgent_allowed": False,
                "display_order": 0,
                "group_id": "grp-be",
            },
            {
                "name": "beta",
                "description": "codex reviewer",
                "status": "active",
                "harness": "codex",
                "harness_version": "0.179.0",
                "sandbox_mode": "sandboxed",
                "permission_mode": "default",
                "isolation": "os_isolated_write_confined",
                "conversation_id": "conv-beta",
                "native_session_id": "sid-beta",
                "membership_epoch": 1,
                "attachment_gen": 1,
                "cwd": "/tmp/ws",
                "machine_id": "probe-mac",
                "git_branch": "main",
                "attachment_state": "idle",
                "joined_at": now - 90,
                "last_seen_at": now,
                "urgent_allowed": False,
                "display_order": 1,
                "group_id": "grp-be",
            },
        ],
        "total_members": 2,
        "members_truncated": False,
        "open_owed": [],
        "total_open_owed": 0,
        "open_owed_truncated": False,
        "recent_alerts": [],
        "alerts_truncated": False,
        "recent_events": [
            {
                "seq": 10,
                "event_kind": "message_sent",
                "payload": {
                    "short_id": "m45",
                    "sender": "alpha",
                    "sender_conv_id": "conv-alpha",
                    "recipient_conv_ids": ["conv-beta"],
                    "msg_type": 2,
                    "body_preview": "ready for docking audit",
                },
                "created_at": now - 5,
            }
        ],
        "latest_seq": 10,
        "groups": [
            {
                "group_id": "grp-be",
                "name": "backend",
                "parent_group_id": None,
                "display_order": 0,
                "revision": 1,
                "description": "backend agents",
                "member_conv_ids": ["conv-alpha", "conv-beta"],
            }
        ],
        "total_groups": 1,
        "groups_truncated": False,
        "pending_confirmations": [],
        "total_pending_confirmations": 0,
        "pending_confirmations_truncated": False,
        "operator_mailbox": [],
        "operator_mailbox_truncated": False,
        "unread_operator_replies": 0,
        "attention_total_count": 0,
        "companion_trusted": True,
    }


def run_driver_session(
    commands: list[str],
    *,
    env_extra: dict[str, str],
    timeout: float = 30.0,
) -> tuple[int, list[dict[str, Any]], str]:
    env = os.environ.copy()
    env["GPUI_KIT_DRIVER"] = "stdin"
    env["CALLYARD_DISABLE_GLOBAL_HOTKEYS"] = "1"
    env.update(env_extra)
    script = "\n".join(commands + ["quit"]) + "\n"
    proc = subprocess.run(
        [str(COMPANION_DRIVER_BIN)],
        input=script,
        text=True,
        capture_output=True,
        env=env,
        timeout=timeout,
        check=False,
    )
    replies: list[dict[str, Any]] = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                replies.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    return proc.returncode, replies, proc.stderr


class InteractiveDriverSession:
    """Line-by-line interactive driver session allowing live OS `CGWindow` & `NSWorkspace`
    measurements BETWEEN commands while Companion is actively docked (`H10`, `M11`, `R2-L-e`)."""

    def __init__(self, *, env_extra: dict[str, str], stderr_log: Path) -> None:
        env = os.environ.copy()
        env["GPUI_KIT_DRIVER"] = "stdin"
        env["CALLYARD_DISABLE_GLOBAL_HOTKEYS"] = "1"
        env.update(env_extra)
        self._stderr_fh = stderr_log.open("w", encoding="utf-8")
        self.stderr_log = stderr_log
        # Unbuffered binary stdout + `select.select` read timeout so a hung driver can NEVER hang
        # the probe indefinitely (`R2-L-e`).
        self.proc = subprocess.Popen(
            [str(COMPANION_DRIVER_BIN)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=self._stderr_fh,
            bufsize=0,
            env=env,
        )
        self._stdout_buf = bytearray()
        self.pid = self.proc.pid

    def _readline_timeout(self, timeout: float) -> str:
        assert self.proc.stdout is not None
        fd = self.proc.stdout.fileno()
        deadline = time.monotonic() + timeout
        while True:
            nl_idx = self._stdout_buf.find(b"\n")
            if nl_idx != -1:
                raw = bytes(self._stdout_buf[: nl_idx + 1])
                del self._stdout_buf[: nl_idx + 1]
                return raw.decode("utf-8", errors="replace")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(
                    f"Interactive driver stdout read timed out after {timeout:.1f}s"
                )
            ready, _, _ = select.select([fd], [], [], remaining)
            if not ready:
                raise TimeoutError(
                    f"Interactive driver stdout read timed out after {timeout:.1f}s"
                )
            chunk = os.read(fd, 4096)
            if not chunk:
                if self._stdout_buf:
                    raw = bytes(self._stdout_buf)
                    self._stdout_buf.clear()
                    return raw.decode("utf-8", errors="replace")
                return ""
            self._stdout_buf.extend(chunk)

    def send(
        self, cmd: str, *, allow_error: bool = False, timeout: float = 15.0
    ) -> dict[str, Any]:
        assert self.proc.stdin is not None and self.proc.stdout is not None
        self.proc.stdin.write((cmd + "\n").encode("utf-8"))
        self.proc.stdin.flush()
        deadline = time.monotonic() + timeout
        while True:
            remaining = max(0.05, deadline - time.monotonic())
            line = self._readline_timeout(remaining)
            if not line:
                err_txt = self.read_stderr()
                raise RuntimeError(
                    f"Interactive driver EOF on `{cmd}` (rc={self.proc.poll()}): {redact(err_txt[-600:])}"
                )
            line = line.strip()
            if line.startswith("{"):
                rep = json.loads(line)
                if not allow_error and (rep.get("ok") is False or "error" in rep):
                    raise RuntimeError(f"Interactive driver command `{cmd}` failed: {rep}")
                return rep

    def click_attach_window(self, window_id: int) -> None:
        """Clicks `btn-attach-win-{window_id}`, scrolling `#dock-win-list` until the button's
        center is strictly inside the scroll viewport and verifying the dock modal closes (`M11`)."""
        selector = f"id:btn-attach-win-{window_id}"
        close_rep = self.send("find id:btn-close-dock-modal", allow_error=True)
        close_els = close_rep.get("elements") or []
        modal_top = float(close_els[0]["bounds"]["y"]) if close_els else 100.0
        # `#dock-win-list` sits roughly `[modal_top + 100, modal_top + 264]` (`max_h=164px`).
        # Keep the target row inside the safe interior `[+96, +246]` so `bounds.center()` is never
        # clipped by the bottom edge of `#dock-win-list` even when `visible=True`, while allowing
        # row 0 (`~+110`) and falling back to clicking if a scroll hits top/bottom bounds.
        safe_top = modal_top + 96.0
        safe_bottom = modal_top + 246.0
        scroll_y = int(round(modal_top + 170.0))
        prev_cy: float | None = None

        for _attempt in range(18):
            found = self.send(f"find {selector}", allow_error=True)
            els = found.get("elements") or []
            if els:
                el = els[0]
                b = el.get("bounds") or {}
                cy = float(b.get("y", 0.0)) + float(b.get("height", 0.0)) * 0.5
                vis = bool(el.get("visible"))
                stuck = prev_cy is not None and abs(cy - prev_cy) < 1.0
                if vis and (safe_top <= cy <= safe_bottom or stuck):
                    rep = self.send(f"click {selector}", allow_error=True)
                    if rep.get("ok") is not False and "error" not in rep:
                        self.send("wait 120")
                        still = self.send("find id:btn-close-dock-modal", allow_error=True)
                        if int(still.get("count", 0)) == 0:
                            return
                prev_cy = cy
                if cy < safe_top:
                    self.send(f"scroll 190 {scroll_y} 0 80", allow_error=True)
                else:
                    self.send(f"scroll 190 {scroll_y} 0 -80", allow_error=True)
                self.send("wait 120")
                continue
            prev_cy = None
            self.send(f"scroll 190 {scroll_y} 0 -100", allow_error=True)
            self.send("wait 120")
        raise RuntimeError(
            f"Could not click {selector} (or dock modal did not close) after scrolling #dock-win-list"
        )

    def read_stderr(self) -> str:
        # R5-B1: Only flush when handle is still open (avoid ValueError after close()!).
        if not self._stderr_fh.closed:
            self._stderr_fh.flush()
        return self.stderr_log.read_text(errors="replace") if self.stderr_log.is_file() else ""

    def close(self) -> tuple[int, str]:
        try:
            if self.proc.poll() is None:
                self.send("quit", allow_error=True, timeout=5.0)
                self.proc.wait(timeout=10.0)
        except Exception:
            try:
                self.proc.terminate()
                self.proc.wait(timeout=5.0)
            except Exception:
                try:
                    self.proc.kill()
                    self.proc.wait(timeout=3.0)
                except Exception:
                    pass
        finally:
            if not self._stderr_fh.closed:
                self._stderr_fh.close()
        rc = self.proc.returncode if self.proc.returncode is not None else -1
        return rc, self.read_stderr()


def assert_driver_ok(
    label: str, rc: int, replies: list[dict[str, Any]], commands: list[str], stderr: str
) -> dict[str, bool]:
    """Verifies exit code, reply count, absence of driver errors, AND that EVERY `find ...`
    command matched at least 1 visible element (`Claude H2`, `Astra H6`)."""
    expected = len(commands) + 1
    if rc != 0:
        raise RuntimeError(f"{label}: driver exited rc={rc}; stderr={redact(stderr[-600:])}")
    if len(replies) != expected:
        raise RuntimeError(
            f"{label}: expected {expected} driver replies (commands + quit), got {len(replies)}; stderr={redact(stderr[-600:])}"
        )
    bad = [r for r in replies if r.get("ok") is False or "error" in r]
    if bad:
        raise RuntimeError(f"{label}: driver command error(s): {bad}")
    find_results: dict[str, bool] = {}
    for cmd, rep in zip(commands, replies):
        if cmd.startswith("find "):
            selector = cmd[5:].strip()
            count = int(rep.get("count", 0) or 0)
            els = rep.get("elements") or []
            any_visible = any(isinstance(el, dict) and el.get("visible") is True for el in els)
            matched = count >= 1 and any_visible
            find_results[selector] = matched
            if not matched:
                raise RuntimeError(
                    f"{label}: `{cmd}` found count={count}, any_visible={any_visible} (expected >=1 visible element); rep={rep}"
                )
    return find_results


def callyard_version_string() -> str:
    r = run_cmd([str(CALLYARD_BIN), "--version"], timeout=5.0)
    txt = (r.stdout or "").strip()
    if txt.startswith("callyard "):
        return "callyard=" + txt.split(None, 1)[1].strip()
    return "callyard=0.1.0-dev"


def home_config_fingerprint() -> str | None:
    p = Path.home() / ".config" / "callyard" / "companion.json"
    if not p.exists():
        return None
    return sha256_file(p)


def run_case1_release_bundle_and_fallback(
    tmp_root: Path, version_str: str
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    tree_res = run_cmd(["cargo", "tree", "--workspace"], cwd=REPO_ROOT, timeout=30.0)
    if tree_res.returncode != 0:
        raise RuntimeError(f"cargo tree failed: {tree_res.stderr}")
    gui_hits = re.findall(r"(gpui-kit|gpui |gpui-pre|tray-icon)", tree_res.stdout)
    zero_gui_leak = len(gui_hits) == 0

    if not COMPANION_APP.is_dir() or COMPANION_APP.is_symlink():
        raise RuntimeError(f"missing release bundle: {COMPANION_APP}")
    cs = run_cmd(["codesign", "--verify", "--deep", "--strict", str(COMPANION_APP)])
    if cs.returncode != 0:
        raise RuntimeError(f"codesign verify failed: {cs.stderr}")
    ent = run_cmd(["codesign", "-d", "--entitlements", "-", str(COMPANION_APP)])
    zero_entitlements = ent.returncode == 0 and (ent.stdout.strip() == "")
    cdhash = extract_cdhash(COMPANION_APP)
    info = plistlib.loads((COMPANION_APP / "Contents" / "Info.plist").read_bytes())
    manifest = json.loads(COMPANION_MANIFEST.read_text())
    driver_manifest = json.loads(COMPANION_DRIVER_MANIFEST.read_text())

    bundle_sha = sha256_file(COMPANION_BIN)
    raw_rel_sha = sha256_file(COMPANION_RAW_REL)
    sources_sha = compute_companion_sources_sha256(COMPANION_DIR)
    driver_sha = sha256_file(COMPANION_DRIVER_BIN)
    callyard_sha = sha256_file(CALLYARD_BIN)
    probe_sha = sha256_file(PROBE_SCRIPT)

    feats = manifest.get("release_artifact_features") or {}
    forbidden = {"driver", "driver-in-release", "test-support"}
    zero_driver_in_release = (
        "callyard-companion" in feats
        and "gpui-kit" in feats
        and all(not (set(v or []) & forbidden) for v in feats.values())
        and manifest.get("signed_installed_bin_sha256") == bundle_sha
        and manifest.get("raw_release_bin_sha256") == raw_rel_sha
        and manifest.get("companion_sources_sha256") == sources_sha
        and manifest.get("entitlement_bytes") == 0
        and manifest.get("hardened_runtime") is True
    )

    if not _AS.AXIsProcessTrusted():
        host_app = enclosing_gui_app_bundle()
        raise RuntimeError(
            f"Case 1/3 FAIL CLOSED: AXIsProcessTrusted() is False for probe host ({host_app}). "
            f"Grant macOS Accessibility in System Settings -> Privacy & Security -> Accessibility "
            f"to BOTH `{COMPANION_APP}` AND `{host_app}` before running live verification."
        )

    # Create a disposable Terminal.app window and seed `iso_cfg` with a matching `managed_dock`
    # record so the REAL signed release `CallyardCompanion.app` (ppid == 1, zero driver features)
    # executes a live macOS AX frame restore under its OWN Accessibility TCC grant (`R2-H5`)!
    rel_cleanup: dict[str, Any] = {}
    rel_title = f"CALLYARD-M45B-REL-{os.getpid()}"
    iso_cfg = tmp_root / "case1-companion.json"
    stderr_log = tmp_root / "case1-release-stderr.log"
    stdout_log = tmp_root / "case1-release-stdout.log"

    log_txt = ""
    launch_ppid = -1
    rel_target_original: dict[str, float] = {}
    rel_before_frame: dict[str, float] = {}
    rel_after_frame: dict[str, float] = {}
    rel_md_cleared = False

    try:
        rel_wid, rel_pid, _rel_as_id, _ = spawn_disposable_terminal_window(
            tmp_root / "rel-term.pid",
            tmp_root / "rel-codex-home",
            rel_title,
            rel_cleanup,
            run_codex=False,
        )
        ax_set_window_frame(rel_pid, rel_wid, 100.0, 90.0, 980.0, 560.0)
        time.sleep(0.3)
        rel_target_original = dict(find_cg_window(rel_wid)["frame"])  # type: ignore[index]
        rel_display_id = display_id_for_frame(rel_target_original)
        ax_set_window_frame(rel_pid, rel_wid, 460.0, 90.0, 620.0, 560.0)
        time.sleep(0.3)
        rel_before_frame = dict(find_cg_window(rel_wid)["frame"])  # type: ignore[index]
        rel_start_time = proc_start_time_secs(rel_pid)

        iso_cfg.write_text(
            json.dumps(
                {
                    "theme": "switchboard_obsidian",
                    "last_trusted_binary_stamp": "previous-adhoc-build-stamp",
                    "global_hotkey": "ctrl+opt+space",
                    "managed_dock": {
                        "app_id": "com.apple.Terminal",
                        "pid": rel_pid,
                        "pid_start_time": rel_start_time,
                        "window_id": rel_wid,
                        "display_id": rel_display_id,
                        "side": "docked_left",
                        "original_frame": rel_target_original,
                        "last_applied_frame": rel_before_frame,
                        "last_observed_frame": rel_before_frame,
                        "docking_gen": 1,
                        "collapsed": False,
                    },
                }
            )
        )
        os.chmod(iso_cfg, 0o600)

        before_pids = {
            int(p.strip())
            for p in run_cmd(["pgrep", "-f", str(COMPANION_BIN)]).stdout.splitlines()
            if p.strip().isdigit()
        }
        launch = run_cmd(
            [
                "/usr/bin/open",
                "-n",
                "-g",
                "-a",
                str(COMPANION_APP),
                "--env",
                f"CALLYARD_COMPANION_CONFIG={iso_cfg}",
                "--env",
                f"CALLYARD_RUNTIME_DIR={tmp_root / 'no-daemon-rt'}",
                "--env",
                "CALLYARD_COMPANION_OPEN_SLIVER=1",
                "--stdout",
                str(stdout_log),
                "--stderr",
                str(stderr_log),
            ],
            timeout=15.0,
        )
        if launch.returncode != 0:
            raise RuntimeError(f"LaunchServices open failed: {launch.stderr}")

        try:
            log_txt = wait_for_file_pattern(stderr_log, r"event=sliver_opened", timeout=12.0) or ""
            if "event=dock_init" not in log_txt:
                log_txt = wait_for_file_pattern(stderr_log, r"event=dock_init", timeout=5.0) or log_txt
            time.sleep(0.5)
            after_pids = {
                int(p.strip())
                for p in run_cmd(["pgrep", "-f", str(COMPANION_BIN)]).stdout.splitlines()
                if p.strip().isdigit()
            }
            new_pids = sorted(after_pids - before_pids)
            if new_pids:
                ppid_out = run_cmd(["ps", "-o", "ppid=", "-p", str(new_pids[0])]).stdout.strip()
                if ppid_out.isdigit():
                    launch_ppid = int(ppid_out)
            rw_after = find_cg_window(rel_wid)
            if rw_after:
                rel_after_frame = dict(rw_after["frame"])
            rel_cfg_after = json.loads(iso_cfg.read_text())
            rel_md_cleared = rel_cfg_after.get("managed_dock") is None
        finally:
            after_pids = {
                int(p.strip())
                for p in run_cmd(["pgrep", "-f", str(COMPANION_BIN)]).stdout.splitlines()
                if p.strip().isdigit()
            }
            for p in sorted(after_pids - before_pids):
                try:
                    os.kill(p, signal.SIGTERM)
                except OSError:
                    pass
            time.sleep(0.4)
    finally:
        cleanup_disposable_resources(rel_cleanup)

    dock_m = re.search(
        r"companion_lifecycle: event=dock_init trust=(\S+) displays=(\d+) attachable_windows=(\d+) hotkey_registered=(\d+) hotkey_label=(\S+)",
        log_txt,
    )
    sliver_m = re.search(
        r"companion_lifecycle: event=sliver_opened panel=class=GPUIPanel nonactivating=true level=\S+ policy=accessory tray_alive=true",
        log_txt,
    )
    sidebar_m = re.search(
        r"companion_lifecycle: event=sidebar_opened policy=accessory tray_alive=true",
        log_txt,
    )
    if not dock_m:
        raise RuntimeError(f"Case 1 missing dock_init telemetry in release stderr:\n{redact(log_txt)}")
    if not sliver_m:
        raise RuntimeError(f"Case 1 missing non-activating sliver_opened telemetry:\n{redact(log_txt)}")
    if not sidebar_m:
        raise RuntimeError(f"Case 1 missing sidebar_opened accessory telemetry:\n{redact(log_txt)}")

    trust_observed = dock_m.group(1)
    displays_n = int(dock_m.group(2))
    windows_n = int(dock_m.group(3))
    hotkey_reg = int(dock_m.group(4))
    hotkey_lbl = dock_m.group(5)

    if trust_observed != "trusted":
        raise RuntimeError(
            f"Case 1 FAIL CLOSED: signed release `{COMPANION_APP}` reported trust={trust_observed!r} "
            f"(expected 'trusted'). Grant Accessibility to `{COMPANION_APP}` in System Settings -> "
            "Privacy & Security -> Accessibility (remove & re-add if rebuilt)."
        )
    rel_ax_delta = (
        rel_after_frame.get("width", 0.0) - rel_before_frame.get("width", 0.0)
        if rel_after_frame and rel_before_frame
        else 0.0
    )
    rel_ax_err = (
        abs(rel_after_frame.get("width", 0.0) - rel_target_original.get("width", 0.0))
        if rel_after_frame and rel_target_original
        else 9999.0
    )
    release_live_ax_write_verified = (
        rel_ax_delta >= 180.0 and rel_ax_err <= 32.0 and rel_md_cleared
    )
    if not release_live_ax_write_verified:
        raise RuntimeError(
            f"Case 1 signed release CallyardCompanion.app failed live AX window restore: "
            f"target={rel_target_original}, before={rel_before_frame}, after={rel_after_frame}, "
            f"managed_dock_cleared={rel_md_cleared}"
        )

    # Verify Accessibility-denied UI fallback stays cleanly in Floating mode (simulated via
    # `CALLYARD_FORCE_FLOATING_DOCK=1`, explicitly labeled in trace, `Claude H2`, `Astra H6`)!
    denied_cfg = tmp_root / "case1-denied-cfg.json"
    denied_cfg.write_text(json.dumps({"theme": "switchboard_obsidian"}))
    cmds_denied = ["click id:btn-dock-menu", "find id:btn-open-ax-settings"]
    rc_d, rep_d, err_d = run_driver_session(
        cmds_denied,
        env_extra={
            "CALLYARD_COMPANION_CONFIG": str(denied_cfg),
            "CALLYARD_FORCE_FLOATING_DOCK": "1",
            "CALLYARD_RUNTIME_DIR": str(tmp_root / "no-daemon-rt"),
        },
    )
    denied_finds = assert_driver_ok(
        "Case 1 denied accessibility fallback",
        rc_d,
        rep_d,
        cmds_denied,
        err_d,
    )
    accessibility_denied_fallback_verified = bool(denied_finds.get("id:btn-open-ax-settings"))

    provenance = {
        "callyard_bin_sha256": callyard_sha,
        "companion_raw_release_sha256": raw_rel_sha,
        "companion_signed_installed_sha256": bundle_sha,
        "companion_driver_bin_sha256": driver_sha,
        "companion_sources_sha256": sources_sha,
        "probe_script_sha256": probe_sha,
    }
    driver_manifest_matches = (
        driver_manifest.get("built_by") == "build-driver.sh"
        and driver_manifest.get("driver_bin_sha256") == driver_sha
        and driver_manifest.get("companion_sources_sha256") == sources_sha
    )
    ok = (
        zero_gui_leak
        and zero_entitlements
        and zero_driver_in_release
        and driver_manifest_matches
        and info.get("CFBundleIdentifier") == "dev.callyard.companion"
        and info.get("LSUIElement") is True
        and launch_ppid == 1
        and displays_n >= 1
        and windows_n >= 1
        and hotkey_reg >= 1
        and hotkey_lbl == "⌃⌥Space"
        and trust_observed == "trusted"
        and release_live_ax_write_verified
        and accessibility_denied_fallback_verified
    )
    case1 = {
        "case_id": "m45b-live-release-bundle-ax-fallback-hotkey-and-enumeration",
        "version": version_str,
        "status": "pass" if ok else "fail",
        "evidence_file": "docs/evidence/M4.5b/live-docking-phase-b.md",
        "observations": {
            **provenance,
            "zero_gui_leak": zero_gui_leak,
            "zero_entitlements": zero_entitlements,
            "zero_driver_in_release": zero_driver_in_release,
            "driver_manifest_matches": driver_manifest_matches,
            "bundle_id": info.get("CFBundleIdentifier"),
            "lsui_element": info.get("LSUIElement"),
            "cdhash": cdhash,
            "launchservices_ppid": launch_ppid,
            "release_trust_observed": trust_observed,
            "release_live_ax_write_verified": release_live_ax_write_verified,
            "displays_detected": displays_n,
            "attachable_windows_detected": windows_n,
            "hotkey_registered_count": hotkey_reg,
            "hotkey_label": hotkey_lbl,
            "sliver_nonactivating_accessory_verified": bool(sliver_m),
            "sidebar_accessory_verified": bool(sidebar_m),
            "accessibility_denied_fallback_verified": accessibility_denied_fallback_verified,
        },
    }
    trace1 = {
        "gui_hits_in_root_workspace": gui_hits,
        "signing_id": info.get("CFBundleIdentifier"),
        "cdhash": cdhash,
        "release_artifact_features": feats,
        "launchservices_ppid": launch_ppid,
        "release_dock_init": {
            "trust": trust_observed,
            "displays": displays_n,
            "attachable_windows": windows_n,
            "hotkey_registered": hotkey_reg,
            "hotkey_label": hotkey_lbl,
        },
        "release_live_ax_restore": {
            "crash_recovery_source": "seeded_managed_dock_record",
            "target_original_frame": rel_target_original,
            "before_frame": rel_before_frame,
            "after_frame": rel_after_frame,
            "managed_dock_cleared": rel_md_cleared,
        },
        "sliver_nonactivating_panel_verified": bool(sliver_m),
        "sidebar_accessory_verified": bool(sidebar_m),
        "accessibility_denied_fallback_verified": accessibility_denied_fallback_verified,
        "denied_fallback_mode": "simulated_force_floating_dock",
    }
    return case1, provenance, trace1


def run_case2_driver_dock_ui_and_screenshots(
    tmp_root: Path, provenance: dict[str, Any], version_str: str
) -> tuple[dict[str, Any], dict[str, Any]]:
    snap_path = tmp_root / "mock-snapshot.json"
    snap_path.write_text(json.dumps(mock_snapshot_json()))

    shot_modal = EVIDENCE_DIR / "shot-m45b-dock-modal-stale-grant.png"
    shot_docked = EVIDENCE_DIR / "shot-m45b-docked-rail-divider.png"
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)

    cfg_2a = tmp_root / "case2a-cfg.json"
    cmds_2a = [
        "find id:btn-open-ax-settings",
        "find id:btn-recheck-ax",
        "find id:btn-save-layout",
        "find id:btn-hk-ctrl+opt+space",
        f"screenshot {shot_modal}",
        "click id:btn-close-dock-modal",
        "find id:btn-restore-recovery",
        "find id:btn-dismiss-recovery",
    ]
    rc_a, rep_a, err_a = run_driver_session(
        cmds_2a,
        env_extra={
            "CALLYARD_COMPANION_CONFIG": str(cfg_2a),
            "CALLYARD_FORCE_FLOATING_DOCK": "1",
            "CALLYARD_DRIVER_MOCK_SNAPSHOT": str(snap_path),
            "CALLYARD_DRIVER_MOCK_DOCK": "stale_grant",
            "CALLYARD_COMPANION_WINDOW_WIDTH": "396",
            "CALLYARD_COMPANION_WINDOW_HEIGHT": "720",
        },
    )
    finds_2a = assert_driver_ok("Case 2a stale_grant dock modal", rc_a, rep_a, cmds_2a, err_a)
    stale_grant_modal_verified = all(
        bool(finds_2a.get(sel))
        for sel in (
            "id:btn-open-ax-settings",
            "id:btn-recheck-ax",
            "id:btn-save-layout",
            "id:btn-hk-ctrl+opt+space",
        )
    )
    recovery_banner_verified = all(
        bool(finds_2a.get(sel))
        for sel in ("id:btn-restore-recovery", "id:btn-dismiss-recovery")
    )

    cfg_2b = tmp_root / "case2b-cfg.json"
    cmds_2b = [
        "find id:btn-collapse-sliver",
        "find id:btn-dock-menu",
        f"screenshot {shot_docked}",
    ]
    rc_b, rep_b, err_b = run_driver_session(
        cmds_2b,
        env_extra={
            "CALLYARD_COMPANION_CONFIG": str(cfg_2b),
            "CALLYARD_FORCE_FLOATING_DOCK": "1",
            "CALLYARD_DRIVER_MOCK_SNAPSHOT": str(snap_path),
            "CALLYARD_DRIVER_MOCK_DOCK": "docked_left",
            "CALLYARD_COMPANION_WINDOW_WIDTH": "380",
            "CALLYARD_COMPANION_WINDOW_HEIGHT": "680",
        },
    )
    finds_2b = assert_driver_ok("Case 2b docked rail divider", rc_b, rep_b, cmds_2b, err_b)
    docked_rail_controls_verified = all(
        bool(finds_2b.get(sel)) for sel in ("id:btn-collapse-sliver", "id:btn-dock-menu")
    )

    screenshots = []
    for sh_path in (shot_modal, shot_docked):
        raw = sh_path.read_bytes()
        if not raw.startswith(b"\x89PNG\r\n\x1a\n") or len(raw) < 4000:
            raise RuntimeError(f"Invalid PNG screenshot {sh_path} ({len(raw)} bytes)")
        screenshots.append(
            {
                "name": sh_path.name,
                "path": f"docs/evidence/M4.5b/{sh_path.name}",
                "bytes": len(raw),
                "sha256": hashlib.sha256(raw).hexdigest(),
            }
        )

    shot_sha_map = {s["name"]: s["sha256"] for s in screenshots}
    case2 = {
        "case_id": "m45b-live-driver-dock-modal-split-divider-and-sliver-ui",
        "version": version_str,
        "status": "pass",
        "evidence_file": "docs/evidence/M4.5b/live-docking-phase-b.md",
        "observations": {
            **provenance,
            "stale_grant_modal_verified": stale_grant_modal_verified,
            "recovery_banner_verified": recovery_banner_verified,
            "docked_rail_controls_verified": docked_rail_controls_verified,
            "screenshots_count": len(screenshots),
        },
    }
    return case2, {
        "simulated_dock_states": ["stale_grant", "docked_left"],
        "verified_visible_controls": {**finds_2a, **finds_2b},
        "screenshots": screenshots,
        "screenshot_sha256": shot_sha_map,
    }


def cleanup_disposable_resources(cleanup_reg: dict[str, Any]) -> None:
    """Guaranteed leak-free cleanup of every registered disposable window/process (`R2-M7`, `R3-F`,
    `R4-P2`). Each step catches `TimeoutExpired`/errors independently so one hung step NEVER skips
    cleaning up remaining disposable windows."""
    cmux_ws_ids = list(cleanup_reg.get("cmux_workspaces") or [])
    for ws_id in cmux_ws_ids:
        try:
            run_cmd([CMUX_BIN, "workspace", str(ws_id), "close"], timeout=8.0)
        except Exception:
            pass
    cmux_pair = cleanup_reg.get("cmux_window")
    if cmux_pair:
        try:
            close_window_via_ax(cmux_pair[1], cmux_pair[0])
        except Exception:
            pass
    rex_win = cleanup_reg.get("rex_window")
    if rex_win:
        try:
            close_window_via_ax(rex_win[1], rex_win[0])
        except Exception:
            pass
    term_as_id = int(cleanup_reg.get("term_as_id", 0) or 0)
    term_child_pid = int(cleanup_reg.get("term_child_pid", 0) or 0)
    term_tty = str(cleanup_reg.get("term_tty", "") or "")
    if term_as_id or term_child_pid or term_tty:
        try:
            close_disposable_terminal_window(term_as_id, term_child_pid, term_tty)
        except Exception:
            pass
    for wid, pid in cleanup_reg.get("extra_windows", []):
        try:
            close_window_via_ax(pid, wid)
        except Exception:
            pass
    for d in cleanup_reg.get("extra_dirs", []):
        try:
            shutil.rmtree(d, ignore_errors=True)
        except Exception:
            pass


def spawn_disposable_terminal_window(
    pid_file: Path,
    codex_home: Path,
    title_token: str,
    cleanup_reg: dict[str, Any],
    *,
    run_codex: bool = True,
) -> tuple[int, int, int, int]:
    """Creates a uniquely titled disposable `Terminal.app` window (optionally running
    `codex app-server`), verifying `as_win_id not in before` BEFORE registering it for cleanup
    and sweeping any newly appeared disposable Terminal window on error or timeout (`R2-H4`, `R3-F`,
    `R4-P2`)."""
    # Emit OSC 0/2 AFTER zsh/oh-my-zsh `preexec` and right before `exec` so the unique
    # `title_token` sticks in Terminal.app's `AXTitle` (`strict_title_match=True`).
    # Double-escape backslashes because `cmd_str` is embedded inside an AppleScript double-quoted string.
    osc_title = f"printf '\\\\033]0;{title_token}\\\\007\\\\033]2;{title_token}\\\\007'"
    if run_codex:
        codex_bin = shutil.which("codex") or "/opt/homebrew/bin/codex"
        if not Path(codex_bin).is_file():
            raise RuntimeError("`codex` binary not found for disposable Terminal.app harness root")
        codex_home.mkdir(parents=True, exist_ok=True)
        cmd_str = (
            f"echo $$ > {pid_file} && {osc_title} && "
            f"CODEX_HOME={codex_home} exec {codex_bin} app-server"
        )
    else:
        cmd_str = f"echo $$ > {pid_file} && {osc_title} && exec /bin/sleep 120"

    before = {
        w["window_id"]
        for w in list_cg_windows(on_screen_only=False)
        if w["owner"] == "Terminal"
    }
    applescript = (
        'tell application "Terminal"\n'
        f'  set t to do script "{cmd_str}"\n'
        '  set w to first window whose tabs contains t\n'
        '  set title displays custom title of t to true\n'
        f'  set custom title of t to "{title_token}"\n'
        f'  set custom title of w to "{title_token}"\n'
        '  set visible of w to true\n'
        '  return ((id of w) as text) & "," & (tty of t)\n'
        'end tell'
    )
    try:
        r = run_cmd(["/usr/bin/osascript", "-e", applescript], timeout=12.0)
    except subprocess.TimeoutExpired as exc:
        if pid_file.is_file() and pid_file.read_text().strip().isdigit():
            cleanup_reg["term_child_pid"] = int(pid_file.read_text().strip())
        for w in list_cg_windows(on_screen_only=False):
            if w["owner"] == "Terminal" and w["window_id"] not in before:
                cleanup_reg.setdefault("extra_windows", []).append((w["window_id"], w["pid"]))
        raise RuntimeError(
            "Timed out creating disposable Terminal.app window (check macOS Automation permission)"
        ) from exc
    out_parts = (r.stdout or "").strip().split(",", 1)
    if r.returncode != 0 or not out_parts[0].isdigit():
        # R3-F + R6: If `do script` opened a window/child before a later AppleScript error, record
        # both child PID and any new Terminal window outside `before` for cleanup!
        if pid_file.is_file() and pid_file.read_text().strip().isdigit():
            cleanup_reg["term_child_pid"] = int(pid_file.read_text().strip())
        for w in list_cg_windows(on_screen_only=False):
            if w["owner"] == "Terminal" and w["window_id"] not in before:
                cleanup_reg.setdefault("extra_windows", []).append((w["window_id"], w["pid"]))
        raise RuntimeError(
            f"Failed creating disposable Terminal.app window: rc={r.returncode} out={r.stdout!r} err={r.stderr!r}"
        )
    as_win_id = int(out_parts[0])
    term_tty = out_parts[1].strip() if len(out_parts) > 1 else ""
    # R3-F: NEVER register a preexisting window ID for cleanup!
    if as_win_id in before:
        raise RuntimeError(
            f"Terminal.app AppleScript returned preexisting window id {as_win_id}; refusing to touch it!"
        )
    cleanup_reg["term_as_id"] = as_win_id
    if re.fullmatch(r"/dev/ttys[0-9]+", term_tty):
        cleanup_reg["term_tty"] = term_tty
    # Ensure Terminal.app is unhidden (e.g. if freshly background-launched by AppleScript) so its
    # disposable window appears in `kCGWindowListOptionOnScreenOnly` for Companion enumeration.
    run_cmd(
        [
            "/usr/bin/osascript",
            "-e",
            'tell application "System Events" to set visible of application process "Terminal" to true',
        ],
        timeout=5.0,
    )
    wid = 0
    pid = 0
    deadline = time.time() + 12.0
    while time.time() < deadline:
        for w in list_cg_windows(on_screen_only=True):
            if w["owner"] == "Terminal" and w["window_id"] not in before:
                if w["window_id"] == as_win_id:
                    wid, pid = w["window_id"], w["pid"]
                    break
        if wid and pid_file.is_file() and pid_file.read_text().strip().isdigit():
            cpid = int(pid_file.read_text().strip())
            cleanup_reg["term_child_pid"] = cpid
            if not run_codex:
                return wid, pid, as_win_id, cpid
            comm = run_cmd(["ps", "-o", "comm=", "-p", str(cpid)], timeout=3.0).stdout.strip()
            if "codex" in Path(comm).name.lower():
                return wid, pid, as_win_id, cpid
        time.sleep(0.15)
    raise RuntimeError(
        f"Disposable Terminal.app CGWindow matching AppleScript id {as_win_id} or child PID did not appear"
    )


def _pids_on_tty(term_tty: str) -> list[int]:
    if not re.fullmatch(r"/dev/ttys[0-9]+", term_tty):
        return []
    short_tty = term_tty.removeprefix("/dev/")
    r = run_cmd(["ps", "-t", short_tty, "-o", "pid="], timeout=4.0)
    if r.returncode != 0:
        return []
    out: list[int] = []
    for line in r.stdout.splitlines():
        s = line.strip()
        if s.isdigit():
            p = int(s)
            if p > 1 and p != os.getpid():
                out.append(p)
    return out


def close_disposable_terminal_window(
    as_win_id: int, codex_pid: int, term_tty: str = ""
) -> None:
    """Terminates every process on ONLY the disposable tab's tty FIRST (preventing Terminal's
    'Do you want to terminate running processes?' sheet even if the shell stalled before `exec`),
    then closes ONLY the verified window ID (`H11`)."""
    if codex_pid > 1:
        try:
            os.kill(codex_pid, signal.SIGTERM)
        except OSError:
            pass
    if term_tty:
        for sig in (signal.SIGHUP, signal.SIGTERM, signal.SIGKILL):
            pids = _pids_on_tty(term_tty)
            if not pids:
                break
            for p in pids:
                try:
                    os.kill(p, sig)
                except OSError:
                    pass
            deadline = time.time() + 0.45
            while time.time() < deadline and _pids_on_tty(term_tty):
                time.sleep(0.05)
    elif codex_pid > 1:
        time.sleep(0.25)
    if as_win_id > 0:
        try:
            run_cmd(
                [
                    "/usr/bin/osascript",
                    "-e",
                    f'tell application "Terminal" to close (every window whose id is {as_win_id}) saving no',
                ],
                timeout=8.0,
            )
        except subprocess.TimeoutExpired:
            pass


def _cmux_workspace_ids() -> set[str] | None:
    """Lists current cmux workspace IDs, returning `None` on ANY CLI or parse failure so callers
    FAIL CLOSED and NEVER mistake a failed baseline inventory for an empty set (`Astra B1`)."""
    try:
        r = run_cmd([CMUX_BIN, "window", "list", "--json"], timeout=6.0)
        if r.returncode != 0:
            return None
        wins = json.loads(r.stdout)
        if not isinstance(wins, list):
            return None
        out: set[str] = set()
        for w in wins:
            if not isinstance(w, dict):
                return None
            for ws in w.get("workspaces") or []:
                if isinstance(ws, str):
                    out.add(ws)
        return out
    except Exception:
        return None


def spawn_disposable_cmux_window(cleanup_reg: dict[str, Any]) -> tuple[int, int]:
    if not Path(CMUX_BIN).is_file():
        raise RuntimeError("cmux 2 CLI missing")
    before = {
        w["window_id"]
        for w in list_cg_windows(on_screen_only=False)
        if w["owner"].lower().startswith("cmux")
    }
    before_ws = _cmux_workspace_ids()
    if before_ws is None:
        raise RuntimeError(
            "Could not enumerate baseline cmux workspaces (`Astra B1`); refusing to spawn or close any cmux workspace."
        )

    def _record_new_ws() -> None:
        after_ws = _cmux_workspace_ids()
        if after_ws is None:
            return
        new_ws = sorted(after_ws - before_ws)
        # Astra B1: Only register exact single newly created workspace (never close ambiguous or
        # concurrently created operator workspaces!).
        if len(new_ws) == 1:
            reg = cleanup_reg.setdefault("cmux_workspaces", [])
            if new_ws[0] not in reg:
                reg.append(new_ws[0])

    try:
        r = run_cmd([CMUX_BIN, "app", "new-window"], timeout=10.0)
    except subprocess.TimeoutExpired as exc:
        _record_new_ws()
        for w in list_cg_windows(on_screen_only=False):
            if w["owner"].lower().startswith("cmux") and w["window_id"] not in before:
                cleanup_reg["cmux_window"] = (w["window_id"], w["pid"])
                break
        raise RuntimeError("Timed out running `cmux app new-window`") from exc
    if r.returncode != 0:
        _record_new_ws()
        for w in list_cg_windows(on_screen_only=False):
            if w["owner"].lower().startswith("cmux") and w["window_id"] not in before:
                cleanup_reg["cmux_window"] = (w["window_id"], w["pid"])
                break
        raise RuntimeError(f"cmux app new-window failed: {r.stderr}")
    _record_new_ws()
    deadline = time.time() + 8.0
    while time.time() < deadline:
        for w in list_cg_windows(on_screen_only=True):
            if w["owner"].lower().startswith("cmux") and w["window_id"] not in before:
                _record_new_ws()
                pair = (w["window_id"], w["pid"])
                cleanup_reg["cmux_window"] = pair
                return pair
        time.sleep(0.15)
    _record_new_ws()
    # R3-F: Check off-screen windows too before raising so zero cmux windows leak!
    for w in list_cg_windows(on_screen_only=False):
        if w["owner"].lower().startswith("cmux") and w["window_id"] not in before:
            cleanup_reg["cmux_window"] = (w["window_id"], w["pid"])
            break
    raise RuntimeError("Disposable cmux 2 window did not appear")


def spawn_disposable_rex_window(
    cleanup_reg: dict[str, Any], tmp_root: Path, title_token: str
) -> tuple[int, int]:
    """Spawns a dedicated NEW disposable Rex window using exact action ID `client.window.new`
    (falling back to `new session named ... at ...`). REQUIRES Rex to ALREADY be running with its
    windows loaded so the probe NEVER races restored operator windows or triggers mid-run
    Automation prompts (`C3`, `R3-F`, `R4-P1`, `R4-P2`)."""
    rex_app = Path("/Applications/Rex.app")
    if not rex_app.exists():
        raise RuntimeError("Rex.app not installed")
    if run_cmd(["pgrep", "-x", "Rex"], timeout=3.0).returncode != 0:
        raise RuntimeError(
            "Rex.app is not running (`R4-P1`/`R4-P2`). Open Rex.app and let its windows finish "
            "loading before running preflight / live verification so restored sessions are never raced."
        )

    before = {
        w["window_id"]
        for w in list_cg_windows(on_screen_only=False)
        if w["owner"].lower() == "rex"
    }

    # Ensure Rex is unhidden before creating the disposable window so it enters `on_screen_only=True`.
    run_cmd(
        [
            "/usr/bin/osascript",
            "-e",
            'tell application "System Events" to set visible of application process "Rex" to true',
        ],
        timeout=5.0,
    )

    # 1. R3-F: Invoke Rex's exact `client.window.new` action ID (`Rex.sdef`)!
    try:
        perf = run_cmd(
            ["/usr/bin/osascript", "-e", 'tell application "Rex" to perform "client.window.new"'],
            timeout=10.0,
        )
    except subprocess.TimeoutExpired as exc:
        for w in list_cg_windows(on_screen_only=False):
            if w["owner"].lower() == "rex" and w["window_id"] not in before:
                cleanup_reg["rex_window"] = (w["window_id"], w["pid"])
                break
        raise RuntimeError(
            "Timed out running Rex AppleScript `client.window.new` (check macOS Automation permission)"
        ) from exc
    if perf.returncode == 0:
        deadline = time.time() + 6.0
        while time.time() < deadline:
            for w in list_cg_windows(on_screen_only=True):
                if w["owner"].lower() == "rex" and w["window_id"] not in before:
                    pair = (w["window_id"], w["pid"])
                    cleanup_reg["rex_window"] = pair
                    return pair
            time.sleep(0.2)
        # Check off-screen windows too before falling back so we never open a duplicate window!
        for w in list_cg_windows(on_screen_only=False):
            if w["owner"].lower() == "rex" and w["window_id"] not in before:
                pair = (w["window_id"], w["pid"])
                cleanup_reg["rex_window"] = pair
                return pair

    # 2. Fallback: native `Rex.sdef` `new session named "<token>" at "<tmp_root>"`
    new_sess_script = (
        'tell application "Rex"\n'
        f'  new session named "{title_token}" at "{tmp_root}"\n'
        'end tell'
    )
    try:
        ns = run_cmd(["/usr/bin/osascript", "-e", new_sess_script], timeout=10.0)
    except subprocess.TimeoutExpired as exc:
        for w in list_cg_windows(on_screen_only=False):
            if w["owner"].lower() == "rex" and w["window_id"] not in before:
                cleanup_reg.setdefault("extra_windows", []).append((w["window_id"], w["pid"]))
        raise RuntimeError(
            "Timed out running Rex AppleScript `new session` (check macOS Automation permission)"
        ) from exc
    if ns.returncode != 0:
        for w in list_cg_windows(on_screen_only=False):
            if w["owner"].lower() == "rex" and w["window_id"] not in before:
                cleanup_reg.setdefault("extra_windows", []).append((w["window_id"], w["pid"]))
        raise RuntimeError(
            f"Rex native AppleScript failed (client.window.new rc={perf.returncode} err={perf.stderr!r}, "
            f"new_session_err={ns.stderr!r}); refusing to touch preexisting windows (`C3`, `R3-F`)."
        )
    deadline = time.time() + 8.0
    while time.time() < deadline:
        for w in list_cg_windows(on_screen_only=True):
            if w["owner"].lower() == "rex" and w["window_id"] not in before:
                pair = (w["window_id"], w["pid"])
                cleanup_reg["rex_window"] = pair
                return pair
        time.sleep(0.2)
    for w in list_cg_windows(on_screen_only=False):
        if w["owner"].lower() == "rex" and w["window_id"] not in before:
            cleanup_reg.setdefault("extra_windows", []).append((w["window_id"], w["pid"]))
    raise RuntimeError(
        "Disposable Rex window outside preexisting window set did not appear (`R3-F`, `R4-P1`)"
    )


def close_window_via_ax(pid: int, window_id: int) -> None:
    app = _AS.AXUIElementCreateApplication(int(pid))
    if not app:
        return
    k_wins = _cf_str("AXWindows")
    k_close = _cf_str("AXCloseButton")
    k_press = _cf_str("AXPress")
    wins_ptr = ctypes.c_void_p(0)
    try:
        if _AS.AXUIElementCopyAttributeValue(app, k_wins, ctypes.byref(wins_ptr)) != 0 or not wins_ptr.value:
            return
        n = _CF.CFArrayGetCount(wins_ptr.value)
        for idx in range(n):
            el = _CF.CFArrayGetValueAtIndex(wins_ptr.value, idx)
            wid = ctypes.c_uint32(0)
            if _AS._AXUIElementGetWindow(el, ctypes.byref(wid)) == 0 and wid.value == window_id:
                btn_ptr = ctypes.c_void_p(0)
                if _AS.AXUIElementCopyAttributeValue(el, k_close, ctypes.byref(btn_ptr)) == 0 and btn_ptr.value:
                    _AS.AXUIElementPerformAction(btn_ptr.value, k_press)
                    _CF.CFRelease(btn_ptr.value)
                break
    finally:
        if wins_ptr.value:
            _CF.CFRelease(wins_ptr.value)
        _CF.CFRelease(app)
        for k in (k_wins, k_close, k_press):
            _CF.CFRelease(k)


def strip_agent_env() -> dict[str, str]:
    prefixes = (
        "CLAUDE",
        "CODEX_",
        "ANTIGRAVITY_",
        "PI_",
        "OMP_",
        "OPENCODE",
        "AGENT_",
        "CALLYARD_",
    )
    clean: dict[str, str] = {}
    for k, v in os.environ.items():
        if k in ("CLAUDECODE", "AI_AGENT", "OPENCODE", "TMUX", "TMUX_PANE") or any(
            k.startswith(p) for p in prefixes
        ):
            continue
        clean[k] = v
    return clean


def run_case3_live_ax_docking_and_hosts(
    tmp_root: Path, provenance: dict[str, Any], version_str: str
) -> tuple[dict[str, Any], dict[str, Any]]:
    if not _AS.AXIsProcessTrusted():
        raise RuntimeError(
            "Case 3 FAIL CLOSED: AXIsProcessTrusted() is False for this process. "
            "Grant macOS Accessibility permission in System Settings -> Privacy & Security -> Accessibility "
            "before running live AX docking verification."
        )

    preexisting_term_frames = {
        w["window_id"]: dict(w["frame"])
        for w in list_cg_windows(on_screen_only=False)
        if w["owner"] == "Terminal"
    }
    preexisting_term_sorted_ids = sorted(preexisting_term_frames.keys())
    preexisting_frames_before_trace = [
        {"slot": idx, "frame": preexisting_term_frames[wid]}
        for idx, wid in enumerate(preexisting_term_sorted_ids)
    ]
    term_title_token = f"CALLYARD-M45B-DISP-{os.getpid()}"
    rex_title_token = f"CALLYARD-M45B-REX-{os.getpid()}"

    cleanup_reg: dict[str, Any] = {}
    daemon_proc: subprocess.Popen[str] | None = None
    driver_sess: InteractiveDriverSession | None = None

    try:
        # 1. Create 3 disposable host windows (Terminal.app, cmux 2, Rex) — registering each into
        #    `cleanup_reg` immediately upon creation (`M11`, `C2`, `C3`, `H11`, `R2-M7`)!
        term_wid, term_pid, _term_as_id, term_codex_pid = spawn_disposable_terminal_window(
            tmp_root / "term-codex.pid",
            tmp_root / "codex-home",
            term_title_token,
            cleanup_reg,
            run_codex=True,
        )
        ax_set_window_frame(term_pid, term_wid, 40.0, 80.0, 1080.0, 620.0)
        time.sleep(0.35)
        tw0 = find_cg_window(term_wid)
        if not tw0:
            raise RuntimeError("Disposable Terminal.app window vanished")

        cmux_pair = spawn_disposable_cmux_window(cleanup_reg)
        ax_set_window_frame(cmux_pair[1], cmux_pair[0], 60.0, 90.0, 1060.0, 620.0)
        time.sleep(0.35)

        rex_pair = spawn_disposable_rex_window(cleanup_reg, tmp_root, rex_title_token)
        ax_set_window_frame(rex_pair[1], rex_pair[0], 60.0, 100.0, 1060.0, 600.0)
        time.sleep(0.35)

        # 2. Interactive live AX docking across ALL 3 hosts measuring REAL frames while docked,
        #    split-divider lockstep resize, `managed_dock` persistence, and sliver focus (`H10`)!
        snap_path = tmp_root / "case3-mock-snap.json"
        snap_path.write_text(json.dumps(mock_snapshot_json()))
        live_cfg = tmp_root / "case3-companion.json"
        # Start Companion at 460px so our lockstep split-divider drag (`457 -> 340`) runs cleanly
        # inside the viewport and widens the real `Terminal.app` window in lockstep!
        initial_dock_width = 460.0
        live_cfg.write_text(
            json.dumps(
                {
                    "theme": "switchboard_obsidian",
                    "window_width": initial_dock_width,
                    "window_height": 620.0,
                    "preferred_dock_side": "docked_left",
                }
            )
        )
        os.chmod(live_cfg, 0o600)

        driver_sess = InteractiveDriverSession(
            env_extra={
                "CALLYARD_COMPANION_CONFIG": str(live_cfg),
                "CALLYARD_DRIVER_MOCK_SNAPSHOT": str(snap_path),
                "CALLYARD_COMPANION_WINDOW_WIDTH": str(int(initial_dock_width)),
                "CALLYARD_COMPANION_WINDOW_HEIGHT": "620",
            },
            stderr_log=tmp_root / "case3-driver-stderr.log",
        )
        driver_pid = driver_sess.pid
        driver_sess.send("wait 350")

        hosts_verified: dict[str, dict[str, Any]] = {}
        after_drag_host_frame: dict[str, float] = {}
        term_while_docked_frame: dict[str, float] = {}
        resized_w = 0.0

        for host_key, wid in (
            ("terminal", term_wid),
            ("cmux2", cmux_pair[0]),
            ("rex", rex_pair[0]),
        ):
            before_w = find_cg_window(wid)
            if not before_w:
                raise RuntimeError(f"Disposable {host_key} window #{wid} vanished before attach")
            before_frame = dict(before_w["frame"])

            driver_sess.send("click id:btn-dock-menu")
            driver_sess.send("wait 200")
            driver_sess.click_attach_window(wid)
            driver_sess.send("wait 500")

            docked_w = find_cg_window(wid)
            if not docked_w:
                raise RuntimeError(f"Disposable {host_key} window #{wid} vanished while docked")
            docked_frame = dict(docked_w["frame"])
            cfg_while = json.loads(live_cfg.read_text())
            md_while = cfg_while.get("managed_dock")
            md_present = isinstance(md_while, dict) and md_while.get("window_id") == wid

            shrink_px = before_frame["width"] - docked_frame["width"]
            if shrink_px < 180.0:
                raise RuntimeError(
                    f"Host {host_key} did not genuinely shrink when docked: before={before_frame}, docked={docked_frame}"
                )
            if not md_present:
                raise RuntimeError(
                    f"managed_dock not persisted for {host_key} while docked: {cfg_while}"
                )

            if host_key == "terminal":
                term_while_docked_frame = dict(docked_frame)
                # Real lockstep split-divider drag narrowing Companion `460 -> 340` AND widening
                # real `Terminal.app` in lockstep (`H2`, `H10`)!
                driver_sess.send("drag 457 300 340 300 steps=6")
                driver_sess.send("wait 600")
                drag_w = find_cg_window(wid)
                if not drag_w:
                    raise RuntimeError("Disposable Terminal window vanished after split-divider drag")
                after_drag_host_frame = dict(drag_w["frame"])
                cfg_drag = json.loads(live_cfg.read_text())
                resized_w = float(cfg_drag.get("window_width", 0.0))
                if not (300.0 <= resized_w <= 385.0):
                    raise RuntimeError(
                        f"Split-divider drag did not persist narrowed width in companion.json (got {resized_w})"
                    )
                if after_drag_host_frame["width"] - term_while_docked_frame["width"] < 50.0:
                    raise RuntimeError(
                        f"Terminal.app did not widen in lockstep during split-divider drag: "
                        f"before_drag={term_while_docked_frame}, after_drag={after_drag_host_frame}"
                    )

            driver_sess.send("click id:btn-dock-menu")
            driver_sess.send("wait 150")
            driver_sess.send("click id:btn-modal-detach")
            driver_sess.send("wait 500")
            driver_sess.send("click id:btn-close-dock-modal")
            driver_sess.send("wait 150")

            after_w = find_cg_window(wid)
            if not after_w:
                raise RuntimeError(f"Disposable {host_key} window #{wid} vanished after detach")
            after_frame = dict(after_w["frame"])
            cfg_after_det = json.loads(live_cfg.read_text())
            md_cleared = cfg_after_det.get("managed_dock") is None
            restore_delta = abs(after_frame["width"] - before_frame["width"])
            if restore_delta > 32.0 or not md_cleared:
                raise RuntimeError(
                    f"Host {host_key} did not restore cleanly on detach: "
                    f"before={before_frame}, after={after_frame}, md_cleared={md_cleared}"
                )

            hosts_verified[host_key] = {
                "disposable_window_id": wid,
                "before_attach_frame": before_frame,
                "while_docked_frame": docked_frame,
                "after_detach_frame": after_frame,
                "shrink_px": round(shrink_px, 2),
                "restore_delta_px": round(restore_delta, 2),
                "managed_dock_present_while_docked": md_present,
                "managed_dock_cleared_after_detach": md_cleared,
                "attached_and_detached_ok": True,
            }

        # Re-attach Terminal.app, verify genuine shrink BEFORE collapse (`Claude M2`), collapse to
        # 14px non-activating sliver measuring live frontmost PID & 4-axis restoration, AND click
        # the live 14px sliver to re-expand proving zero orphaned sliver windows (`Astra H2`)!
        term_before_sliver = dict(find_cg_window(term_wid)["frame"])  # type: ignore[index]
        driver_sess.send("click id:btn-dock-menu")
        driver_sess.send("wait 150")
        driver_sess.click_attach_window(term_wid)
        driver_sess.send("wait 450")

        tw_while_docked_for_sliver = find_cg_window(term_wid)
        if not tw_while_docked_for_sliver:
            raise RuntimeError("Disposable Terminal window missing while docked before sliver collapse")
        sliver_while_docked_host_frame = dict(tw_while_docked_for_sliver["frame"])
        sliver_dock_shrink_px = term_before_sliver["width"] - sliver_while_docked_host_frame["width"]
        if sliver_dock_shrink_px < 180.0:
            raise RuntimeError(
                f"Host window did not shrink >=180px before sliver collapse (`Claude M2`): "
                f"before={term_before_sliver}, docked={sliver_while_docked_host_frame}"
            )

        activate_app_pid_ns(term_pid)
        time.sleep(0.2)
        driver_sess.send("click id:btn-collapse-sliver")
        driver_sess.send("wait 500")

        sliver_frontmost_pid_after = frontmost_app_pid()
        tw_after_sliver = find_cg_window(term_wid)
        if not tw_after_sliver:
            raise RuntimeError("Disposable Terminal window missing after collapse to sliver")
        sliver_host_after_frame = dict(tw_after_sliver["frame"])
        restored_delta = abs(sliver_host_after_frame["width"] - term_before_sliver["width"])

        # Astra H2: Click the live 14px sliver rail to expand Companion back, verify the sliver
        # window closes (zero orphaned native panel!) AND Terminal shrinks back in lockstep!
        wins_collapsed = driver_sess.send("windows").get("windows") or []
        sliver_win_entry = next(
            (w for w in wins_collapsed if float(w.get("width", 999)) <= 30.0 and w.get("visible")),
            None,
        )
        if not sliver_win_entry:
            raise RuntimeError(
                f"Could not locate open 14px sliver window after collapse (`Astra H2`): {wins_collapsed}"
            )
        driver_sess.send(f"target {sliver_win_entry['id']}")
        driver_sess.send("click 7 120")
        # Clicking the 14px sliver closes the sliver target window (`Astra H2`); sleep on Python's
        # side before calling `windows` so `gpui-kit` does not reject `wait` on the closed target!
        time.sleep(0.75)

        wins_after_click = driver_sess.send("windows").get("windows") or []
        remaining_slivers = [
            w for w in wins_after_click if float(w.get("width", 999)) <= 30.0
        ]
        sidebar_after_click = next(
            (w for w in wins_after_click if float(w.get("width", 0)) >= 280.0),
            None,
        )
        sliver_window_closed_after_click = len(remaining_slivers) == 0 and sidebar_after_click is not None
        tw_after_reexpand = find_cg_window(term_wid)
        if not tw_after_reexpand:
            raise RuntimeError("Disposable Terminal window missing after clicking sliver to expand")
        sliver_reexpanded_host_frame = dict(tw_after_reexpand["frame"])
        reexpand_shrink_px = term_before_sliver["width"] - sliver_reexpanded_host_frame["width"]
        sliver_click_reexpand_verified = (
            sliver_window_closed_after_click and reexpand_shrink_px >= 180.0
        )
        if not sliver_click_reexpand_verified:
            raise RuntimeError(
                f"Clicking live 14px sliver failed to close sliver or re-shrink host (`Astra H2`): "
                f"wins_after={wins_after_click}, orig={term_before_sliver}, reexpanded={sliver_reexpanded_host_frame}"
            )

        # Target the re-expanded sidebar and detach cleanly so Terminal restores before Step 3.
        driver_sess.send(f"target {sidebar_after_click['id']}")
        driver_sess.send("click id:btn-dock-menu")
        driver_sess.send("wait 150")
        driver_sess.send("click id:btn-modal-detach")
        driver_sess.send("wait 500")
        driver_sess.send("click id:btn-close-dock-modal")
        driver_sess.send("wait 150")

        rc_live, stderr_txt = driver_sess.close()
        driver_sess = None
        if rc_live != 0:
            raise RuntimeError(f"Case 3 interactive driver exited rc={rc_live}: {redact(stderr_txt[-600:])}")

        cfg_mode = live_cfg.stat().st_mode & 0o777
        if cfg_mode != 0o600:
            raise RuntimeError(f"Expected private 0600 mode on {live_cfg}, got {oct(cfg_mode)}")
        sliver_panel_ok = (
            "event=sliver_opened panel=class=GPUIPanel nonactivating=true" in stderr_txt
            and "event=sliver_closed" in stderr_txt
        )
        # R2-M6: Require frontmost app after collapse to strictly remain `term_pid` (NOT merely
        # `!= driver_pid`, rejecting `-1` or unrelated processes!).
        sliver_focus_preserved = (
            sliver_panel_ok
            and sliver_frontmost_pid_after == term_pid
            and sliver_frontmost_pid_after > 0
            and sliver_frontmost_pid_after != driver_pid
        )
        if not sliver_focus_preserved:
            raise RuntimeError(
                f"Sliver focus check failed: panel_ok={sliver_panel_ok}, "
                f"frontmost_after={sliver_frontmost_pid_after}, expected_term_pid={term_pid}, "
                f"driver_pid={driver_pid}"
            )
        for axis in ("x", "y", "width", "height"):
            if abs(sliver_host_after_frame[axis] - term_before_sliver[axis]) > 32.0:
                raise RuntimeError(
                    f"Host window {axis} did not restore cleanly on collapse: orig={term_before_sliver}, after={sliver_host_after_frame}"
                )

        # 3. Vorssaint-plus Layout with strict unique `title_hint` (`C2`, `R2-M5`): scramble
        #    disposable Terminal.app -> Apply via UI -> verify disposable moved & operator untouched!
        layout_cfg = tmp_root / "case3-layout.json"
        ax_set_window_frame(term_pid, term_wid, 70.0, 90.0, 920.0, 580.0)
        time.sleep(0.35)
        saved_term_frame = dict(find_cg_window(term_wid)["frame"])  # type: ignore[index]
        term_display_id = display_id_for_frame(saved_term_frame)

        layout_cfg.write_text(
            json.dumps(
                {
                    "theme": "switchboard_obsidian",
                    "saved_layouts": [
                        {
                            "id": "m45b-probe-layout",
                            "name": "M45b Probe Layout",
                            "slots": [
                                {
                                    "app_id": "com.apple.Terminal",
                                    "app_name": "Terminal",
                                    "title_hint": term_title_token,
                                    "strict_title_match": True,
                                    "display_id": term_display_id,
                                    "norm_x": 0.08,
                                    "norm_y": 0.10,
                                    "norm_w": 0.56,
                                    "norm_h": 0.62,
                                }
                            ],
                            "companion_side": "floating",
                            "companion_width": 380.0,
                        }
                    ],
                }
            )
        )
        os.chmod(layout_cfg, 0o600)
        ax_set_window_frame(term_pid, term_wid, 460.0, 250.0, 580.0, 380.0)
        time.sleep(0.35)
        before_apply = dict(find_cg_window(term_wid)["frame"])  # type: ignore[index]

        cmds_apply = [
            "click id:btn-dock-menu",
            "wait 250",
            "click id:btn-apply-layout-m45b-probe-layout",
            "wait 600",
        ]
        rc_l, rep_l, err_l = run_driver_session(
            cmds_apply,
            env_extra={
                "CALLYARD_COMPANION_CONFIG": str(layout_cfg),
                "CALLYARD_DRIVER_MOCK_SNAPSHOT": str(snap_path),
                "CALLYARD_COMPANION_WINDOW_WIDTH": "396",
                "CALLYARD_COMPANION_WINDOW_HEIGHT": "720",
            },
        )
        assert_driver_ok("Case 3 Vorssaint layout apply", rc_l, rep_l, cmds_apply, err_l)
        after_apply = dict(find_cg_window(term_wid)["frame"])  # type: ignore[index]
        layout_moved = (
            abs(after_apply["x"] - before_apply["x"]) > 40.0
            or abs(after_apply["width"] - before_apply["width"]) > 40.0
        )
        if not layout_moved:
            raise RuntimeError(
                f"Vorssaint layout apply did not reposition disposable Terminal.app window: before={before_apply}, after={after_apply}"
            )

        # Verify ZERO preexisting operator Terminal.app windows moved and record before/after frames
        # for independent verifier recomputation (`C2`, `R2-L-f`)!
        operator_preexisting_terminal_windows_untouched = True
        preexisting_frames_after_trace: list[dict[str, Any]] = []
        for idx, pre_wid in enumerate(preexisting_term_sorted_ids):
            pre_frame = preexisting_term_frames[pre_wid]
            cur_w = find_cg_window(pre_wid, on_screen_only=False)
            if cur_w is None:
                operator_preexisting_terminal_windows_untouched = False
                continue
            cf = dict(cur_w["frame"])
            preexisting_frames_after_trace.append({"slot": idx, "frame": cf})
            if (
                abs(cf["x"] - pre_frame["x"]) > 2.0
                or abs(cf["y"] - pre_frame["y"]) > 2.0
                or abs(cf["width"] - pre_frame["width"]) > 2.0
                or abs(cf["height"] - pre_frame["height"]) > 2.0
            ):
                operator_preexisting_terminal_windows_untouched = False
        if not operator_preexisting_terminal_windows_untouched:
            raise RuntimeError("Preexisting operator Terminal.app window was unexpectedly modified!")

        # 4. Ownership-aware crash recovery (measured positive auto-restore + measured manual guard)!
        term_start_time = proc_start_time_secs(term_pid)
        ax_set_window_frame(term_pid, term_wid, 380.0, 80.0, 720.0, 560.0)
        time.sleep(0.35)
        shrunk_frame = dict(find_cg_window(term_wid)["frame"])  # type: ignore[index]
        rec_cfg = tmp_root / "case3-recovery.json"
        rec_payload = {
            "theme": "switchboard_obsidian",
            "managed_dock": {
                "app_id": "com.apple.Terminal",
                "pid": term_pid,
                "pid_start_time": term_start_time,
                "window_id": term_wid,
                "display_id": term_display_id,
                "side": "docked_left",
                "original_frame": saved_term_frame,
                "last_applied_frame": shrunk_frame,
                "last_observed_frame": shrunk_frame,
                "docking_gen": 9,
                "collapsed": False,
            },
        }
        rec_cfg.write_text(json.dumps(rec_payload))
        os.chmod(rec_cfg, 0o600)
        rc_r1, rep_r1, err_r1 = run_driver_session(
            ["wait 500"],
            env_extra={
                "CALLYARD_COMPANION_CONFIG": str(rec_cfg),
                "CALLYARD_DRIVER_MOCK_SNAPSHOT": str(snap_path),
            },
        )
        assert_driver_ok("Case 3 crash recovery positive", rc_r1, rep_r1, ["wait 500"], err_r1)
        recovered_frame = dict(find_cg_window(term_wid)["frame"])  # type: ignore[index]
        rec_cfg_after = json.loads(rec_cfg.read_text())
        crash_auto_restored = (
            abs(recovered_frame["x"] - saved_term_frame["x"]) <= 16.0
            and abs(recovered_frame["width"] - saved_term_frame["width"]) <= 32.0
            and rec_cfg_after.get("managed_dock") is None
        )
        if not crash_auto_restored:
            raise RuntimeError(
                f"Crash recovery failed to auto-restore matching window: expected={saved_term_frame}, got={recovered_frame}, cfg={rec_cfg_after}"
            )

        ax_set_window_frame(term_pid, term_wid, 260.0, 140.0, 660.0, 480.0)
        time.sleep(0.35)
        manual_frame = dict(find_cg_window(term_wid)["frame"])  # type: ignore[index]
        rec_cfg.write_text(json.dumps(rec_payload))
        os.chmod(rec_cfg, 0o600)
        rc_r2, rep_r2, err_r2 = run_driver_session(
            ["wait 400", "find id:btn-restore-recovery", "find id:btn-dismiss-recovery"],
            env_extra={
                "CALLYARD_COMPANION_CONFIG": str(rec_cfg),
                "CALLYARD_DRIVER_MOCK_SNAPSHOT": str(snap_path),
            },
        )
        assert_driver_ok(
            "Case 3 crash recovery manual guard",
            rc_r2,
            rep_r2,
            ["wait 400", "find id:btn-restore-recovery", "find id:btn-dismiss-recovery"],
            err_r2,
        )
        after_manual = dict(find_cg_window(term_wid)["frame"])  # type: ignore[index]
        crash_manual_preserved = (
            abs(after_manual["x"] - manual_frame["x"]) <= 6.0
            and abs(after_manual["width"] - manual_frame["width"]) <= 12.0
        )
        if not crash_manual_preserved:
            raise RuntimeError(
                f"Crash recovery improperly moved a user-rearranged window: manual={manual_frame}, after={after_manual}"
            )

        # 5. Deep Click-to-Focus (`FocusMember` positive `os_window_hint` + stale refusal negative
        #    control + REAL OS window raise verified via `NSWorkspace.frontmostApplication`, `H10`)!
        # Use a short `/tmp/cy-*` runtime dir so `broker.sock` stays well within `ADR-0005`'s 80B ceiling!
        d_tmp = Path(tempfile.mkdtemp(prefix="cy-", dir="/tmp"))
        cleanup_reg["extra_dirs"] = cleanup_reg.get("extra_dirs", []) + [d_tmp]
        rt_dir = d_tmp / "rt"
        st_dir = d_tmp / "st"
        rt_dir.mkdir(parents=True, exist_ok=True)
        st_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(rt_dir, 0o700)
        d_env = strip_agent_env()
        d_env["CALLYARD_RUNTIME_DIR"] = str(rt_dir)
        d_env["CALLYARD_STATE_DIR"] = str(st_dir)
        d_env["CALLYARD_GUARDRAILS_MODE"] = "standard"
        daemon_proc = subprocess.Popen(
            [str(CALLYARD_BIN), "daemon"],
            env=d_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        broker_sock = rt_dir / "broker.sock"
        hook_sock = rt_dir / "hook.sock"
        deadline = time.time() + 10.0
        while time.time() < deadline and not (broker_sock.exists() and hook_sock.exists()):
            time.sleep(0.1)
        if not broker_sock.exists():
            raise RuntimeError("Disposable callyard daemon failed to bind broker.sock")

        tmux_sock = d_tmp / "op.tmux"
        op_reg_out = d_tmp / "op-reg.json"
        op_stale_out = d_tmp / "op-stale-focus.json"
        rpc_helper = d_tmp / "m45b-rpc-helper.py"
        rpc_helper.write_text(
            "import json, socket, struct, sys\n"
            "def call(sock_path, req):\n"
            "  raw = json.dumps(req).encode()\n"
            "  with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:\n"
            "    s.settimeout(8.0); s.connect(sock_path)\n"
            "    s.sendall(struct.pack('>I', len(raw)) + raw)\n"
            "    hdr = b''\n"
            "    while len(hdr) < 4:\n"
            "      c = s.recv(4 - len(hdr))\n"
            "      if not c: raise RuntimeError('EOF hdr')\n"
            "      hdr += c\n"
            "    (n,) = struct.unpack('>I', hdr)\n"
            "    buf = b''\n"
            "    while len(buf) < n:\n"
            "      c = s.recv(n - len(buf))\n"
            "      if not c: raise RuntimeError('EOF body')\n"
            "      buf += c\n"
            "    return json.loads(buf.decode())\n"
            "mode = sys.argv[1]\n"
            "if mode == 'register':\n"
            "  sock_p, root_pid, cwd_p, out_p = sys.argv[2], int(sys.argv[3]), sys.argv[4], sys.argv[5]\n"
            "  req = {'protocol_version': 1, 'caller': {}, 'method': {'method': 'register_session', 'params': {\n"
            "    'harness': 'codex', 'profile_ns': 'm45b-probe', 'native_session_id': 'm45b-term-sid',\n"
            "    'root_pid': root_pid, 'harness_version': '0.179.0', 'sandbox_mode': 'workspace-write',\n"
            "    'permission_mode': 'default', 'cwd': cwd_p,\n"
            "    'endpoint_meta': {'host_env_hints': {'TERM_PROGRAM': 'Apple_Terminal'}}\n"
            "  }}}\n"
            "  open(out_p, 'w').write(json.dumps(call(sock_p, req)))\n"
            "elif mode == 'stale_focus':\n"
            "  sock_p, conv_id, stale_gen, out_p = sys.argv[2], sys.argv[3], int(sys.argv[4]), sys.argv[5]\n"
            "  req = {'protocol_version': 1, 'caller': {}, 'method': {'method': 'focus_member', 'params': {\n"
            "    'member_name': 'termfocus', 'expected_conversation_id': conv_id,\n"
            "    'expected_membership_epoch': 1, 'expected_attachment_gen': stale_gen\n"
            "  }}}\n"
            "  open(out_p, 'w').write(json.dumps(call(sock_p, req)))\n"
        )
        op_script = d_tmp / "run-op-focus.sh"
        op_script.write_text(
            "#!/bin/sh\n"
            "set -e\n"
            f'export CALLYARD_RUNTIME_DIR="{rt_dir}"\n'
            f'export CALLYARD_STATE_DIR="{st_dir}"\n'
            f'python3 "{rpc_helper}" register "{hook_sock}" "{term_codex_pid}" "{d_tmp}" "{op_reg_out}"\n'
            "sleep 0.4\n"
            f'CONV_ID=$(python3 -c "import json; d=json.load(open(\'{op_reg_out}\')); print(d[\'ok\'][\'data\'][\'conversation_id\'])")\n'
            f'ATT_GEN=$(python3 -c "import json; d=json.load(open(\'{op_reg_out}\')); print(d[\'ok\'][\'data\'][\'attachment_gen\'])")\n'
            f'"{CALLYARD_BIN}" joinas termfocus --session "$CONV_ID" -- "m45b probe"\n'
            "printf '__FOCUS_BEGIN__\\n'\n"
            f'"{CALLYARD_BIN}" focus termfocus --json\n'
            "printf '\\n__FOCUS_END__\\n'\n"
            f'python3 "{rpc_helper}" stale_focus "{broker_sock}" "$CONV_ID" "$((ATT_GEN + 99))" "{op_stale_out}"\n'
            f'echo DONE > "{d_tmp / "op-done"}"\n'
            "sleep 5\n"
        )
        os.chmod(op_script, 0o700)
        tmux_env = strip_agent_env()
        run_cmd(
            [
                "tmux",
                "-S",
                str(tmux_sock),
                "new-session",
                "-d",
                "-x",
                "220",
                "-y",
                "60",
                "-s",
                "op",
                str(op_script),
            ],
            env=tmux_env,
            timeout=10.0,
        )
        pane_txt = ""
        try:
            deadline = time.time() + 12.0
            while time.time() < deadline and not (d_tmp / "op-done").exists():
                time.sleep(0.1)
            pane_txt = run_cmd(
                [
                    "tmux",
                    "-S",
                    str(tmux_sock),
                    "capture-pane",
                    "-p",
                    "-J",
                    "-S",
                    "-200",
                    "-t",
                    "op:0.0",
                ],
                env=tmux_env,
                timeout=5.0,
            ).stdout
        finally:
            run_cmd(["tmux", "-S", str(tmux_sock), "kill-server"], env=tmux_env, timeout=5.0)

        if (
            not op_reg_out.is_file()
            or not op_stale_out.is_file()
            or "__FOCUS_BEGIN__" not in pane_txt
            or "__FOCUS_END__" not in pane_txt
        ):
            raise RuntimeError(
                f"Outside-operator tmux focus script did not produce expected outputs (pane={redact(pane_txt[-400:])})"
            )
        reg_resp = json.loads(op_reg_out.read_text())
        if not reg_resp.get("ok"):
            raise RuntimeError(f"RegisterSession failed: {reg_resp}")
        att_gen = reg_resp["ok"]["data"]["attachment_gen"]

        focus_raw = pane_txt.split("__FOCUS_BEGIN__", 1)[1].split("__FOCUS_END__", 1)[0].strip()
        focus_res = json.loads(focus_raw)
        focus_data = focus_res.get("data", focus_res)
        hint = focus_data.get("os_window_hint") or {}
        deep_focus_hint_verified = (
            focus_data.get("outcome") == "unsupported_with_hint"
            and hint.get("root_pid") == term_codex_pid
            and hint.get("bundle_id") == "com.apple.Terminal"
        )
        if not deep_focus_hint_verified:
            raise RuntimeError(f"FocusMember missing expected os_window_hint: {focus_res}")

        stale_resp = json.loads(op_stale_out.read_text())
        stale_data = ((stale_resp.get("ok") or {}).get("data")) or {}
        # Astra M4: Verify explicit wire key `"os_window_hint": null` (not omitted key)!
        stale_hint_key_present = "os_window_hint" in stale_data
        deep_focus_stale_refused = (
            stale_resp.get("error") is None
            and (stale_resp.get("ok") or {}).get("kind") == "member_focused"
            and stale_data.get("outcome") == "stale_member_identity"
            and stale_hint_key_present
            and stale_data["os_window_hint"] is None
        )
        if not deep_focus_stale_refused:
            raise RuntimeError(
                f"Stale FocusMember negative control did not serialize explicit null os_window_hint: {stale_resp}"
            )

        # Claude H3 + Astra H1: Exercise COMPANION'S OWN production `ui.rs::focus_member` ->
        # `DockUiCommand::RaiseFocusedWindow` -> `MacOsDockingBackend::raise_host_window` live
        # (feeding the verbatim `MemberFocused` JSON returned by our disposable daemon above, NEVER
        # calling Python's own `activate_app_pid_ns`/`ax_raise_window` to fake the raise!).
        focus_result_path = d_tmp / "live-focus-result.json"
        focus_result_path.write_text(json.dumps(focus_res))
        focus_snap = mock_snapshot_json()
        term_member = dict(focus_snap["members"][0])
        term_member.update(
            {
                "name": "termfocus",
                "description": "m45b live focus member",
                "harness": "codex",
                "harness_version": "0.179.0",
                "conversation_id": reg_resp["ok"]["data"]["conversation_id"],
                "native_session_id": "m45b-term-sid",
                "membership_epoch": 1,
                "attachment_gen": att_gen,
                "display_order": 0,
                "group_id": None,
            }
        )
        focus_snap["members"] = [term_member]
        focus_snap["total_members"] = 1
        focus_snap["groups"] = []
        focus_snap["total_groups"] = 0
        focus_snap_path = d_tmp / "focus-snap.json"
        focus_snap_path.write_text(json.dumps(focus_snap))
        focus_cfg_path = d_tmp / "focus-companion.json"
        focus_cfg_path.write_text(json.dumps({"theme": "switchboard_obsidian"}))
        os.chmod(focus_cfg_path, 0o600)

        focus_driver = InteractiveDriverSession(
            env_extra={
                "CALLYARD_COMPANION_CONFIG": str(focus_cfg_path),
                "CALLYARD_DRIVER_MOCK_SNAPSHOT": str(focus_snap_path),
                "CALLYARD_DRIVER_FOCUS_RESULT_JSON": str(focus_result_path),
                "CALLYARD_COMPANION_WINDOW_WIDTH": "396",
                "CALLYARD_COMPANION_WINDOW_HEIGHT": "680",
            },
            stderr_log=d_tmp / "focus-driver-stderr.log",
        )
        try:
            focus_driver.send("wait 350")
            # Switch focus away to Rex first so Companion's click-to-focus proves a real transition!
            activate_app_pid_ns(rex_pair[1])
            time.sleep(0.35)
            frontmost_before_raise = frontmost_app_pid()
            focus_btn_sel = f"id:btn-mem-focus-{reg_resp['ok']['data']['conversation_id']}"
            find_focus_btn = focus_driver.send(f"find {focus_btn_sel}")
            if int(find_focus_btn.get("count", 0) or 0) < 1:
                raise RuntimeError(f"Companion did not render {focus_btn_sel}: {find_focus_btn}")
            focus_driver.send(f"click {focus_btn_sel}")
            focus_driver.send("wait 650")
            frontmost_after_raise = frontmost_app_pid()
        finally:
            rc_focus, focus_stderr = focus_driver.close()
        if rc_focus != 0:
            raise RuntimeError(
                f"Case 3 deep-focus driver exited rc={rc_focus}: {redact(focus_stderr[-600:])}"
            )
        raise_m = re.search(
            r"companion_lifecycle: event=deep_focus_raised member=termfocus rpc_outcome=unsupported_with_hint os_outcome=(\S+) pid=(\d+)",
            focus_stderr,
        )
        companion_raise_os_outcome = raise_m.group(1) if raise_m else ""
        companion_raise_pid = int(raise_m.group(2)) if raise_m else 0
        companion_raise_event_verified = (
            raise_m is not None
            and companion_raise_os_outcome in ("activated_app_only", "raised_app_and_window")
            and companion_raise_pid == term_pid
        )
        os_window_raise_verified = (
            companion_raise_event_verified
            and frontmost_before_raise == rex_pair[1]
            and frontmost_before_raise != term_pid
            and frontmost_after_raise == term_pid
        )
        if not os_window_raise_verified:
            raise RuntimeError(
                f"Companion deep-focus live raise check failed: "
                f"event_ok={companion_raise_event_verified}, os_outcome={companion_raise_os_outcome!r}, "
                f"pid={companion_raise_pid}, before={frontmost_before_raise} (expected rex={rex_pair[1]}), "
                f"after={frontmost_after_raise} (expected term={term_pid}), stderr={redact(focus_stderr[-600:])}"
            )

        case3 = {
            "case_id": "m45b-live-macos-ax-hosts-docking-resize-layout-and-deep-focus",
            "version": version_str,
            "status": "pass",
            "evidence_file": "docs/evidence/M4.5b/live-docking-phase-b.md",
            "observations": {
                **provenance,
                "ax_trusted": True,
                "hosts_verified": sorted(hosts_verified.keys()),
                "all_three_hosts_verified": True,
                "config_private_mode_0600_verified": True,
                "split_divider_initial_width": round(initial_dock_width, 2),
                "split_divider_persisted_width": round(resized_w, 2),
                "sliver_nonactivating_focus_preserved": sliver_focus_preserved,
                "sliver_click_reexpand_verified": sliver_click_reexpand_verified,
                "host_restore_width_delta_px": round(restored_delta, 2),
                "vorssaint_layout_applied": layout_moved,
                "operator_preexisting_terminal_windows_untouched": operator_preexisting_terminal_windows_untouched,
                "crash_recovery_auto_restored": crash_auto_restored,
                "crash_recovery_manual_preserved": crash_manual_preserved,
                "deep_focus_hint_verified": deep_focus_hint_verified,
                "deep_focus_stale_refused_null_hint": deep_focus_stale_refused,
                "deep_focus_os_window_raise_verified": os_window_raise_verified,
            },
        }
        trace3 = {
            "hosts_verified": hosts_verified,
            "term_display_id": term_display_id,
            "split_divider_initial_width": round(initial_dock_width, 2),
            "split_divider_persisted_width": round(resized_w, 2),
            "split_divider_before_drag_host_frame": term_while_docked_frame,
            "split_divider_after_drag_host_frame": after_drag_host_frame,
            "sliver_panel_nonactivating_verified": sliver_panel_ok,
            "sliver_frontmost_pid_after": sliver_frontmost_pid_after,
            "sliver_expected_frontmost_pid": term_pid,
            "sliver_companion_driver_pid": driver_pid,
            "sliver_before_collapse_host_frame": term_before_sliver,
            "sliver_while_docked_host_frame": sliver_while_docked_host_frame,
            "sliver_after_collapse_host_frame": sliver_host_after_frame,
            "sliver_reexpanded_host_frame": sliver_reexpanded_host_frame,
            "sliver_window_closed_after_click": sliver_window_closed_after_click,
            "sliver_click_reexpand_verified": sliver_click_reexpand_verified,
            "host_restore_width_delta_px": round(restored_delta, 2),
            "vorssaint_layout_title_hint": term_title_token,
            "vorssaint_layout_before": before_apply,
            "vorssaint_layout_after": after_apply,
            "operator_preexisting_terminal_windows_untouched": operator_preexisting_terminal_windows_untouched,
            "operator_preexisting_terminal_frames_before": preexisting_frames_before_trace,
            "operator_preexisting_terminal_frames_after": preexisting_frames_after_trace,
            "crash_recovery_frames": {
                "crash_recovery_source": "seeded_managed_dock_record",
                "saved_frame": saved_term_frame,
                "shrunk_frame": shrunk_frame,
                "auto_recovered_frame": recovered_frame,
                "manual_frame": manual_frame,
                "after_manual_guard_frame": after_manual,
            },
            "crash_recovery_auto_restored": crash_auto_restored,
            "crash_recovery_manual_preserved": crash_manual_preserved,
            "deep_focus_hint": {
                "outcome": focus_data.get("outcome"),
                "focus_result_source": "live_daemon_replayed_via_driver_hook",
                "bundle_id": hint.get("bundle_id"),
                "root_pid_matched": hint.get("root_pid") == term_codex_pid,
                "resolved_gui_pid_matched_terminal": companion_raise_pid == term_pid,
                "companion_raise_event_verified": companion_raise_event_verified,
                "companion_raise_os_outcome": companion_raise_os_outcome,
                "frontmost_before_raise_pid": frontmost_before_raise,
                "expected_focus_away_pid": rex_pair[1],
                "frontmost_after_raise_pid": frontmost_after_raise,
                "expected_raise_pid": term_pid,
                "os_window_raise_frontmost_matched": os_window_raise_verified,
                "attachment_gen": att_gen,
                "stale_outcome": stale_data.get("outcome"),
                "stale_os_window_hint_key_present": stale_hint_key_present,
                "stale_os_window_hint": stale_data.get("os_window_hint"),
            },
        }
        return case3, trace3
    finally:
        # R5-B1: Wrap driver & daemon teardown independently so `cleanup_disposable_resources`
        # ALWAYS runs and closes every disposable window even if a teardown step fails!
        if driver_sess is not None:
            try:
                driver_sess.close()
            except Exception:
                pass
        if daemon_proc is not None:
            try:
                daemon_proc.terminate()
                daemon_proc.wait(timeout=5.0)
            except Exception:
                try:
                    daemon_proc.kill()
                except Exception:
                    pass
        cleanup_disposable_resources(cleanup_reg)


def _ax_windows_err_for_owner(owner: str) -> tuple[int, int]:
    """Read-only macOS 27.3 per-target AX check (`kAXErrorAPIDisabled = -25211` catches
    `Choose Apps` self-AX refusal even when `AXIsProcessTrusted()` returns True)."""
    pids = sorted({w["pid"] for w in list_cg_windows(on_screen_only=False) if w["owner"] == owner})
    if not pids:
        return (-1, 0)
    app = _AS.AXUIElementCreateApplication(int(pids[0]))
    if not app:
        return (-1, 0)
    k_wins = _cf_str("AXWindows")
    wins_ptr = ctypes.c_void_p(0)
    try:
        err = int(_AS.AXUIElementCopyAttributeValue(app, k_wins, ctypes.byref(wins_ptr)))
        cnt = int(_CF.CFArrayGetCount(wins_ptr.value)) if (err == 0 and wins_ptr.value) else 0
        return (err, cnt)
    finally:
        if wins_ptr.value:
            _CF.CFRelease(wins_ptr.value)
        _CF.CFRelease(app)
        _CF.CFRelease(k_wins)


def run_preflight() -> int:
    """Checks macOS Accessibility & Automation readiness up front and names the exact app(s)
    needing approval (`R2-H5`)."""
    host_app = enclosing_gui_app_bundle()
    probe_trusted = bool(_AS.AXIsProcessTrusted())
    print(f"probe_host_app={host_app}")
    print(f"probe_host_ax_trusted={probe_trusted}")
    per_target_ok = True
    for owner in ("Terminal", "cmux", "Rex"):
        err, cnt = _ax_windows_err_for_owner(owner)
        if err == -1:
            # App has no open CGWindow yet (e.g. Terminal.app before Case 1/3 spawns one); not an AX denial.
            print(f"probe_host_ax_target[{owner}]=True (no_open_window_yet)")
            continue
        target_ok = err == 0
        if not target_ok:
            per_target_ok = False
        print(f"probe_host_ax_target[{owner}]={target_ok} (err={err}, windows={cnt})")

    release_trust = "missing_bundle"
    if COMPANION_APP.is_dir():
        with tempfile.TemporaryDirectory(prefix="callyard-m45b-preflight-") as tmp_s:
            tmp_p = Path(tmp_s)
            cfg = tmp_p / "preflight.json"
            cfg.write_text(json.dumps({"theme": "switchboard_obsidian"}))
            err_log = tmp_p / "stderr.log"
            out_log = tmp_p / "stdout.log"
            before = {
                int(p.strip())
                for p in run_cmd(["pgrep", "-f", str(COMPANION_BIN)]).stdout.splitlines()
                if p.strip().isdigit()
            }
            run_cmd(
                [
                    "/usr/bin/open",
                    "-n",
                    "-g",
                    "-a",
                    str(COMPANION_APP),
                    "--env",
                    f"CALLYARD_COMPANION_CONFIG={cfg}",
                    "--env",
                    f"CALLYARD_RUNTIME_DIR={tmp_p / 'rt'}",
                    "--stdout",
                    str(out_log),
                    "--stderr",
                    str(err_log),
                ],
                timeout=12.0,
            )
            try:
                txt = wait_for_file_pattern(err_log, r"event=dock_init", timeout=10.0) or ""
                m = re.search(r"event=dock_init trust=(\S+)", txt)
                release_trust = m.group(1) if m else "unknown"
            finally:
                after = {
                    int(p.strip())
                    for p in run_cmd(["pgrep", "-f", str(COMPANION_BIN)]).stdout.splitlines()
                    if p.strip().isdigit()
                }
                for p in sorted(after - before):
                    try:
                        os.kill(p, signal.SIGTERM)
                    except OSError:
                        pass
                time.sleep(0.3)
    print(f"release_app={COMPANION_APP}")
    print(f"release_app_ax_trusted={release_trust == 'trusted'} (observed={release_trust})")

    try:
        term_auto = run_cmd(
            ["/usr/bin/osascript", "-e", 'tell application "Terminal" to count windows'],
            timeout=15.0,
        )
        term_auto_ok = term_auto.returncode == 0
    except subprocess.TimeoutExpired:
        term_auto_ok = False
    print(f"automation_terminal_ok={term_auto_ok}")

    rex_running = run_cmd(["pgrep", "-x", "Rex"], timeout=3.0).returncode == 0
    print(f"rex_running={rex_running}")
    rex_auto_ok = False
    if rex_running:
        try:
            rex_auto = run_cmd(
                ["/usr/bin/osascript", "-e", 'tell application "Rex" to count sessions'],
                timeout=15.0,
            )
            rex_auto_ok = rex_auto.returncode == 0
        except subprocess.TimeoutExpired:
            rex_auto_ok = False
        print(f"automation_rex_ok={rex_auto_ok}")
    else:
        print("automation_rex_ok=False (open /Applications/Rex.app first so restored windows load cleanly)")

    ok = (
        probe_trusted
        and per_target_ok
        and (release_trust == "trusted")
        and term_auto_ok
        and rex_running
        and rex_auto_ok
    )
    if not ok:
        print(
            "\nREQUIRED BEFORE LIVE VERIFICATION:\n"
            f"  1. System Settings -> Privacy & Security -> System & App Protection Override (macOS 27.3+) / Accessibility:\n"
            f"     - `{COMPANION_APP}`: Choose Apps -> Terminal, cmux, Rex = At Any Time (or full Override System Protections)\n"
            f"     - `{host_app}` (needed ONLY while running the live probe across all 3 hosts because macOS 27.3 forbids adding an app to its own Choose Apps list, so cmux -> cmux returns -25211 unless `{host_app}` uses Override System Protections — you can remove `{host_app}` right after the probe!)\n"
            "  2. Open `/Applications/Rex.app` and let its windows finish loading.\n"
            "  3. Approve macOS Automation prompts for Terminal.app and Rex.app when preflight checks them."
        )
    return 0 if ok else 1


def main() -> int:
    if "--preflight" in sys.argv[1:]:
        return run_preflight()
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    home_cfg_before = home_config_fingerprint()
    version_str = callyard_version_string()
    with tempfile.TemporaryDirectory(prefix="callyard-m45b-live-") as tmp_s:
        tmp_root = Path(tmp_s)
        case1, provenance, trace1 = run_case1_release_bundle_and_fallback(tmp_root, version_str)
        case2, trace2 = run_case2_driver_dock_ui_and_screenshots(tmp_root, provenance, version_str)
        case3, trace3 = run_case3_live_ax_docking_and_hosts(tmp_root, provenance, version_str)

        home_cfg_after = home_config_fingerprint()
        operator_home_untouched = home_cfg_before == home_cfg_after
        if not operator_home_untouched:
            raise RuntimeError("Operator ~/.config/callyard/companion.json changed during probe!")

        cases = [case1, case2, case3]
        RESULTS_JSON.write_text(json.dumps(cases, indent=2) + "\n")

        trace_doc = {
            "milestone": "M4.5b",
            "versions": version_str,
            "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "operator_home_config_untouched": operator_home_untouched,
            "provenance": provenance,
            "case1_trace": trace1,
            "case2_trace": trace2,
            "case3_trace": trace3,
        }
        report_lines = [
            "# Milestone M4.5b — Live macOS Magnetic Docking, Edge Sliver, Split-Divider & Layout Evidence",
            "",
            f"- **Timestamp (UTC):** `{trace_doc['timestamp_utc']}`",
            f"- **Version:** `{version_str}`",
            f"- **Cases Passed:** `{sum(1 for c in cases if c['status'] == 'pass')}/{len(cases)}`",
            "",
            "## Machine-Verified Trace",
            "",
            "```json",
            redact(json.dumps(trace_doc, indent=2)),
            "```",
            "",
        ]
        REPORT_MD.write_text("\n".join(report_lines))
        all_ok = all(c["status"] == "pass" for c in cases)
        print(f"M4.5b live probe complete: all_passed={all_ok} -> {RESULTS_JSON}")
        return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
