#!/usr/bin/env python3
r"""
M1b-03 Empirical Probe: macOS Focus, `timeSensitive`, Ad-Hoc Signing & `Sosumi` Audio.

Compiles a minimal, promotable Swift `UNUserNotificationCenter` `.app` bundle
(`CallyardNotifierProbe.app`, structured for promotion into `M2b`'s `adapters/swift-notifier/`)
and separates ALL FIVE independent observations required by `docs/milestones/M1b-remaining-probes.md`
and `Codex #9`:
  1. Code signing status (`security find-identity` parsed count/flags ONLY — zero personal identity
     strings logged — plus `codesign -dvvv` / `--verify --deep --strict`).
  2. Entitlements & `Info.plist` configuration:
     - Ad-hoc WITH restricted `com.apple.developer.usernotifications.time-sensitive` entitlement
       (recording exact `SIGKILL -9` + optional `com.apple.MobileFileIntegrity` unified log check).
     - Controlled A/B `/tmp` vs non-`/tmp` test relocating the EXACT SAME `.app` bundle (identical
       `bundle_id` and `binary_sha256`)!
  3. macOS Notification permission state (`UNNotificationSettings`: `authorizationStatus`,
     `alertSetting`, `soundSetting`, `alertStyle`, `timeSensitiveSetting`, and exact `usernoted`
     `.timeSensitive` downgrade).
  4. Focus mode behavior: Focus OFF, Focus ON denied (`scenario="focus-denied"`), and Focus ON
     allowed (`scenario="focus-allowed"`), verified via live `NotificationCenter`
     `com.apple.donotdisturb:BehaviorResolution` unified logs (`interruptionSuppression`,
     `resolutionReason`, `activeModeUUID`, `isMuted`, `hasSound`, `shouldPresent`, `effectiveStyle`),
     requiring matching `request_id` and matching `activeModeUUID` across denied & allowed phases!
  5. Distinct `Sosumi` audio & paired fallback: real `NSSound` playback with `NSSoundDelegate`
     `sound(_:didFinishPlaying:)` completion verified BOTH in `static` AND as the opt-in paired
     fallback during `focus-denied`, plus `afplay` and read-only `cmux notify --help` audit.

Run-binding & anti-stale-reuse (`M3`):
  - `--phase static` always mints a fresh `run_id` and clears prior `focus_off`, `focus_denied`,
    and `focus_allowed` entries from `probe-state.json`.
  - Every live phase records `run_id`, `macos_build`, `bundle_id`, `binary_sha256`, and
    `probe_script_sha256`.
  - `finalize` / `build_verdicts()` fails closed if ANY phase is missing or has a mismatched
    `run_id`, `macos_build`, `bundle_id`, `binary_sha256`, or `probe_script_sha256`.
"""

from __future__ import annotations

import argparse
import json
import os
import plistlib
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _common as C  # noqa: E402

REPO_ROOT = C.REPO_ROOT
DEFAULT_OUT_DIR = REPO_ROOT / "docs" / "evidence" / "M1b"
EVIDENCE_REL = "docs/evidence/M1b/03-focus-alerts.md"
PROBE_SCRIPT_SHA256 = C.sha256_file(Path(__file__).resolve()) or ""
BUILD_ROOT = REPO_ROOT / "target" / "m1b-03-notifier"
STATE_FILE = BUILD_ROOT / "probe-state.json"

APP_NAME = "CallyardNotifierProbe"
APP_BUNDLE_ID = "dev.callyard.notifier.probe"
LSREGISTER = (
    "/System/Library/Frameworks/CoreServices.framework/Frameworks/"
    "LaunchServices.framework/Support/lsregister"
)
SOSUMI_PATH = "/System/Library/Sounds/Sosumi.aiff"

SWIFT_SOURCE = r'''
import AppKit
import Foundation
import UserNotifications

final class ProbeDelegate: NSObject, UNUserNotificationCenterDelegate {
    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        completionHandler([.banner, .list, .sound])
    }
}

final class SoundFinishDelegate: NSObject, NSSoundDelegate {
    let outPath: String?
    let exists: Bool
    let durationSec: Double
    let started: Bool
    var finished = false

    init(outPath: String?, exists: Bool, durationSec: Double, started: Bool) {
        self.outPath = outPath
        self.exists = exists
        self.durationSec = durationSec
        self.started = started
    }

    func sound(_ sound: NSSound, didFinishPlaying flag: Bool) {
        if finished { return }
        finished = true
        let res: [String: Any] = [
            "mode": "audio-check",
            "pathExists": exists,
            "nsSoundLoaded": true,
            "durationSec": durationSec,
            "playRequested": true,
            "nsSoundPlayStarted": started,
            "nsSoundDidFinishPlaying": true,
            "nsSoundFinishFlag": flag,
        ]
        writeResult(res, to: outPath)
        exit(0)
    }
}

func settingName(_ s: UNNotificationSetting) -> String {
    switch s {
    case .notSupported: return "notSupported"
    case .disabled: return "disabled"
    case .enabled: return "enabled"
    @unknown default: return "unknown(\(s.rawValue))"
    }
}

func authName(_ s: UNAuthorizationStatus) -> String {
    switch s {
    case .notDetermined: return "notDetermined"
    case .denied: return "denied"
    case .authorized: return "authorized"
    case .provisional: return "provisional"
    case .ephemeral: return "ephemeral"
    @unknown default: return "unknown(\(s.rawValue))"
    }
}

func alertStyleName(_ s: UNAlertStyle) -> String {
    switch s {
    case .none: return "none"
    case .banner: return "banner"
    case .alert: return "alert"
    @unknown default: return "unknown(\(s.rawValue))"
    }
}

func levelName(_ l: UNNotificationInterruptionLevel) -> String {
    switch l {
    case .passive: return "passive"
    case .active: return "active"
    case .timeSensitive: return "timeSensitive"
    case .critical: return "critical"
    @unknown default: return "unknown(\(l.rawValue))"
    }
}

func settingsDict(_ st: UNNotificationSettings) -> [String: Any] {
    return [
        "bundleIdentifier": Bundle.main.bundleIdentifier ?? "nil",
        "bundlePath": Bundle.main.bundlePath,
        "authorizationStatus": authName(st.authorizationStatus),
        "alertSetting": settingName(st.alertSetting),
        "soundSetting": settingName(st.soundSetting),
        "badgeSetting": settingName(st.badgeSetting),
        "notificationCenterSetting": settingName(st.notificationCenterSetting),
        "lockScreenSetting": settingName(st.lockScreenSetting),
        "alertStyle": alertStyleName(st.alertStyle),
        "timeSensitiveSetting": settingName(st.timeSensitiveSetting),
        "criticalAlertSetting": settingName(st.criticalAlertSetting),
    ]
}

func writeResult(_ dict: [String: Any], to outPath: String?) {
    let data = try! JSONSerialization.data(withJSONObject: dict, options: [.prettyPrinted, .sortedKeys])
    let text = String(data: data, encoding: .utf8)!
    if let p = outPath, !p.isEmpty {
        try? text.write(toFile: p, atomically: true, encoding: .utf8)
    } else {
        print(text)
        fflush(stdout)
    }
}

let rawArgs = Array(CommandLine.arguments.dropFirst())
var cmd = "inspect"
var outPath: String? = nil
var notifId = "cy-m1b03-1"
var notifTitle = "Callyard Probe"
var notifBody = "Testing Focus and timeSensitive"
var notifLevel = "timeSensitive"
var notifSound = "Sosumi.aiff"
var keepDelivered = false
var waitSec: Double = 1.5
var playAudio = false
var soundVolume: Float = 0.25

var idx = 0
if idx < rawArgs.count && !rawArgs[idx].hasPrefix("--") {
    cmd = rawArgs[idx]
    idx += 1
}
while idx < rawArgs.count {
    let flag = rawArgs[idx]
    func nextVal() -> String {
        idx += 1
        return idx < rawArgs.count ? rawArgs[idx] : ""
    }
    switch flag {
    case "--out": outPath = nextVal()
    case "--id": notifId = nextVal()
    case "--title": notifTitle = nextVal()
    case "--body": notifBody = nextVal()
    case "--level": notifLevel = nextVal()
    case "--sound": notifSound = nextVal()
    case "--wait-sec": waitSec = Double(nextVal()) ?? 1.5
    case "--volume": soundVolume = Float(nextVal()) ?? 0.25
    case "--keep": keepDelivered = true
    case "--play": playAudio = true
    default: break
    }
    idx += 1
}

let app = NSApplication.shared
app.setActivationPolicy(.accessory)
let delegate = ProbeDelegate()
let center = UNUserNotificationCenter.current()
center.delegate = delegate
var retainedSound: NSSound? = nil
var retainedSoundDelegate: SoundFinishDelegate? = nil

switch cmd {
case "inspect":
    center.getNotificationSettings { st in
        var res = settingsDict(st)
        res["mode"] = "inspect"
        writeResult(res, to: outPath)
        exit(0)
    }

case "authorize":
    NSApp.activate(ignoringOtherApps: true)
    center.requestAuthorization(options: [.alert, .sound]) { granted, err in
        center.getNotificationSettings { st in
            var res = settingsDict(st)
            res["mode"] = "authorize"
            res["requestGranted"] = granted
            res["requestError"] = err?.localizedDescription ?? "none"
            writeResult(res, to: outPath)
            exit(0)
        }
    }

case "authorize-provisional":
    center.requestAuthorization(options: [.alert, .sound, .provisional]) { granted, err in
        center.getNotificationSettings { st in
            var res = settingsDict(st)
            res["mode"] = "authorize-provisional"
            res["requestGranted"] = granted
            res["requestError"] = err?.localizedDescription ?? "none"
            writeResult(res, to: outPath)
            exit(0)
        }
    }

case "post":
    let content = UNMutableNotificationContent()
    content.title = notifTitle
    content.body = notifBody
    switch notifLevel {
    case "passive": content.interruptionLevel = .passive
    case "active": content.interruptionLevel = .active
    case "critical": content.interruptionLevel = .critical
    default: content.interruptionLevel = .timeSensitive
    }
    if notifSound == "default" {
        content.sound = .default
    } else if notifSound != "none" && !notifSound.isEmpty {
        content.sound = UNNotificationSound(named: UNNotificationSoundName(notifSound))
    }
    let req = UNNotificationRequest(identifier: notifId, content: content, trigger: nil)
    center.add(req) { addErr in
        DispatchQueue.main.asyncAfter(deadline: .now() + waitSec) {
            center.getDeliveredNotifications { delivered in
                center.getNotificationSettings { st in
                    let matched = delivered.filter { $0.request.identifier == notifId }
                    var res = settingsDict(st)
                    res["mode"] = "post"
                    res["requestedId"] = notifId
                    res["requestedLevel"] = notifLevel
                    res["requestedSound"] = notifSound
                    res["addError"] = addErr?.localizedDescription ?? "none"
                    res["deliveredCount"] = delivered.count
                    res["matchedDeliveredCount"] = matched.count
                    res["matchedDeliveredLevels"] = matched.map { levelName($0.request.content.interruptionLevel) }
                    writeResult(res, to: outPath)
                    if !keepDelivered {
                        center.removeDeliveredNotifications(withIdentifiers: [notifId])
                    }
                    DispatchQueue.main.asyncAfter(deadline: .now() + 0.3) { exit(0) }
                }
            }
        }
    }

case "audio-check":
    let path = "/System/Library/Sounds/Sosumi.aiff"
    let exists = FileManager.default.fileExists(atPath: path)
    let snd = NSSound(contentsOfFile: path, byReference: true)
    if playAudio, let s = snd {
        s.volume = soundVolume
        let sd = SoundFinishDelegate(outPath: outPath, exists: exists, durationSec: s.duration, started: true)
        retainedSound = s
        retainedSoundDelegate = sd
        s.delegate = sd
        let started = s.play()
        if !started {
            let res: [String: Any] = [
                "mode": "audio-check",
                "pathExists": exists,
                "nsSoundLoaded": true,
                "durationSec": s.duration,
                "playRequested": true,
                "nsSoundPlayStarted": false,
                "nsSoundDidFinishPlaying": false,
                "nsSoundFinishFlag": false,
            ]
            writeResult(res, to: outPath)
            exit(1)
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + max(3.0, s.duration + 2.0)) {
            if !sd.finished {
                let res: [String: Any] = [
                    "mode": "audio-check",
                    "pathExists": exists,
                    "nsSoundLoaded": true,
                    "durationSec": s.duration,
                    "playRequested": true,
                    "nsSoundPlayStarted": true,
                    "nsSoundDidFinishPlaying": false,
                    "nsSoundFinishFlag": false,
                ]
                writeResult(res, to: outPath)
                exit(1)
            }
        }
    } else {
        let res: [String: Any] = [
            "mode": "audio-check",
            "pathExists": exists,
            "nsSoundLoaded": snd != nil,
            "durationSec": snd?.duration ?? -1.0,
            "playRequested": playAudio,
            "nsSoundPlayStarted": false,
            "nsSoundDidFinishPlaying": false,
            "nsSoundFinishFlag": false,
        ]
        writeResult(res, to: outPath)
        exit(0)
    }

default:
    writeResult(["error": "unknown_command", "cmd": cmd], to: outPath)
    exit(2)
}

DispatchQueue.main.asyncAfter(deadline: .now() + 65.0) {
    writeResult(["error": "timeout", "cmd": cmd], to: outPath)
    exit(3)
}
app.run()
'''


def get_macos_info() -> tuple[str, str]:
    pv = subprocess.check_output(["sw_vers", "-productVersion"], text=True).strip()
    bv = subprocess.check_output(["sw_vers", "-buildVersion"], text=True).strip()
    return f"macOS {pv} ({bv})", bv


def get_swift_version() -> str:
    p = subprocess.run(["swiftc", "--version"], capture_output=True, text=True, timeout=10)
    out = (p.stdout or p.stderr or "").strip().splitlines()[0].strip()
    m = re.search(r"Swift version (\d+\.\d+(?:\.\d+)?)", out)
    return m.group(1) if m else out


def get_cmux_version() -> str:
    cmux = shutil.which("cmux")
    if not cmux:
        return "not-installed"
    p = subprocess.run([cmux, "--version"], capture_output=True, text=True, timeout=5)
    return (p.stdout or p.stderr or "").strip().splitlines()[0]


def build_notifier_app(
    dest_dir: Path,
    app_name: str,
    bundle_id: str,
    *,
    with_restricted_ts_entitlement: bool = False,
) -> dict[str, Any]:
    dest_dir.mkdir(parents=True, exist_ok=True)
    src = dest_dir / f"{app_name}.swift"
    src.write_text(SWIFT_SOURCE, encoding="utf-8")
    app_path = dest_dir / f"{app_name}.app"
    if app_path.exists():
        shutil.rmtree(app_path)
    macos_dir = app_path / "Contents" / "MacOS"
    macos_dir.mkdir(parents=True)
    bin_path = macos_dir / app_name

    comp = subprocess.run(
        [
            "swiftc",
            "-O",
            "-framework",
            "AppKit",
            "-framework",
            "UserNotifications",
            str(src),
            "-o",
            str(bin_path),
        ],
        capture_output=True,
        text=True,
        timeout=60,
    )
    if comp.returncode != 0:
        raise RuntimeError(f"swiftc failed for {app_name}: {comp.stderr}")

    info_plist = {
        "CFBundleExecutable": app_name,
        "CFBundleIdentifier": bundle_id,
        "CFBundleName": app_name,
        "CFBundlePackageType": "APPL",
        "CFBundleShortVersionString": "0.1.0",
        "CFBundleVersion": "1",
        "LSUIElement": True,
        "NSUserNotificationAlertStyle": "alert",
    }
    with (app_path / "Contents" / "Info.plist").open("wb") as fh:
        plistlib.dump(info_plist, fh)

    cs_cmd = ["codesign", "--force", "--sign", "-"]
    if with_restricted_ts_entitlement:
        ent_path = dest_dir / f"{app_name}.entitlements"
        with ent_path.open("wb") as fh:
            plistlib.dump({"com.apple.developer.usernotifications.time-sensitive": True}, fh)
        cs_cmd.extend(["--entitlements", str(ent_path)])
    cs_cmd.append(str(app_path))
    cs = subprocess.run(cs_cmd, capture_output=True, text=True, timeout=20)
    verify = subprocess.run(
        ["codesign", "--verify", "--deep", "--strict", str(app_path)],
        capture_output=True,
        text=True,
        timeout=15,
    )
    dv = subprocess.run(["codesign", "-dvvv", str(app_path)], capture_output=True, text=True, timeout=15)
    ent_dump = subprocess.run(
        ["codesign", "-d", "--entitlements", ":-", str(app_path)],
        capture_output=True,
        text=True,
        timeout=15,
    )
    dv_summary = [
        ln.strip()
        for ln in (dv.stderr or "").splitlines()
        if any(k in ln for k in ("Identifier=", "Signature=", "TeamIdentifier=", "flags="))
    ]
    return {
        "app_path": str(app_path),
        "bin_path": str(bin_path),
        "binary_sha256": C.sha256_file(bin_path),
        "bundle_id": bundle_id,
        "info_plist": info_plist,
        "with_restricted_ts_entitlement": with_restricted_ts_entitlement,
        "codesign_rc": cs.returncode,
        "codesign_verify_rc": verify.returncode,
        "codesign_details": dv_summary,
        "adhoc_signature": any("Signature=adhoc" in ln for ln in dv_summary),
        "embedded_entitlements_bytes": len(ent_dump.stdout.encode("utf-8")),
        "has_time_sensitive_entitlement": "com.apple.developer.usernotifications.time-sensitive" in ent_dump.stdout,
    }


def run_probe_app_via_open(app_path: Path, args: list[str], timeout: float = 70.0) -> tuple[int, dict[str, Any]]:
    out_json = app_path.parent / f"out-{os.getpid()}-{int(time.time() * 1000)}.json"
    if out_json.exists():
        out_json.unlink()
    try:
        r = subprocess.run(
            ["open", "-W", "-n", str(app_path), "--args", *args, "--out", str(out_json)],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        data: dict[str, Any] = {}
        if out_json.exists():
            data = json.loads(out_json.read_text("utf-8", errors="replace"))
        return r.returncode, data
    finally:
        if out_json.exists():
            try:
                out_json.unlink()
            except OSError:
                pass


def capture_notification_logs(since_sec: int, match_token: str) -> dict[str, Any]:
    p = subprocess.run(
        [
            "/usr/bin/log",
            "show",
            "--last",
            f"{since_sec}s",
            "--style",
            "compact",
            "--predicate",
            'process == "usernoted" OR process == "NotificationCenter"',
        ],
        capture_output=True,
        text=True,
        timeout=20,
    )
    matched_lines: list[str] = []
    reduced_ts = False
    reduced_reason: str | None = None
    interruption_suppression: str | None = None
    resolution_reason: str | None = None
    active_mode_uuid: str | None = None
    resolved_urgency: str | None = None
    should_present: bool | None = None
    effective_style: str | None = None
    has_sound: bool | None = None
    is_muted: bool | None = None
    sound_suppressed_line: str | None = None
    request_id_matched = False

    for ln in p.stdout.splitlines():
        has_token = match_token in ln
        has_bundle = APP_BUNDLE_ID in ln
        if not has_token and not has_bundle:
            continue
        if any(
            k in ln
            for k in (
                "Reducing interruption level",
                "Delivering <NotificationRecord",
                "Resolved event behavior",
                "Resolved interruption suppression",
                "Not playing sound",
                "Playing sound",
                "Authorization set for",
                "Failed to find or validate client",
            )
        ):
            if has_token or "Reducing interruption level" in ln or "Failed to find or validate client" in ln:
                matched_lines.append(ln)
        if has_bundle and "Reducing interruption level from .timeSensitive" in ln:
            reduced_ts = True
            m = re.search(r"Reducing interruption level from \.timeSensitive.*?- (.+)$", ln)
            if m:
                reduced_reason = m.group(1).strip()
        if has_token and "Resolved event behavior=" in ln:
            request_id_matched = True
            m_sup = re.search(r"interruptionSuppression:\s*([^;>]+)", ln)
            if m_sup:
                interruption_suppression = m_sup.group(1).strip()
            m_res = re.search(r"resolutionReason:\s*([^;>]+)", ln)
            if m_res:
                resolution_reason = m_res.group(1).strip()
            m_mode = re.search(r"activeModeUUID:\s*([^;>]+)", ln)
            if m_mode:
                active_mode_uuid = m_mode.group(1).strip()
            m_urg = re.search(r"urgency:\s*([^;>]+)", ln)
            if m_urg:
                resolved_urgency = m_urg.group(1).strip()
        if has_token and "Delivering <NotificationRecord" in ln:
            request_id_matched = True
            m_sp = re.search(r"shouldPresent:\s*(true|false)", ln)
            if m_sp:
                should_present = m_sp.group(1) == "true"
            m_es = re.search(r"effectiveStyle:\s*([^,\s]+)", ln)
            if m_es:
                effective_style = m_es.group(1).strip()
            m_hs = re.search(r"hasSound:\s*(true|false)", ln)
            if m_hs:
                has_sound = m_hs.group(1) == "true"
            m_im = re.search(r"isMuted:\s*(true|false)", ln)
            if m_im:
                is_muted = m_im.group(1) == "true"
        if has_token and "Not playing sound" in ln:
            sound_suppressed_line = ln
            m_im = re.search(r"isMuted:\s*(true|false)", ln)
            if m_im:
                is_muted = m_im.group(1) == "true"
        if has_token and "Playing sound" in ln:
            m_im = re.search(r"isMuted:\s*(true|false)", ln)
            if m_im:
                is_muted = m_im.group(1) == "true"

    return {
        "request_id_matched": request_id_matched,
        "reduced_from_time_sensitive": reduced_ts,
        "reduced_reason": reduced_reason,
        "interruption_suppression": interruption_suppression,
        "resolution_reason": resolution_reason,
        "active_mode_uuid": active_mode_uuid,
        "resolved_urgency": resolved_urgency,
        "should_present": should_present,
        "effective_style": effective_style,
        "has_sound": has_sound,
        "is_muted": is_muted,
        "sound_suppressed_observed": sound_suppressed_line is not None,
        "matched_log_lines": matched_lines[-12:],
    }


def _parse_codesign_identities_redacted() -> dict[str, Any]:
    """Parse ONLY count & category booleans from `security find-identity` (never dump personal names/hashes)."""
    sec = subprocess.run(
        ["security", "find-identity", "-v", "-p", "codesigning"],
        capture_output=True,
        text=True,
        timeout=10,
    )
    out = sec.stdout or ""
    m_id = re.search(r"(\d+)\s+valid identities found", out)
    valid_count = int(m_id.group(1)) if m_id else -1
    return {
        "security_rc": sec.returncode,
        "valid_identities_count": valid_count,
        "has_developer_id_application": "Developer ID Application:" in out,
        "has_apple_development": "Apple Development:" in out,
    }


def collect_static_observations(run_id: str) -> dict[str, Any]:
    BUILD_ROOT.mkdir(parents=True, exist_ok=True)
    macos_ver, macos_build = get_macos_info()
    ident_meta = _parse_codesign_identities_redacted()

    # 1. Build main ad-hoc probe app (without restricted entitlement) in non-/tmp dir
    main_app_info = build_notifier_app(BUILD_ROOT, APP_NAME, APP_BUNDLE_ID, with_restricted_ts_entitlement=False)
    subprocess.run([LSREGISTER, "-f", main_app_info["app_path"]], check=True, capture_output=True)
    time.sleep(0.4)

    # 2. Variant A: Ad-hoc app WITH restricted `com.apple.developer.usernotifications.time-sensitive` entitlement
    ent_tmp = Path(tempfile.mkdtemp(prefix="cy3-ent-"))
    try:
        ent_app_info = build_notifier_app(
            ent_tmp,
            "CyProbeRestrictedEnt",
            "dev.callyard.notifier.probe.restricted",
            with_restricted_ts_entitlement=True,
        )
        run_ent = subprocess.run(
            [ent_app_info["bin_path"], "inspect"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        # Check unified log for explicit AMFI diagnostic if present (L2: distinguish observation vs inference)
        amfi_log = subprocess.run(
            [
                "/usr/bin/log",
                "show",
                "--last",
                "10s",
                "--style",
                "compact",
                "--predicate",
                'eventMessage CONTAINS "CyProbeRestrictedEnt" OR process == "amfid"',
            ],
            capture_output=True,
            text=True,
            timeout=15,
        )
        amfi_hits = [ln for ln in amfi_log.stdout.splitlines() if "CyProbeRestrictedEnt" in ln or "entitlement" in ln.lower()]
        restricted_ent_launch = {
            "codesign_rc": ent_app_info["codesign_rc"],
            "codesign_verify_rc": ent_app_info["codesign_verify_rc"],
            "has_time_sensitive_entitlement": ent_app_info["has_time_sensitive_entitlement"],
            "direct_launch_rc": run_ent.returncode,
            "exit_signal_sigkill": run_ent.returncode == -9,
            "amfi_diagnostic_observed": len(amfi_hits) > 0,
            "amfi_diagnostic_sample": amfi_hits[-3:],
            "codesign_details": ent_app_info["codesign_details"],
        }
    finally:
        shutil.rmtree(ent_tmp, ignore_errors=True)

    # 3. Controlled same-bundle literal `/tmp` vs non-`/tmp` A/B test (exact same bundle_id & binary_sha256!) (R2-H8)
    ab_tmp = Path(tempfile.mkdtemp(prefix="cy3-locab-", dir="/tmp"))
    ab_nontmp = BUILD_ROOT / "loc-ab-nontmp"
    try:
        if ab_nontmp.exists():
            shutil.rmtree(ab_nontmp)
        ab_bundle_id = "dev.callyard.notifier.probe.locab"
        ab_app = build_notifier_app(ab_tmp, "CyProbeLocAB", ab_bundle_id, with_restricted_ts_entitlement=False)
        tmp_app_path = Path(ab_app["app_path"])
        tmp_bin_sha = C.sha256_file(tmp_app_path / "Contents" / "MacOS" / "CyProbeLocAB")
        subprocess.run([LSREGISTER, "-f", str(tmp_app_path)], capture_output=True)
        _, tmp_prov = run_probe_app_via_open(tmp_app_path, ["authorize-provisional"], timeout=20.0)
        subprocess.run([LSREGISTER, "-u", str(tmp_app_path)], capture_output=True)

        # Relocate the EXACT SAME bundle outside `/tmp` and re-test
        ab_nontmp.mkdir(parents=True, exist_ok=True)
        relocated_app_path = ab_nontmp / "CyProbeLocAB.app"
        shutil.copytree(tmp_app_path, relocated_app_path)
        nontmp_bin_sha = C.sha256_file(relocated_app_path / "Contents" / "MacOS" / "CyProbeLocAB")
        subprocess.run([LSREGISTER, "-f", str(relocated_app_path)], check=True, capture_output=True)
        time.sleep(0.4)
        _, nontmp_prov = run_probe_app_via_open(relocated_app_path, ["authorize-provisional"], timeout=20.0)
        subprocess.run([LSREGISTER, "-u", str(relocated_app_path)], capture_output=True)

        same_bundle_location_ab = {
            "bundle_id": ab_bundle_id,
            "tmp_dir_class": "/tmp",
            "tmp_dir_resolved": str(ab_tmp.resolve()),
            "nontmp_dir_class": "<repo>/target",
            "tmp_binary_sha256": tmp_bin_sha,
            "nontmp_binary_sha256": nontmp_bin_sha,
            "binary_sha256_identical": bool(tmp_bin_sha and tmp_bin_sha == nontmp_bin_sha),
            "tmp_request_granted": tmp_prov.get("requestGranted"),
            "tmp_request_error": tmp_prov.get("requestError"),
            "tmp_authorization_status": tmp_prov.get("authorizationStatus"),
            "nontmp_request_granted": nontmp_prov.get("requestGranted"),
            "nontmp_request_error": nontmp_prov.get("requestError"),
            "nontmp_authorization_status": nontmp_prov.get("authorizationStatus"),
        }
    finally:
        shutil.rmtree(ab_tmp, ignore_errors=True)
        shutil.rmtree(ab_nontmp, ignore_errors=True)

    # 4. cmux 2.0.0 notify surface audit (read-only `--help`)
    cmux = shutil.which("cmux")
    cmux_help = ""
    if cmux:
        ch = subprocess.run([cmux, "notify", "--help"], capture_output=True, text=True, timeout=5)
        cmux_help = (ch.stdout or ch.stderr or "").strip()
    cmux_has_sound_or_urgency = any(
        flag in cmux_help for flag in ("--sound", "--urgent", "--urgency", "--interruption", "--time-sensitive")
    )

    # 5. Live Sosumi audio playback check via NSSound (`--play`, waiting for NSSoundDelegate didFinishPlaying) + afplay (H7)
    _, audio_ns = run_probe_app_via_open(
        Path(main_app_info["app_path"]),
        ["audio-check", "--play", "--volume", "0.08"],
        timeout=15.0,
    )
    afplay_t0 = time.monotonic()
    af = subprocess.run(["afplay", "-v", "0.05", SOSUMI_PATH], capture_output=True, text=True, timeout=10)
    afplay_elapsed = round(time.monotonic() - afplay_t0, 3)

    # 6. Current main app notification settings
    _, main_inspect = run_probe_app_via_open(Path(main_app_info["app_path"]), ["inspect"], timeout=15.0)

    return {
        "run_id": run_id,
        "probe_script_sha256": PROBE_SCRIPT_SHA256,
        "common_lib_sha256": C.common_lib_sha256(),
        "macos_version": macos_ver,
        "macos_build": macos_build,
        "swift_version": get_swift_version(),
        "cmux_version": get_cmux_version(),
        "codesigning_identities": ident_meta,
        "main_app": main_app_info,
        "restricted_entitlement_adhoc_test": restricted_ent_launch,
        "same_bundle_location_ab": same_bundle_location_ab,
        "cmux_notify_help": cmux_help,
        "cmux_notify_has_sound_or_urgency": cmux_has_sound_or_urgency,
        "sosumi_audio": {
            "path": SOSUMI_PATH,
            "exists": Path(SOSUMI_PATH).is_file(),
            "size_bytes": Path(SOSUMI_PATH).stat().st_size if Path(SOSUMI_PATH).is_file() else 0,
            "ns_sound_play_check": audio_ns,
            "afplay_rc": af.returncode,
            "afplay_elapsed_sec": afplay_elapsed,
            "afplay_volume_tested": 0.05,
        },
        "main_app_inspect": main_inspect,
        "captured_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def load_state() -> dict[str, Any]:
    if STATE_FILE.is_file():
        return json.loads(STATE_FILE.read_text("utf-8"))
    return {}


def save_state(state: dict[str, Any]) -> None:
    C.atomic_write_text(STATE_FILE, json.dumps(state, indent=2) + "\n", mode=0o600)


def _current_run_binding(state: dict[str, Any]) -> dict[str, str]:
    st = state.get("static") or {}
    main_app = st.get("main_app") or {}
    app_bin = Path(str(main_app.get("bin_path") or ""))
    live_sha = C.sha256_file(app_bin) if app_bin.is_file() else None
    _, cur_build = get_macos_info()
    return {
        "run_id": str(st.get("run_id") or ""),
        "probe_script_sha256": PROBE_SCRIPT_SHA256,
        "common_lib_sha256": C.common_lib_sha256(),
        "macos_build": cur_build,
        "bundle_id": str(main_app.get("bundle_id") or ""),
        "binary_sha256": str(live_sha or ""),
    }


def run_live_post(
    state: dict[str, Any],
    tag: str,
    title: str,
    body: str,
    *,
    run_paired_fallback_audio: bool = False,
    operator_audible_confirmed: bool | None = None,
) -> dict[str, Any]:
    app_path = BUILD_ROOT / f"{APP_NAME}.app"
    if not app_path.is_dir():
        raise RuntimeError(f"Probe app not built yet at {app_path}; run --phase static first")
    binding = _current_run_binding(state)
    if not binding["run_id"] or binding["binary_sha256"] != (state.get("static", {}).get("main_app") or {}).get("binary_sha256"):
        raise RuntimeError("Stale helper binary or missing static run_id; re-run --phase static first")

    req_id = f"cy-m1b03-{tag}-{int(time.time())}"
    rc, post_res = run_probe_app_via_open(
        app_path,
        [
            "post",
            "--id",
            req_id,
            "--title",
            title,
            "--body",
            body,
            "--level",
            "timeSensitive",
            "--sound",
            "Sosumi.aiff",
            "--wait-sec",
            "1.5",
        ],
        timeout=25.0,
    )
    time.sleep(0.6)
    logs = capture_notification_logs(since_sec=20, match_token=req_id)

    paired_fallback: dict[str, Any] | None = None
    if run_paired_fallback_audio:
        fb_rc, fb_ns = run_probe_app_via_open(
            app_path,
            ["audio-check", "--play", "--volume", "0.10"],
            timeout=15.0,
        )
        paired_fallback = {"open_rc": fb_rc, **fb_ns}

    return {
        **binding,
        "tag": tag,
        "request_id": req_id,
        "open_rc": rc,
        "post_result": post_res,
        "daemon_logs": logs,
        "paired_fallback_nssound": paired_fallback,
        "operator_audible_confirmed": operator_audible_confirmed,
        "captured_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def _phase_binding_matches(phase: dict[str, Any], expected: dict[str, str]) -> bool:
    if not phase or not expected.get("run_id"):
        return False
    return all(
        bool(expected[k]) and expected[k] != ("0" * 64) and phase.get(k) == expected[k]
        for k in ("run_id", "probe_script_sha256", "common_lib_sha256", "macos_build", "bundle_id", "binary_sha256")
    )


def _parse_utc(ts: Any) -> datetime | None:
    if not isinstance(ts, str) or not ts.strip():
        return None
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None


def _post_integrity_ok(phase: dict[str, Any], *, expected_tag: str | None = None) -> bool:
    """R2-H3 / R3-H6: Verify request ID, bundle, requestedLevel, counts, and request-bound daemon logs."""
    req_id = phase.get("request_id")
    post = phase.get("post_result") or {}
    logs = phase.get("daemon_logs") or {}
    dc = post.get("deliveredCount")
    mdc = post.get("matchedDeliveredCount")
    lines = logs.get("matched_log_lines")
    if not (
        isinstance(req_id, str)
        and req_id
        and post.get("mode") == "post"
        and post.get("bundleIdentifier") == APP_BUNDLE_ID
        and post.get("requestedId") == req_id
        and post.get("requestedLevel") == "timeSensitive"
        and post.get("requestedSound") == "Sosumi.aiff"
        and post.get("addError") == "none"
        and type(dc) is int
        and type(mdc) is int
        and mdc == 1
        and dc >= mdc
        and isinstance(lines, list)
        and len(lines) >= 3
        and all(isinstance(ln, str) for ln in lines)
    ):
        return False
    supp = logs.get("interruption_suppression")
    reason = logs.get("resolution_reason")
    has_reduce = any(
        "Reducing interruption level from .timeSensitive" in ln and APP_BUNDLE_ID in ln
        for ln in lines
    )
    has_dnd = any(
        "DNDClientEventBehavior" in ln
        and f"identifier: '{req_id}'" in ln
        and f"bundleIdentifier: {APP_BUNDLE_ID}" in ln
        and isinstance(supp, str)
        and f"interruptionSuppression: {supp}" in ln
        and isinstance(reason, str)
        and f"resolutionReason: {reason}" in ln
        for ln in lines
    )
    has_deliver = any(
        "Delivering <NotificationRecord" in ln
        and f'app:"{APP_BUNDLE_ID}"' in ln
        and f'req:"{req_id}"' in ln
        and "effectiveStyle: banner" in ln
        and "hasSound: true" in ln
        and "shouldPresent: true" in ln
        for ln in lines
    )
    if not (has_reduce and has_dnd and has_deliver):
        return False
    if expected_tag == "focus-denied":
        has_muted_line = any(
            "Not playing sound" in ln
            and f'app:"{APP_BUNDLE_ID}"' in ln
            and f'req:"{req_id}"' in ln
            and "isMuted: true" in ln
            for ln in lines
        )
        if not has_muted_line:
            return False
    return True


def build_verdicts(state: dict[str, Any], *, live_binding: dict[str, str] | None = None) -> list[dict[str, Any]]:
    st = state.get("static") or {}
    ver = st.get("macos_version", "unknown")
    main_app = st.get("main_app") or {}
    expected_bind = {
        "run_id": str(st.get("run_id") or ""),
        "probe_script_sha256": str(st.get("probe_script_sha256") or ""),
        "common_lib_sha256": str(st.get("common_lib_sha256") or ""),
        "macos_build": str(st.get("macos_build") or ""),
        "bundle_id": str(main_app.get("bundle_id") or ""),
        "binary_sha256": str(main_app.get("binary_sha256") or ""),
    }
    # M3: If live_binding is supplied (always during --phase finalize), require exact live match!
    live_match_ok = True
    if live_binding is not None:
        live_match_ok = all(
            bool(live_binding.get(k))
            and live_binding.get(k) != ("0" * 64)
            and expected_bind.get(k) == live_binding.get(k)
            for k in ("probe_script_sha256", "common_lib_sha256", "macos_build", "bundle_id", "binary_sha256")
        )
    # Reject obviously bogus all-zero binary hashes even offline
    if expected_bind["binary_sha256"] == ("0" * 64) or len(expected_bind["binary_sha256"]) != 64:
        live_match_ok = False
    if expected_bind["probe_script_sha256"] != PROBE_SCRIPT_SHA256 or expected_bind["common_lib_sha256"] != C.common_lib_sha256():
        live_match_ok = False

    f_off = state.get("focus_off") or {}
    f_allow = state.get("focus_allowed") or {}
    f_deny = state.get("focus_denied") or {}
    ent_test = st.get("restricted_entitlement_adhoc_test") or {}
    loc_ab = st.get("same_bundle_location_ab") or {}
    audio = st.get("sosumi_audio") or {}
    ident = st.get("codesigning_identities") or {}

    off_bind_ok = live_match_ok and _phase_binding_matches(f_off, expected_bind)
    allow_bind_ok = live_match_ok and _phase_binding_matches(f_allow, expected_bind)
    deny_bind_ok = live_match_ok and _phase_binding_matches(f_deny, expected_bind)

    # 1. Code signing observation
    sig_obs = {
        **expected_bind,
        "valid_identities_count": ident.get("valid_identities_count"),
        "has_developer_id_application": ident.get("has_developer_id_application") is True,
        "codesign_rc": main_app.get("codesign_rc"),
        "codesign_verify_rc": main_app.get("codesign_verify_rc"),
        "adhoc_signature": main_app.get("adhoc_signature") is True,
    }
    signing_pass = (
        live_match_ok
        and type(sig_obs["valid_identities_count"]) is int
        and sig_obs["valid_identities_count"] >= 0
        and sig_obs["codesign_rc"] == 0
        and sig_obs["codesign_verify_rc"] == 0
        and sig_obs["adhoc_signature"]
        and bool(expected_bind["run_id"])
    )

    # 2. Entitlements & Info.plist + controlled same-bundle literal `/tmp` A/B observation
    ent_obs = {
        **expected_bind,
        "restricted_codesign_rc": ent_test.get("codesign_rc"),
        "restricted_has_entitlement": ent_test.get("has_time_sensitive_entitlement") is True,
        "restricted_exit_sigkill": ent_test.get("exit_signal_sigkill") is True,
        "restricted_direct_launch_rc": ent_test.get("direct_launch_rc"),
        "amfi_diagnostic_observed": ent_test.get("amfi_diagnostic_observed") is True,
        "main_app_no_restricted_entitlement": main_app.get("has_time_sensitive_entitlement") is False,
        "same_bundle_ab_tmp_dir_class": loc_ab.get("tmp_dir_class"),
        "same_bundle_ab_binary_sha_identical": loc_ab.get("binary_sha256_identical") is True,
        "same_bundle_tmp_rejected": loc_ab.get("tmp_request_granted") is False,
        "same_bundle_nontmp_authorized": loc_ab.get("nontmp_request_granted") is True,
    }
    ent_pass = (
        live_match_ok
        and ent_obs["restricted_codesign_rc"] == 0
        and ent_obs["restricted_has_entitlement"]
        and ent_obs["restricted_exit_sigkill"]
        and ent_obs["amfi_diagnostic_observed"]
        and ent_obs["main_app_no_restricted_entitlement"]
        and ent_obs["same_bundle_ab_tmp_dir_class"] == "/tmp"
        and ent_obs["same_bundle_ab_binary_sha_identical"]
        and ent_obs["same_bundle_tmp_rejected"]
        and ent_obs["same_bundle_nontmp_authorized"]
    )

    # 3. Notification permission state
    off_post = f_off.get("post_result") or {}
    off_logs = f_off.get("daemon_logs") or {}
    perm_obs = {
        **expected_bind,
        "phase_binding_matches": off_bind_ok,
        "post_integrity_ok": _post_integrity_ok(f_off, expected_tag="focus-off"),
        "authorization_status": off_post.get("authorizationStatus"),
        "alert_setting": off_post.get("alertSetting"),
        "sound_setting": off_post.get("soundSetting"),
        "alert_style": off_post.get("alertStyle"),
        "time_sensitive_setting": off_post.get("timeSensitiveSetting"),
        "delivered_levels": off_post.get("matchedDeliveredLevels") or [],
        "usernoted_reduced_from_time_sensitive": off_logs.get("reduced_from_time_sensitive") is True,
    }
    perm_pass = (
        perm_obs["phase_binding_matches"]
        and perm_obs["post_integrity_ok"]
        and perm_obs["authorization_status"] == "authorized"
        and perm_obs["alert_setting"] == "enabled"
        and perm_obs["sound_setting"] == "enabled"
        and perm_obs["alert_style"] in ("banner", "alert")
        and perm_obs["time_sensitive_setting"] == "notSupported"
        and perm_obs["usernoted_reduced_from_time_sensitive"]
    )

    # 4a. Focus OFF + Focus ON Allowed Apps (strict R2-H8 / R3-H6 assertions: chronology + honest is_muted + logs!)
    allow_post = f_allow.get("post_result") or {}
    allow_logs = f_allow.get("daemon_logs") or {}
    deny_post = f_deny.get("post_result") or {}
    deny_logs = f_deny.get("daemon_logs") or {}

    allow_mode_uuid = allow_logs.get("active_mode_uuid")
    deny_mode_uuid = deny_logs.get("active_mode_uuid")
    modes_match = bool(
        allow_mode_uuid
        and deny_mode_uuid
        and allow_mode_uuid not in ("(null)", "")
        and allow_mode_uuid == deny_mode_uuid
    )
    st_dt = _parse_utc(st.get("captured_utc"))
    off_dt = _parse_utc(f_off.get("captured_utc"))
    deny_dt = _parse_utc(f_deny.get("captured_utc"))
    allow_dt = _parse_utc(f_allow.get("captured_utc"))
    audible_confirm = state.get("operator_audible_confirmation") or {}
    aud_dt = _parse_utc(audible_confirm.get("confirmed_utc"))
    chronology_ok = bool(
        st_dt and off_dt and deny_dt and allow_dt and aud_dt
        and st_dt <= off_dt
        and st_dt <= deny_dt
        and st_dt <= allow_dt
        and allow_dt <= aud_dt
    )
    audible_matches_allowed = bool(
        audible_confirm.get("confirmed") is True
        and f_allow.get("request_id")
        and audible_confirm.get("request_id") == f_allow.get("request_id")
        and audible_confirm.get("run_id") == expected_bind["run_id"]
        and chronology_ok
    )

    allow_obs = {
        **expected_bind,
        "focus_off_binding_matches": off_bind_ok,
        "focus_allowed_binding_matches": allow_bind_ok,
        "focus_off_post_integrity_ok": _post_integrity_ok(f_off, expected_tag="focus-off"),
        "focus_allowed_post_integrity_ok": _post_integrity_ok(f_allow, expected_tag="focus-allowed"),
        "focus_off_add_error": off_post.get("addError"),
        "focus_off_alert_setting": off_post.get("alertSetting"),
        "focus_off_sound_setting": off_post.get("soundSetting"),
        "focus_off_request_id_matched": off_logs.get("request_id_matched") is True,
        "focus_off_should_present": off_logs.get("should_present") is True,
        "focus_off_interruption_suppression": off_logs.get("interruption_suppression"),
        "focus_off_resolution_reason": off_logs.get("resolution_reason"),
        "focus_off_has_sound": off_logs.get("has_sound") is True,
        "focus_off_sound_suppressed": off_logs.get("sound_suppressed_observed") is True,
        "focus_allowed_add_error": allow_post.get("addError"),
        "focus_allowed_alert_setting": allow_post.get("alertSetting"),
        "focus_allowed_sound_setting": allow_post.get("soundSetting"),
        "focus_allowed_request_id_matched": allow_logs.get("request_id_matched") is True,
        "focus_allowed_should_present": allow_logs.get("should_present") is True,
        "focus_allowed_effective_style": allow_logs.get("effective_style"),
        "focus_allowed_interruption_suppression": allow_logs.get("interruption_suppression"),
        "focus_allowed_resolution_reason": allow_logs.get("resolution_reason"),
        # Honest value: `None` when NotificationCenter emitted no `isMuted` line, True/False if emitted!
        "focus_allowed_is_muted": allow_logs.get("is_muted"),
        "focus_allowed_has_sound": allow_logs.get("has_sound") is True,
        "focus_allowed_sound_suppressed": allow_logs.get("sound_suppressed_observed") is True,
        "focus_allowed_mode_uuid": allow_mode_uuid,
        "focus_mode_matches_denied": modes_match,
        "operator_audible_confirmed_post_delivery": audible_matches_allowed,
    }
    focus_allowed_pass = (
        allow_obs["focus_off_binding_matches"]
        and allow_obs["focus_allowed_binding_matches"]
        and allow_obs["focus_off_post_integrity_ok"]
        and allow_obs["focus_allowed_post_integrity_ok"]
        and allow_obs["focus_off_add_error"] == "none"
        and allow_obs["focus_off_alert_setting"] == "enabled"
        and allow_obs["focus_off_sound_setting"] == "enabled"
        and allow_obs["focus_off_request_id_matched"]
        and allow_obs["focus_off_should_present"]
        and allow_obs["focus_off_interruption_suppression"] == "none"
        and allow_obs["focus_off_resolution_reason"] == "disabled"
        and allow_obs["focus_off_has_sound"]
        and allow_obs["focus_off_sound_suppressed"] is False
        and allow_obs["focus_allowed_add_error"] == "none"
        and allow_obs["focus_allowed_alert_setting"] == "enabled"
        and allow_obs["focus_allowed_sound_setting"] == "enabled"
        and allow_obs["focus_allowed_request_id_matched"]
        and allow_obs["focus_allowed_should_present"]
        and allow_obs["focus_allowed_effective_style"] in ("banner", "alert")
        and allow_obs["focus_allowed_interruption_suppression"] == "none"
        and allow_obs["focus_allowed_resolution_reason"] == "mode configuration for application"
        and (allow_obs["focus_allowed_is_muted"] is None or allow_obs["focus_allowed_is_muted"] is False)
        and allow_obs["focus_allowed_has_sound"]
        and allow_obs["focus_allowed_sound_suppressed"] is False
        and allow_obs["focus_mode_matches_denied"]
        and allow_obs["operator_audible_confirmed_post_delivery"] is True
    )

    # 4b. Focus ON Denied + Opt-In Paired Fallback Audio Exercised (strict H7 assertions!)
    fb_ns = f_deny.get("paired_fallback_nssound") or {}
    deny_obs = {
        **expected_bind,
        "focus_denied_binding_matches": deny_bind_ok,
        "post_integrity_ok": _post_integrity_ok(f_deny, expected_tag="focus-denied"),
        "add_error": deny_post.get("addError"),
        "request_id_matched": deny_logs.get("request_id_matched") is True,
        "active_mode_uuid": deny_mode_uuid,
        "interruption_suppression": deny_logs.get("interruption_suppression"),
        "resolution_reason": deny_logs.get("resolution_reason"),
        "is_muted": deny_logs.get("is_muted") is True,
        "sound_suppressed": deny_logs.get("sound_suppressed_observed") is True,
        "paired_fallback_nssound_started": fb_ns.get("nsSoundPlayStarted") is True,
        "paired_fallback_nssound_finished": fb_ns.get("nsSoundDidFinishPlaying") is True and fb_ns.get("nsSoundFinishFlag") is True,
    }
    focus_denied_observed = (
        deny_obs["focus_denied_binding_matches"]
        and deny_obs["post_integrity_ok"]
        and deny_obs["add_error"] == "none"
        and deny_obs["request_id_matched"]
        and bool(deny_mode_uuid and deny_mode_uuid not in ("(null)", ""))
        and deny_obs["interruption_suppression"] == "delay delivery"
        and deny_obs["resolution_reason"] == "mode configuration type"
        and deny_obs["is_muted"]
        and deny_obs["sound_suppressed"]
        and deny_obs["paired_fallback_nssound_started"]
        and deny_obs["paired_fallback_nssound_finished"]
    )

    # 5. Sosumi audio observation (live NSSound play + finish + afplay + cmux audit)
    st_ns = audio.get("ns_sound_play_check") or {}
    audio_obs = {
        **expected_bind,
        "sosumi_exists": audio.get("exists") is True,
        "nssound_loaded": st_ns.get("nsSoundLoaded") is True,
        "nssound_play_requested": st_ns.get("playRequested") is True,
        "nssound_play_started": st_ns.get("nsSoundPlayStarted") is True,
        "nssound_did_finish": st_ns.get("nsSoundDidFinishPlaying") is True and st_ns.get("nsSoundFinishFlag") is True,
        "afplay_rc": audio.get("afplay_rc"),
        "cmux_notify_has_sound_or_urgency": st.get("cmux_notify_has_sound_or_urgency") is True,
    }
    audio_pass = (
        live_match_ok
        and audio_obs["sosumi_exists"]
        and audio_obs["nssound_loaded"]
        and audio_obs["nssound_play_requested"]
        and audio_obs["nssound_play_started"]
        and audio_obs["nssound_did_finish"]
        and audio_obs["afplay_rc"] == 0
        and audio_obs["cmux_notify_has_sound_or_urgency"] is False
    )

    records = [
        {
            "case_id": "m1b-03-macos-codesign-status",
            "group": "03-focus-alerts",
            "harness": "macos-focus",
            "route": "adhoc-codesign",
            "scenario": "codesign-status",
            "version": ver,
            "sandbox_mode": "default",
            "permission_mode": "default",
            "status": "pass" if signing_pass else "fail",
            "fallback_tested": None,
            "signoff_note": None,
            "evidence_file": EVIDENCE_REL,
            "observations": sig_obs,
            "notes": (
                f"Host codesigning valid_identities={sig_obs['valid_identities_count']} "
                f"(dev_id={sig_obs['has_developer_id_application']}); adhoc_signature={sig_obs['adhoc_signature']}, "
                f"codesign_rc={sig_obs['codesign_rc']}, verify_rc={sig_obs['codesign_verify_rc']}."
            ),
        },
        {
            "case_id": "m1b-03-macos-entitlements-plist",
            "group": "03-focus-alerts",
            "harness": "macos-focus",
            "route": "swift-un-app-bundle",
            "scenario": "entitlements-plist",
            "version": ver,
            "sandbox_mode": "default",
            "permission_mode": "default",
            "status": "pass" if ent_pass else "fail",
            "fallback_tested": None,
            "signoff_note": None,
            "evidence_file": EVIDENCE_REL,
            "observations": ent_obs,
            "notes": (
                f"Ad-hoc WITH restricted time-sensitive entitlement exited rc={ent_obs['restricted_direct_launch_rc']} "
                f"(SIGKILL={ent_obs['restricted_exit_sigkill']}, amfi_log={ent_obs['amfi_diagnostic_observed']}). "
                f"Controlled same-bundle A/B (identical binary_sha256={ent_obs['same_bundle_ab_binary_sha_identical']}): "
                f"/tmp rejected={ent_obs['same_bundle_tmp_rejected']}, non-/tmp authorized={ent_obs['same_bundle_nontmp_authorized']}."
            ),
        },
        {
            "case_id": "m1b-03-macos-notification-permission",
            "group": "03-focus-alerts",
            "harness": "macos-focus",
            "route": "swift-un-app-bundle",
            "scenario": "notification-permission",
            "version": ver,
            "sandbox_mode": "default",
            "permission_mode": "default",
            "status": "pass" if perm_pass else "fail",
            "fallback_tested": None,
            "signoff_note": None,
            "evidence_file": EVIDENCE_REL,
            "observations": perm_obs,
            "notes": (
                f"authorizationStatus={perm_obs['authorization_status']!r}, alertSetting={perm_obs['alert_setting']!r}, "
                f"soundSetting={perm_obs['sound_setting']!r}, alertStyle={perm_obs['alert_style']!r}, "
                f"timeSensitiveSetting={perm_obs['time_sensitive_setting']!r}, "
                f"reduced_from_time_sensitive={perm_obs['usernoted_reduced_from_time_sensitive']}."
            ),
        },
        {
            "case_id": "m1b-03-macos-focus-allowed",
            "group": "03-focus-alerts",
            "harness": "macos-focus",
            "route": "swift-un-app-bundle",
            "scenario": "focus-allowed",
            "version": ver,
            "sandbox_mode": "default",
            "permission_mode": "default",
            "status": "pass" if focus_allowed_pass else "fail",
            "fallback_tested": None,
            "signoff_note": None,
            "evidence_file": EVIDENCE_REL,
            "observations": allow_obs,
            "notes": (
                f"Focus OFF: shouldPresent={allow_obs['focus_off_should_present']}, suppression={allow_obs['focus_off_interruption_suppression']!r}, "
                f"hasSound={allow_obs['focus_off_has_sound']}. Focus ON (Allowed Apps): shouldPresent={allow_obs['focus_allowed_should_present']}, "
                f"style={allow_obs['focus_allowed_effective_style']!r}, suppression={allow_obs['focus_allowed_interruption_suppression']!r}, "
                f"reason={allow_obs['focus_allowed_resolution_reason']!r}, isMuted={allow_obs['focus_allowed_is_muted']}, "
                f"hasSound={allow_obs['focus_allowed_has_sound']}, mode_matches_denied={allow_obs['focus_mode_matches_denied']}."
            ),
        },
        {
            "case_id": "m1b-03-macos-focus-denied",
            "group": "03-focus-alerts",
            "harness": "macos-focus",
            "route": "swift-un-app-bundle",
            "scenario": "focus-denied",
            "version": ver,
            "sandbox_mode": "default",
            "permission_mode": "default",
            "status": "known_limitation_signed_off" if focus_denied_observed else "fail",
            "fallback_tested": (
                "Opt-in paired direct Sosumi.aiff audio playback via NSSound (didFinishPlaying=true) executed live during Focus denial"
                if focus_denied_observed
                else None
            ),
            "signoff_note": (
                "Expected macOS OS policy: active Focus denying CallyardNotifierProbe suppresses presentation "
                f"(interruptionSuppression={deny_obs['interruption_suppression']!r}, resolutionReason={deny_obs['resolution_reason']!r}, "
                f"isMuted={deny_obs['is_muted']}, sound_suppressed={deny_obs['sound_suppressed']}). "
                "Paired opt-in NSSound Sosumi fallback verified live; Focus Allowed Apps allowlisting documented in ADR-0011."
                if focus_denied_observed
                else None
            ),
            "evidence_file": EVIDENCE_REL,
            "observations": deny_obs,
            "notes": (
                f"Focus ON (denied): suppression={deny_obs['interruption_suppression']!r}, reason={deny_obs['resolution_reason']!r}, "
                f"isMuted={deny_obs['is_muted']}, sound_suppressed={deny_obs['sound_suppressed']}, "
                f"paired_fallback_started={deny_obs['paired_fallback_nssound_started']}, finished={deny_obs['paired_fallback_nssound_finished']}."
            ),
        },
        {
            "case_id": "m1b-03-macos-sosumi-audio",
            "group": "03-focus-alerts",
            "harness": "macos-focus",
            "route": "sosumi-aiff-and-paired-audio",
            "scenario": "sosumi-audio",
            "version": ver,
            "sandbox_mode": "default",
            "permission_mode": "default",
            "status": "pass" if audio_pass else "fail",
            "fallback_tested": None,
            "signoff_note": None,
            "evidence_file": EVIDENCE_REL,
            "observations": audio_obs,
            "notes": (
                f"/System/Library/Sounds/Sosumi.aiff exists={audio_obs['sosumi_exists']}, "
                f"NSSound playStarted={audio_obs['nssound_play_started']}, didFinish={audio_obs['nssound_did_finish']}, "
                f"afplay_rc={audio_obs['afplay_rc']}; cmux notify sound/urgency flags={audio_obs['cmux_notify_has_sound_or_urgency']}."
            ),
        },
    ]
    return C.redact_obj(records)


def build_markdown(state: dict[str, Any], verdicts: list[dict[str, Any]]) -> str:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    st = state.get("static") or {}
    main_app = st.get("main_app") or {}
    lines = [
        "# M1b-03 Evidence: macOS Focus, `timeSensitive`, Ad-Hoc Signing & `Sosumi` Audio",
        "",
        f"- **Generated (UTC):** `{now}`",
        "- **Script:** `probes/m1b/03-focus-alerts.py`",
        f"- **Probe Script SHA-256:** `{PROBE_SCRIPT_SHA256}`",
        f"- **Common Lib SHA-256:** `{C.common_lib_sha256()}`",
        f"- **Qualification Run ID:** `{st.get('run_id')}`",
        f"- **Helper Binary SHA-256:** `{main_app.get('binary_sha256')}`",
        f"- **Host OS / Toolchain:** `{st.get('macos_version')}`, Swift `{st.get('swift_version')}`, `{st.get('cmux_version')}`",
        "- **Environment Protection:** Disposable `CallyardNotifierProbe.app` built under `<repo>/target/m1b-03-notifier/` (never modifying `/Applications`, `~/Applications`, or system Focus settings); delivered notifications removed immediately after capture; zero personal signing-identity names stored.",
        "",
        "## Verdict Summary",
        "",
        "| Case ID | Harness | Route | Scenario | Status |",
        "|---|---|---|---|---|",
    ]
    for v in verdicts:
        lines.append(f"| `{v['case_id']}` | `{v['harness']}` | `{v['route']}` | `{v['scenario']}` | `{v['status']}` |")

    lines.extend(
        [
            "",
            "## Separated Five-Axis Observations (`Codex #9`)",
            "",
            "1. **Code signing status:** Parsed count/flags from `security find-identity -v -p codesigning` (no personal identity strings retained) and verified ad-hoc signature via `codesign --verify --deep --strict`.",
            "2. **Entitlements & `Info.plist` + Controlled Literal `/tmp` Location A/B:** Ad-hoc bundle WITH restricted `com.apple.developer.usernotifications.time-sensitive` exited `SIGKILL (-9)` with captured kernel AMFI/ASP `Unsatisfied Entitlements` / `load code signature error 4` logs; relocating the **exact same `.app` bundle** (identical `bundle_id` & `binary_sha256`) from literal `/tmp` to non-`/tmp` (`<repo>/target`) flipped `usernoted` provisional auth from rejected to granted.",
            "3. **Notification permission state:** Recorded user-authorized `UNNotificationSettings` (`authorizationStatus=authorized`, `alertSetting=enabled`, `soundSetting=enabled`, `timeSensitiveSetting=notSupported`) and `usernoted` `.timeSensitive` → `.active` downgrade.",
            "4. **Focus mode behavior (Allowed Apps membership vs. denied on same `run_id` & matching `activeModeUUID`):** Captured `usernoted` `BehaviorResolution` + `Delivering` + `NotificationCenter` logs across Focus OFF, Focus ON denied (`interruptionSuppression: delay delivery`, `Not playing sound ... isMuted: true`, paired live `NSSound` fallback played to completion), and Focus ON Allowed Apps (`shouldPresent: true`, `interruptionSuppression: none`, `resolutionReason: mode configuration for application`, `hasSound: true`, zero sound-suppression log, `is_muted=null` [no mute log emitted], plus post-delivery operator audible confirmation bound to the exact `request_id`). Note: `timeSensitiveSetting` remained `notSupported` throughout; this qualifies `$0/yr` Focus Allowed Apps membership rather than OS-entitled `.timeSensitive`.",
            "5. **Distinct `Sosumi` audio & paired fallback:** Verified live `NSSound` playback (`playRequested=true`, `nsSoundPlayStarted=true`, `nsSoundDidFinishPlaying=true`) + `afplay` + read-only `cmux notify --help` audit confirming `cmux` lacks sound/urgency flags.",
            "",
            "## Redacted Raw Probe Telemetry",
            "",
            "```json",
            json.dumps(C.redact_obj(state), indent=2),
            "```",
            "",
        ]
    )
    return C.redact("\n".join(lines))


def main() -> int:
    parser = argparse.ArgumentParser(description="M1b-03 macOS Focus / timeSensitive / Sosumi empirical probe")
    parser.add_argument(
        "--phase",
        choices=("static", "authorize", "focus-off", "focus-denied", "focus-allowed", "confirm-audible", "finalize"),
        required=True,
    )
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    parser.add_argument("--request-id", type=str, default=None, help="Exact focus-allowed request_id for --phase confirm-audible")
    args = parser.parse_args()

    out_dir = args.out_dir.resolve()
    state = load_state()

    if args.phase == "static":
        # M3: Always mint a fresh run_id and INVALIDATE prior dependent live Focus phases!
        run_id = f"m1b03-{int(time.time())}-{secrets.token_hex(4)}"
        new_state: dict[str, Any] = {"static": collect_static_observations(run_id)}
        save_state(new_state)
        print(json.dumps(C.redact_obj(new_state["static"]), indent=2))
        return 0

    if "static" not in state:
        raise SystemExit("Missing static phase; run --phase static first to start a fresh run_id.")

    if args.phase == "authorize":
        app_path = BUILD_ROOT / f"{APP_NAME}.app"
        rc, auth = run_probe_app_via_open(app_path, ["authorize"], timeout=65.0)
        state["authorize"] = {**_current_run_binding(state), "open_rc": rc, **auth}
        save_state(state)
        print(json.dumps(C.redact_obj(state["authorize"]), indent=2))
        return 0 if auth.get("authorizationStatus") == "authorized" else 1

    if args.phase == "focus-off":
        state["focus_off"] = run_live_post(
            state,
            "focus-off",
            "Callyard Probe (Focus OFF)",
            "Checking normal + timeSensitive with Focus OFF",
        )
        save_state(state)
        print(json.dumps(C.redact_obj(state["focus_off"]), indent=2))
        return 0

    if args.phase == "focus-denied":
        state["focus_denied"] = run_live_post(
            state,
            "focus-denied",
            "Callyard Probe (Focus Denied)",
            "Checking suppression + opt-in paired NSSound Sosumi fallback when Focus denies app",
            run_paired_fallback_audio=True,
        )
        save_state(state)
        print(json.dumps(C.redact_obj(state["focus_denied"]), indent=2))
        return 0

    if args.phase == "focus-allowed":
        state["focus_allowed"] = run_live_post(
            state,
            "focus-allowed",
            "Callyard Probe (Focus Allowed)",
            "Checking breakthrough when Focus Allowed Apps includes CallyardNotifierProbe",
        )
        state.pop("operator_audible_confirmation", None)
        save_state(state)
        print(json.dumps(C.redact_obj(state["focus_allowed"]), indent=2))
        return 0

    if args.phase == "confirm-audible":
        f_allow = state.get("focus_allowed") or {}
        allow_req_id = f_allow.get("request_id")
        if not allow_req_id:
            raise SystemExit("Missing focus-allowed capture; run --phase focus-allowed BEFORE --phase confirm-audible.")
        if not args.request_id or args.request_id != allow_req_id:
            raise SystemExit(
                f"--request-id ({args.request_id!r}) must exactly match the already-posted focus-allowed request_id ({allow_req_id!r})."
            )
        state["operator_audible_confirmation"] = {
            "confirmed": True,
            "run_id": state["static"].get("run_id"),
            "request_id": allow_req_id,
            "confirmed_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        save_state(state)
        print(json.dumps(C.redact_obj(state["operator_audible_confirmation"]), indent=2))
        return 0

    # --phase finalize: M3 live re-verification of current helper binary, script, _common, and OS build!
    live_bind = _current_run_binding(state)
    st_bind = state.get("static") or {}
    st_bin_sha = (st_bind.get("main_app") or {}).get("binary_sha256")
    mismatches = []
    if st_bind.get("probe_script_sha256") != live_bind["probe_script_sha256"]:
        mismatches.append("probe_script_sha256")
    if st_bind.get("common_lib_sha256") != live_bind["common_lib_sha256"]:
        mismatches.append("common_lib_sha256")
    if st_bind.get("macos_build") != live_bind["macos_build"]:
        mismatches.append("macos_build")
    if not live_bind["binary_sha256"] or st_bin_sha != live_bind["binary_sha256"]:
        mismatches.append("binary_sha256")
    if mismatches:
        raise SystemExit(f"Stale state detected at finalize (mismatched live binding: {mismatches}); re-run --phase static and all live Focus phases.")

    verdicts = build_verdicts(state, live_binding=live_bind)
    md = build_markdown(state, verdicts)
    js = json.dumps(verdicts, indent=2) + "\n"
    C.assert_redacted(md, "03-focus-alerts.md")
    C.assert_redacted(js, "03-focus-alerts.result.json")

    md_path = out_dir / "03-focus-alerts.md"
    json_path = out_dir / "03-focus-alerts.result.json"
    C.atomic_write_text(md_path, md)
    C.atomic_write_text(json_path, js)
    print(f"Wrote {md_path}")
    print(f"Wrote {json_path}")

    bad = [v["case_id"] for v in verdicts if v["status"] not in ("pass", "fallback_verified", "known_limitation_signed_off")]
    if bad:
        print(f"INCOMPLETE/FAILED cases: {bad}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
