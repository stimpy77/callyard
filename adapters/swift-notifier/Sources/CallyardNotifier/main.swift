import AppKit
import Foundation
@preconcurrency import UserNotifications

private let confirmCategoryId = "CALLYARD_CONFIRM"
private let confirmReviewOnlyCategoryId = "CALLYARD_CONFIRM_REVIEW_ONLY"
private let approveActionId = "CALLYARD_APPROVE"
private let reviewActionId = "CALLYARD_REVIEW"
private let denyActionId = "CALLYARD_DENY"

private let alertCategoryId = "CALLYARD_ALERT"
private let focusActionId = "CALLYARD_FOCUS"
private let copyResumeActionId = "CALLYARD_COPY_RESUME"

private func settingName(_ s: UNNotificationSetting) -> String {
    switch s {
    case .notSupported: return "notSupported"
    case .disabled: return "disabled"
    case .enabled: return "enabled"
    @unknown default: return "unknown(\(s.rawValue))"
    }
}

private func authName(_ s: UNAuthorizationStatus) -> String {
    switch s {
    case .notDetermined: return "notDetermined"
    case .denied: return "denied"
    case .authorized: return "authorized"
    case .provisional: return "provisional"
    case .ephemeral: return "ephemeral"
    @unknown default: return "unknown(\(s.rawValue))"
    }
}

private func alertStyleName(_ s: UNAlertStyle) -> String {
    switch s {
    case .none: return "none"
    case .banner: return "banner"
    case .alert: return "alert"
    @unknown default: return "unknown(\(s.rawValue))"
    }
}

private func levelName(_ l: UNNotificationInterruptionLevel) -> String {
    switch l {
    case .passive: return "passive"
    case .active: return "active"
    case .timeSensitive: return "timeSensitive"
    case .critical: return "critical"
    @unknown default: return "unknown(\(l.rawValue))"
    }
}

private func isUnsafeTempPath(_ path: String) -> Bool {
    let std = (path as NSString).standardizingPath
    if std == "/tmp" || std.hasPrefix("/tmp/")
        || std == "/private/tmp" || std.hasPrefix("/private/tmp/")
        || std == "/var/tmp" || std.hasPrefix("/var/tmp/")
        || std == "/private/var/tmp" || std.hasPrefix("/private/var/tmp/")
    {
        return true
    }
    if (std.hasPrefix("/var/folders/") || std.hasPrefix("/private/var/folders/"))
        && (std.contains("/T/") || std.hasSuffix("/T"))
    {
        return true
    }
    return false
}

/// Separated qualification observations per `Codex #9` & `ADR-0011`:
/// never collapses signing, entitlements, permission, Focus policy, and audio into one field.
private func settingsDict(_ st: UNNotificationSettings) -> [String: Any] {
    let bundleId = Bundle.main.bundleIdentifier ?? "nil"
    let bundlePath = Bundle.main.bundlePath
    let tempViolation = isUnsafeTempPath(bundlePath)
    return [
        "bundleIdentifier": bundleId,
        "bundlePath": bundlePath,
        "authorizationStatus": authName(st.authorizationStatus),
        "alertSetting": settingName(st.alertSetting),
        "soundSetting": settingName(st.soundSetting),
        "badgeSetting": settingName(st.badgeSetting),
        "notificationCenterSetting": settingName(st.notificationCenterSetting),
        "lockScreenSetting": settingName(st.lockScreenSetting),
        "alertStyle": alertStyleName(st.alertStyle),
        "timeSensitiveSetting": settingName(st.timeSensitiveSetting),
        "criticalAlertSetting": settingName(st.criticalAlertSetting),
        "qualification": [
            "signing": [
                "bundleIdentifier": bundleId,
                "bundlePath": bundlePath,
                "tempPathViolation": tempViolation,
            ],
            "entitlement": [
                "timeSensitiveSetting": settingName(st.timeSensitiveSetting),
                "criticalAlertSetting": settingName(st.criticalAlertSetting),
            ],
            "permission": [
                "authorizationStatus": authName(st.authorizationStatus),
                "alertSetting": settingName(st.alertSetting),
                "soundSetting": settingName(st.soundSetting),
                "alertStyle": alertStyleName(st.alertStyle),
                "notificationCenterSetting": settingName(st.notificationCenterSetting),
                "lockScreenSetting": settingName(st.lockScreenSetting),
            ],
        ],
    ]
}

private func writeJSON(_ dict: [String: Any], to outPath: String?) {
    guard let data = try? JSONSerialization.data(withJSONObject: dict, options: [.sortedKeys]),
          let text = String(data: data, encoding: .utf8)
    else {
        fputs("{\"error\":\"json serialization failed\"}\n", stderr)
        return
    }
    if let p = outPath, !p.isEmpty {
        try? (text + "\n").write(toFile: p, atomically: true, encoding: .utf8)
    } else {
        print(text)
        fflush(stdout)
    }
}

private func copyToPasteboard(_ text: String) {
    guard !text.isEmpty else { return }
    let pb = NSPasteboard.general
    pb.clearContents()
    pb.setString(text, forType: .string)
}

/// Invokes `<focusBin> focus-alert <alertId> [--runtime-dir <dir>] --copy-resume-on-stale --json`
/// strictly via direct `Process` `execve` (NEVER shell interpolation).
private func runFocusCallback(
    focusBin: String,
    alertId: String,
    runtimeDir: String?
) -> [String: Any] {
    let trimmedBin = focusBin.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmedBin.isEmpty, FileManager.default.isExecutableFile(atPath: trimmedBin) else {
        return ["invoked": false, "error": "focus callback binary missing or not executable"]
    }
    var argv = ["focus-alert", alertId, "--copy-resume-on-stale", "--json"]
    if let rt = runtimeDir, !rt.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
        argv.insert(contentsOf: ["--runtime-dir", rt], at: 2)
    }
    let proc = Process()
    proc.executableURL = URL(fileURLWithPath: trimmedBin)
    proc.arguments = argv
    let outPipe = Pipe()
    let errPipe = Pipe()
    proc.standardInput = FileHandle.nullDevice
    proc.standardOutput = outPipe
    proc.standardError = errPipe
    do {
        try proc.run()
    } catch {
        return ["invoked": false, "error": error.localizedDescription]
    }
    let deadline = Date().addingTimeInterval(5.0)
    while proc.isRunning && Date() < deadline {
        Thread.sleep(forTimeInterval: 0.02)
    }
    if proc.isRunning {
        proc.terminate()
        return ["invoked": true, "timedOut": true]
    }
    let outData = outPipe.fileHandleForReading.readDataToEndOfFile()
    let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
    let outText = String(data: outData, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
    let errText = String(data: errData, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
    var result: [String: Any] = [
        "invoked": true,
        "exitCode": Int(proc.terminationStatus),
    ]
    if let parsed = try? JSONSerialization.jsonObject(with: Data(outText.utf8)) as? [String: Any] {
        result["response"] = parsed
    } else if !outText.isEmpty {
        result["stdout"] = outText
    }
    if !errText.isEmpty {
        result["stderr"] = errText
    }
    return result
}

private final class SoundPlaybackTracker: NSObject, NSSoundDelegate, @unchecked Sendable {
    var started: Bool = false
    var finished: Bool = false
    var finishedCleanly: Bool = false
    var duration: TimeInterval = 0
    var resolvedPath: String?

    func sound(_ sound: NSSound, didFinishPlaying flag: Bool) {
        finished = true
        finishedCleanly = flag
    }
}

nonisolated(unsafe) private var activeRetainedSound: NSSound?
nonisolated(unsafe) private var activeSoundTracker: SoundPlaybackTracker?

private func resolveSoundFilePath(_ soundSpec: String) -> String? {
    let trimmed = soundSpec.trimmingCharacters(in: .whitespacesAndNewlines)
    if trimmed.isEmpty || trimmed.lowercased() == "none" || trimmed.lowercased() == "default" {
        return nil
    }
    if trimmed.hasPrefix("/") {
        return FileManager.default.isReadableFile(atPath: trimmed) ? trimmed : nil
    }
    let baseName = (trimmed as NSString).deletingPathExtension
    let candidates = [
        "/System/Library/Sounds/\(trimmed)",
        "/System/Library/Sounds/\(baseName).aiff",
        (NSHomeDirectory() as NSString).appendingPathComponent("Library/Sounds/\(trimmed)"),
        (NSHomeDirectory() as NSString).appendingPathComponent("Library/Sounds/\(baseName).aiff"),
    ]
    for path in candidates {
        if FileManager.default.isReadableFile(atPath: path) {
            return path
        }
    }
    return nil
}

private func playDirectSound(_ soundSpec: String) -> SoundPlaybackTracker {
    let tracker = SoundPlaybackTracker()
    guard let path = resolveSoundFilePath(soundSpec),
          let snd = NSSound(contentsOfFile: path, byReference: true)
    else {
        return tracker
    }
    tracker.resolvedPath = path
    tracker.duration = snd.duration
    snd.delegate = tracker
    activeSoundTracker = tracker
    activeRetainedSound = snd
    tracker.started = snd.play()
    return tracker
}

private final class CompletionCoordinator: @unchecked Sendable {
    var submissionEmitted = false
    var callbackInFlight = false
    var callbackCompleted = false
    var pendingExitStatus: Int32?
    var exitScheduled = false

    func scheduleExitIfReady(_ status: Int32) {
        if callbackInFlight {
            pendingExitStatus = status
            return
        }
        if exitScheduled {
            return
        }
        exitScheduled = true
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.08) {
            exit(status)
        }
    }

    func finishCallback(defaultExitStatus: Int32, isCallbackOnlyMode: Bool) {
        callbackInFlight = false
        callbackCompleted = true
        if let st = pendingExitStatus {
            pendingExitStatus = nil
            scheduleExitIfReady(st)
        } else if isCallbackOnlyMode {
            scheduleExitIfReady(defaultExitStatus)
        }
    }
}

private let completionCoordinator = CompletionCoordinator()

private final class NotifierDelegate: NSObject, UNUserNotificationCenterDelegate, @unchecked Sendable {
    let expectedConfirmationId: String?
    let expectedBindingSha256: String?
    let expectedAlertId: String?
    let isCallbackOnlyMode: Bool
    let noExecCallback: Bool
    let outPath: String?
    private var confirmResolved = false
    private var alertResolved = false

    init(
        expectedConfirmationId: String? = nil,
        expectedBindingSha256: String? = nil,
        expectedAlertId: String? = nil,
        isCallbackOnlyMode: Bool = false,
        noExecCallback: Bool = false,
        outPath: String? = nil
    ) {
        self.expectedConfirmationId = expectedConfirmationId
        self.expectedBindingSha256 = expectedBindingSha256
        self.expectedAlertId = expectedAlertId
        self.isCallbackOnlyMode = isCallbackOnlyMode
        self.noExecCallback = noExecCallback
        self.outPath = outPath
    }

    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        completionHandler([.banner, .list, .sound])
    }

    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        didReceive response: UNNotificationResponse,
        withCompletionHandler completionHandler: @escaping () -> Void
    ) {
        defer { completionHandler() }
        let userInfo = response.notification.request.content.userInfo
        let cat = response.notification.request.content.categoryIdentifier

        if cat == confirmCategoryId || cat == confirmReviewOnlyCategoryId {
            guard let targetId = expectedConfirmationId, !confirmResolved else { return }
            let reqId = (userInfo["confirmationId"] as? String) ?? response.notification.request.identifier
            guard reqId == targetId else { return }

            let binding = (userInfo["bindingSha256"] as? String) ?? ""
            let bindingMatches = (expectedBindingSha256 == nil) || (binding == expectedBindingSha256)
            let isReviewOnly = (cat == confirmReviewOnlyCategoryId)

            let decision: String
            switch response.actionIdentifier {
            case approveActionId:
                // Never emit "approved" on a review-only banner (`ADR-0012` §5, Round 2 High 1)!
                decision = (!isReviewOnly && bindingMatches) ? "approved" : "review"
            case reviewActionId:
                copyToPasteboard("callyard confirm \(targetId) --detail")
                decision = "review"
            case denyActionId, UNNotificationDismissActionIdentifier:
                decision = "denied"
            default:
                decision = isReviewOnly ? "review" : "dismissed"
            }

            confirmResolved = true
            center.removeDeliveredNotifications(withIdentifiers: [targetId])
            writeJSON(
                [
                    "mode": "confirm",
                    "confirmationId": targetId,
                    "bindingSha256": binding,
                    "decision": decision,
                ],
                to: outPath
            )
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.1) { exit(0) }
            return
        }

        if cat == alertCategoryId {
            // While waiting on an explicit confirmation prompt, ignore unrelated alert clicks so
            // they can never block or cancel Approve/Deny handling (`Round 4 LOW`).
            if expectedConfirmationId != nil {
                return
            }
            let alertId = (userInfo["alertId"] as? String) ?? response.notification.request.identifier
            if let exp = expectedAlertId, exp != alertId {
                return
            }
            // Serialize click-callback handling on the main actor so click execution NEVER races
            // `notify`'s submission JSON emission or process exit (`Add-M5`).
            if alertResolved { return }
            alertResolved = true
            completionCoordinator.callbackInFlight = true

            let resumeCmd = (userInfo["resumeCmd"] as? String) ?? ""
            let focusBin = (userInfo["focusBin"] as? String) ?? ""
            let focusRt = userInfo["focusRuntimeDir"] as? String
            let actionId = response.actionIdentifier
            let callbackOnly = isCallbackOnlyMode
            let skipExec = noExecCallback
            let outPathCopy = outPath

            // Execute blocking `runFocusCallback` off the main queue so submission timers/UI stay
            // responsive, then rejoin main queue to serialize output & exit (`Add-M5`).
            DispatchQueue.global(qos: .userInitiated).async {
                var out: [String: Any] = [
                    "mode": callbackOnly ? "callback" : "notify",
                    "clicked": true,
                    "alertId": alertId,
                    "actionIdentifier": actionId,
                ]
                if actionId == copyResumeActionId {
                    DispatchQueue.main.sync { copyToPasteboard(resumeCmd) }
                    out["copiedResumeCmd"] = !resumeCmd.isEmpty
                } else if actionId != UNNotificationDismissActionIdentifier {
                    if !skipExec && !focusBin.isEmpty {
                        out["focusCallback"] = runFocusCallback(
                            focusBin: focusBin,
                            alertId: alertId,
                            runtimeDir: focusRt
                        )
                    } else {
                        out["focusCallbackSkipped"] = true
                    }
                }
                DispatchQueue.main.async {
                    center.removeDeliveredNotifications(withIdentifiers: [alertId])
                    // In `callback` mode, emit the single correlated callback JSON; in `notify`
                    // mode, stdout/`outPath` belongs strictly to the single correlated submission
                    // JSON so `callyard-notify` never parses interleaved JSON (`Add-M5`)!
                    if callbackOnly {
                        writeJSON(out, to: outPathCopy)
                    }
                    completionCoordinator.finishCallback(
                        defaultExitStatus: 0,
                        isCallbackOnlyMode: callbackOnly
                    )
                }
            }
        }
    }
}

private struct CliOptions {
    var cmd: String = "callback"
    var hasExplicitCmd: Bool = false
    var outPath: String?
    var notifId: String = "callyard-alert-1"
    var alertId: String = ""
    var title: String = "Callyard"
    var body: String = ""
    var level: String = "active"
    var sound: String = "default"
    var actionKind: String = ""
    var bindingSha256: String = ""
    var focusBin: String = ""
    var focusRuntimeDir: String = ""
    var resumeCmd: String = ""
    var pairedAudioFallback: Bool = false
    var fallbackSound: String = ""
    var waitSec: Double = 1.0
    var waitClickSec: Double = 0.0
    var timeoutSec: Double = 60.0
    var keepDelivered: Bool = false
    var reviewOnly: Bool = false
    var dryRun: Bool = false
    var noExecCallback: Bool = false
}

private func parseArgs(_ args: [String]) -> CliOptions {
    var opts = CliOptions()
    // Strip macOS LaunchServices process serial number args (`-psn_0_...`) passed when
    // Notification Center relaunches the `.app` bundle on a delayed user click (`H7`).
    let filtered = args.filter { !$0.hasPrefix("-psn_") }
    var idx = 0
    if idx < filtered.count && !filtered[idx].hasPrefix("--") {
        opts.cmd = filtered[idx]
        opts.hasExplicitCmd = true
        idx += 1
    }
    while idx < filtered.count {
        let flag = filtered[idx]
        func nextVal() -> String {
            idx += 1
            return idx < filtered.count ? filtered[idx] : ""
        }
        switch flag {
        case "--out": opts.outPath = nextVal()
        case "--id": opts.notifId = nextVal()
        case "--alert-id": opts.alertId = nextVal()
        case "--title": opts.title = nextVal()
        case "--body": opts.body = nextVal()
        case "--level": opts.level = nextVal()
        case "--sound": opts.sound = nextVal()
        case "--action": opts.actionKind = nextVal()
        case "--binding": opts.bindingSha256 = nextVal()
        case "--focus-bin": opts.focusBin = nextVal()
        case "--focus-runtime-dir": opts.focusRuntimeDir = nextVal()
        case "--resume-cmd": opts.resumeCmd = nextVal()
        case "--paired-audio-fallback": opts.pairedAudioFallback = true
        case "--fallback-sound": opts.fallbackSound = nextVal()
        case "--wait-sec": opts.waitSec = Double(nextVal()) ?? 1.0
        case "--wait-click-sec": opts.waitClickSec = Double(nextVal()) ?? 0.0
        case "--timeout-sec": opts.timeoutSec = Double(nextVal()) ?? 60.0
        case "--keep": opts.keepDelivered = true
        case "--review-only": opts.reviewOnly = true
        case "--dry-run": opts.dryRun = true
        case "--no-exec-callback": opts.noExecCallback = true
        default: break
        }
        idx += 1
    }
    return opts
}

private func applySound(
    _ soundSpec: String,
    to content: UNMutableNotificationContent,
    allowDirectAudio: Bool
) -> (String, SoundPlaybackTracker?) {
    let trimmed = soundSpec.trimmingCharacters(in: .whitespacesAndNewlines)
    if trimmed.isEmpty || trimmed.lowercased() == "none" || trimmed.lowercased() == "silent" {
        content.sound = nil
        return ("silent", nil)
    } else if trimmed.lowercased() == "default" {
        content.sound = .default
        return ("un_default", nil)
    } else if trimmed.hasPrefix("/") {
        // Per `ADR-0011` (`M1`): NEVER play custom absolute-path audio via direct `NSSound`
        // (which bypasses Focus) unless the operator explicitly opted into `--paired-audio-fallback`!
        if allowDirectAudio {
            content.sound = nil
            let tracker = playDirectSound(trimmed)
            return ("nssound_custom_path", tracker)
        } else {
            content.sound = .default
            return ("un_default_custom_path_requires_opt_in", nil)
        }
    } else {
        content.sound = UNNotificationSound(named: UNNotificationSoundName(trimmed))
        return ("un_named", nil)
    }
}

private func applyLevel(_ levelSpec: String, to content: UNMutableNotificationContent) {
    // Retains `.timeSensitive` support for operators who later sign with a paid Developer ID
    // entitlement while staying safe on ad-hoc `$0/yr` bundles via Focus Allowed Apps (`ADR-0011`).
    switch levelSpec.lowercased() {
    case "passive": content.interruptionLevel = .passive
    case "timesensitive", "time_sensitive", "urgent": content.interruptionLevel = .timeSensitive
    default: content.interruptionLevel = .active
    }
}

private let notifierVersion: String =
    (Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String)?
        .trimmingCharacters(in: .whitespacesAndNewlines)
        .nilIfEmpty ?? "0.2.1"

private extension String {
    var nilIfEmpty: String? { isEmpty ? nil : self }
}

private let opts = parseArgs(Array(CommandLine.arguments.dropFirst()))

if opts.cmd == "version" || opts.cmd == "--version" {
    writeJSON(
        [
            "name": "CallyardNotifier",
            "version": notifierVersion,
            "bundleIdentifier": Bundle.main.bundleIdentifier ?? "nil",
            "bundlePath": Bundle.main.bundlePath,
            "tempPathViolation": isUnsafeTempPath(Bundle.main.bundlePath),
            "supportsClickToFocus": true,
            "supportsPairedAudioFallback": true,
        ],
        to: opts.outPath
    )
    exit(0)
}

if opts.dryRun {
    writeJSON(
        [
            "mode": opts.cmd,
            "dryRun": true,
            "id": opts.notifId,
            "alertId": opts.alertId.isEmpty ? opts.notifId : opts.alertId,
            "title": opts.title,
            "body": opts.body,
            "level": opts.level,
            "sound": opts.sound,
            "actionKind": opts.actionKind,
            "bindingSha256": opts.bindingSha256,
            "focusBin": opts.focusBin,
            "focusRuntimeDir": opts.focusRuntimeDir,
            "resumeCmd": opts.resumeCmd,
            "pairedAudioFallback": opts.pairedAudioFallback,
            "fallbackSound": opts.fallbackSound,
            "bundlePath": Bundle.main.bundlePath,
            "tempPathViolation": isUnsafeTempPath(Bundle.main.bundlePath),
        ],
        to: opts.outPath
    )
    exit(0)
}

if Bundle.main.bundleIdentifier == nil {
    writeJSON(
        [
            "mode": opts.cmd,
            "error": "CallyardNotifier must be run from its assembled non-/tmp .app bundle so macOS usernoted validates its bundle identifier (ADR-0011)",
            "bundlePath": Bundle.main.bundlePath,
        ],
        to: opts.outPath
    )
    exit(2)
}

if isUnsafeTempPath(Bundle.main.bundlePath) {
    writeJSON(
        [
            "mode": opts.cmd,
            "error": "refusing to run CallyardNotifier.app from a temporary directory (ADR-0011)",
            "bundlePath": Bundle.main.bundlePath,
        ],
        to: opts.outPath
    )
    exit(2)
}

private let app = NSApplication.shared
app.setActivationPolicy(.accessory)
private let center = UNUserNotificationCenter.current()
private let effectiveAlertId = opts.alertId.isEmpty ? opts.notifId : opts.alertId
private let delegate = NotifierDelegate(
    expectedConfirmationId: opts.cmd == "confirm" ? opts.notifId : nil,
    expectedBindingSha256: opts.cmd == "confirm" && !opts.bindingSha256.isEmpty ? opts.bindingSha256 : nil,
    expectedAlertId: opts.cmd == "notify" ? effectiveAlertId : nil,
    isCallbackOnlyMode: opts.cmd == "callback",
    noExecCallback: opts.noExecCallback,
    outPath: opts.outPath
)
center.delegate = delegate

let approveAction = UNNotificationAction(
    identifier: approveActionId,
    title: "Approve",
    options: [.authenticationRequired]
)
let reviewAction = UNNotificationAction(
    identifier: reviewActionId,
    title: "Review",
    options: [.foreground]
)
let denyAction = UNNotificationAction(
    identifier: denyActionId,
    title: "Deny",
    options: [.destructive]
)
let confirmCategory = UNNotificationCategory(
    identifier: confirmCategoryId,
    actions: [approveAction, denyAction],
    intentIdentifiers: [],
    options: [.customDismissAction]
)
let confirmReviewOnlyCategory = UNNotificationCategory(
    identifier: confirmReviewOnlyCategoryId,
    actions: [reviewAction, denyAction],
    intentIdentifiers: [],
    options: [.customDismissAction]
)

let focusAction = UNNotificationAction(
    identifier: focusActionId,
    title: "Focus Session",
    options: [.foreground]
)
let copyResumeAction = UNNotificationAction(
    identifier: copyResumeActionId,
    title: "Copy Resume Command",
    options: []
)
let alertCategory = UNNotificationCategory(
    identifier: alertCategoryId,
    actions: [focusAction, copyResumeAction],
    intentIdentifiers: [],
    options: [.customDismissAction]
)
center.setNotificationCategories([confirmCategory, confirmReviewOnlyCategory, alertCategory])

switch opts.cmd {
case "callback":
    // LaunchServices / Notification Center relaunch mode (`H7`, `Add-M5`): wait for macOS to deliver
    // `userNotificationCenter(_:didReceive:withCompletionHandler:)` for a previously kept
    // `CALLYARD_ALERT` notification, invoke `runFocusCallback(...)`, and exit cleanly.
    let waitWindow = opts.waitClickSec > 0 ? opts.waitClickSec : 15.0
    DispatchQueue.main.asyncAfter(deadline: .now() + waitWindow) {
        if completionCoordinator.callbackInFlight || completionCoordinator.callbackCompleted {
            return
        }
        writeJSON(
            [
                "mode": "callback",
                "clicked": false,
                "timedOut": true,
            ],
            to: opts.outPath
        )
        completionCoordinator.scheduleExitIfReady(0)
    }

case "exec-focus-callback":
    // Direct non-shell invocation of the exact `runFocusCallback` path used by `didReceive`
    // so automated verification can prove `CallyardNotifier.app` invokes `callyard focus-alert`
    // with `is_notifier_callback` parent verification (`H7`).
    let cb = runFocusCallback(
        focusBin: opts.focusBin,
        alertId: effectiveAlertId,
        runtimeDir: opts.focusRuntimeDir.isEmpty ? nil : opts.focusRuntimeDir
    )
    writeJSON(
        [
            "mode": "exec-focus-callback",
            "alertId": effectiveAlertId,
            "focusCallback": cb,
        ],
        to: opts.outPath
    )
    let exitCode = (cb["exitCode"] as? Int) ?? 1
    let invoked = (cb["invoked"] as? Bool) ?? false
    exit(invoked && exitCode == 0 ? 0 : 1)

case "inspect", "qualify":
    center.getNotificationSettings { st in
        var res = settingsDict(st)
        res["mode"] = opts.cmd
        if opts.cmd == "qualify" {
            let soundSpec = opts.sound.isEmpty ? "default" : opts.sound
            let resolvedPath: Any = resolveSoundFilePath(soundSpec) ?? NSNull()
            res["audio"] = [
                "requestedSound": soundSpec,
                "resolvedSoundPath": resolvedPath,
            ] as [String: Any]
        }
        writeJSON(res, to: opts.outPath)
        exit(0)
    }

case "authorize":
    NSApp.activate(ignoringOtherApps: true)
    center.requestAuthorization(options: [.alert, .sound]) { granted, err in
        let errDesc = err?.localizedDescription ?? "none"
        UNUserNotificationCenter.current().getNotificationSettings { st in
            var res = settingsDict(st)
            res["mode"] = "authorize"
            res["requestGranted"] = granted
            res["requestError"] = errDesc
            writeJSON(res, to: opts.outPath)
            exit(0)
        }
    }

case "notify":
    let content = UNMutableNotificationContent()
    content.title = opts.title
    content.body = opts.body
    content.categoryIdentifier = alertCategoryId
    content.userInfo = [
        "alertId": effectiveAlertId,
        "focusBin": opts.focusBin,
        "focusRuntimeDir": opts.focusRuntimeDir,
        "resumeCmd": opts.resumeCmd,
    ]
    applyLevel(opts.level, to: content)
    let (soundStrategy, customTracker) = applySound(
        opts.sound,
        to: content,
        allowDirectAudio: opts.pairedAudioFallback
    )
    let fallbackTracker: SoundPlaybackTracker?
    if opts.pairedAudioFallback && soundStrategy != "silent" && soundStrategy != "nssound_custom_path" {
        let fbSpec = opts.fallbackSound.isEmpty ? opts.sound : opts.fallbackSound
        fallbackTracker = playDirectSound(fbSpec)
    } else {
        fallbackTracker = nil
    }

    let req = UNNotificationRequest(identifier: effectiveAlertId, content: content, trigger: nil)
    center.add(req) { addErr in
        let addErrDesc = addErr?.localizedDescription ?? "none"
        let hasAddErr = addErr != nil
        // Wait at least `sound.duration + 0.75s` (capped to 9.0s, safely under the daemon's 12s
        // subprocess timeout) whenever direct paired/custom `NSSound` playback started so macOS
        // reliably delivers `didFinishPlaying` without cutting off `Glass.aiff` (1.65s -> ~1.85s
        // callback), `Funk.aiff` (2.16s), or longer custom sounds (`Round 4 MEDIUM`)!
        let fallbackWait = (fallbackTracker?.started == true)
            ? min(9.0, max(2.4, (fallbackTracker?.duration ?? 0) + 0.75))
            : 0.0
        let customWait = (customTracker?.started == true)
            ? min(9.0, max(2.4, (customTracker?.duration ?? 0) + 0.75))
            : 0.0
        let audioWait = max(fallbackWait, customWait)
        let settleDelay = hasAddErr
            ? 0.05
            : max(opts.waitSec, audioWait > 0 ? audioWait : 0.25)
        let exitDelay = hasAddErr ? settleDelay : max(settleDelay, opts.waitClickSec)
        DispatchQueue.main.asyncAfter(deadline: .now() + exitDelay) {
            UNUserNotificationCenter.current().getDeliveredNotifications { delivered in
                let matched = delivered.filter { $0.request.identifier == effectiveAlertId }
                let matchedCount = matched.count
                let matchedLevels = matched.map { levelName($0.request.content.interruptionLevel) }
                UNUserNotificationCenter.current().getNotificationSettings { st in
                    var res = settingsDict(st)
                    res["mode"] = "notify"
                    res["requestedId"] = effectiveAlertId
                    res["requestedLevel"] = opts.level
                    res["requestedSound"] = opts.sound
                    res["addError"] = addErrDesc
                    res["matchedDeliveredCount"] = matchedCount
                    res["matchedDeliveredLevels"] = matchedLevels
                    res["clicked"] = false
                    res["keptDelivered"] = opts.keepDelivered
                    let resolvedFallback: Any = fallbackTracker?.resolvedPath ?? NSNull()
                    res["audio"] = [
                        "requestedSound": opts.sound,
                        "soundStrategy": soundStrategy,
                        "customSoundStarted": customTracker?.started ?? false,
                        "customSoundFinished": customTracker?.finished ?? false,
                        "pairedAudioFallbackRequested": opts.pairedAudioFallback,
                        "pairedFallbackStarted": fallbackTracker?.started ?? false,
                        "pairedFallbackFinished": fallbackTracker?.finished ?? false,
                        "pairedFallbackClean": fallbackTracker?.finishedCleanly ?? false,
                        "resolvedFallbackPath": resolvedFallback,
                    ] as [String: Any]
                    DispatchQueue.main.async {
                        if !completionCoordinator.submissionEmitted {
                            completionCoordinator.submissionEmitted = true
                            writeJSON(res, to: opts.outPath)
                        }
                        if !opts.keepDelivered && !hasAddErr {
                            UNUserNotificationCenter.current().removeDeliveredNotifications(withIdentifiers: [effectiveAlertId])
                        }
                        // Fail non-zero on `addError != nil` (`H5`), waiting for any in-flight
                        // click callback before exiting (`Add-M5`).
                        let status: Int32 = hasAddErr ? 1 : 0
                        completionCoordinator.scheduleExitIfReady(status)
                    }
                }
            }
        }
    }

case "withdraw":
    let targetId = opts.notifId
    center.removeDeliveredNotifications(withIdentifiers: [targetId])
    center.removePendingNotificationRequests(withIdentifiers: [targetId])
    writeJSON(
        [
            "mode": "withdraw",
            "id": targetId,
            "withdrawn": true,
        ],
        to: opts.outPath
    )
    DispatchQueue.main.asyncAfter(deadline: .now() + 0.08) {
        exit(0)
    }

case "confirm":
    let content = UNMutableNotificationContent()
    content.title = opts.title.isEmpty ? "Callyard Confirmation Required" : opts.title
    content.body = opts.body
    content.categoryIdentifier = opts.reviewOnly ? confirmReviewOnlyCategoryId : confirmCategoryId
    content.userInfo = [
        "confirmationId": opts.notifId,
        "actionKind": opts.actionKind,
        "bindingSha256": opts.bindingSha256,
    ]
    applyLevel("timeSensitive", to: content)
    let _ = applySound(opts.sound, to: content, allowDirectAudio: false)
    let req = UNNotificationRequest(identifier: opts.notifId, content: content, trigger: nil)
    center.add(req) { addErr in
        if let err = addErr {
            writeJSON(
                [
                    "mode": "confirm",
                    "confirmationId": opts.notifId,
                    "bindingSha256": opts.bindingSha256,
                    "decision": "error",
                    "error": err.localizedDescription,
                ],
                to: opts.outPath
            )
            exit(1)
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + max(1.0, opts.timeoutSec)) {
            UNUserNotificationCenter.current().removeDeliveredNotifications(withIdentifiers: [opts.notifId])
            writeJSON(
                [
                    "mode": "confirm",
                    "confirmationId": opts.notifId,
                    "bindingSha256": opts.bindingSha256,
                    "decision": "timeout",
                ],
                to: opts.outPath
            )
            exit(0)
        }
    }

default:
    writeJSON(["error": "unknown command: \(opts.cmd)"], to: opts.outPath)
    exit(2)
}

app.run()
