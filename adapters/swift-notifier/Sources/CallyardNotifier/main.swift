import AppKit
import Foundation
@preconcurrency import UserNotifications

private let confirmCategoryId = "CALLYARD_CONFIRM"
private let approveActionId = "CALLYARD_APPROVE"
private let denyActionId = "CALLYARD_DENY"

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

private func settingsDict(_ st: UNNotificationSettings) -> [String: Any] {
    [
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

private final class NotifierDelegate: NSObject, UNUserNotificationCenterDelegate, @unchecked Sendable {
    let expectedConfirmationId: String?
    let expectedBindingSha256: String?
    let outPath: String?
    private var resolved = false

    init(expectedConfirmationId: String? = nil, expectedBindingSha256: String? = nil, outPath: String? = nil) {
        self.expectedConfirmationId = expectedConfirmationId
        self.expectedBindingSha256 = expectedBindingSha256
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
        guard let targetId = expectedConfirmationId, !resolved else { return }
        let userInfo = response.notification.request.content.userInfo
        let reqId = (userInfo["confirmationId"] as? String) ?? response.notification.request.identifier
        guard reqId == targetId else { return }

        let binding = (userInfo["bindingSha256"] as? String) ?? ""
        let bindingMatches = (expectedBindingSha256 == nil) || (binding == expectedBindingSha256)

        let decision: String
        switch response.actionIdentifier {
        case approveActionId:
            decision = bindingMatches ? "approved" : "binding_mismatch"
        case denyActionId, UNNotificationDismissActionIdentifier:
            decision = "denied"
        default:
            decision = "dismissed"
        }

        resolved = true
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
    }
}

private struct CliOptions {
    var cmd: String = "inspect"
    var outPath: String?
    var notifId: String = "callyard-alert-1"
    var title: String = "Callyard"
    var body: String = ""
    var level: String = "active"
    var sound: String = "default"
    var actionKind: String = ""
    var bindingSha256: String = ""
    var waitSec: Double = 1.0
    var timeoutSec: Double = 60.0
    var keepDelivered: Bool = false
    var dryRun: Bool = false
}

private func parseArgs(_ args: [String]) -> CliOptions {
    var opts = CliOptions()
    var idx = 0
    if idx < args.count && !args[idx].hasPrefix("--") {
        opts.cmd = args[idx]
        idx += 1
    }
    while idx < args.count {
        let flag = args[idx]
        func nextVal() -> String {
            idx += 1
            return idx < args.count ? args[idx] : ""
        }
        switch flag {
        case "--out": opts.outPath = nextVal()
        case "--id": opts.notifId = nextVal()
        case "--title": opts.title = nextVal()
        case "--body": opts.body = nextVal()
        case "--level": opts.level = nextVal()
        case "--sound": opts.sound = nextVal()
        case "--action": opts.actionKind = nextVal()
        case "--binding": opts.bindingSha256 = nextVal()
        case "--wait-sec": opts.waitSec = Double(nextVal()) ?? 1.0
        case "--timeout-sec": opts.timeoutSec = Double(nextVal()) ?? 60.0
        case "--keep": opts.keepDelivered = true
        case "--dry-run": opts.dryRun = true
        default: break
        }
        idx += 1
    }
    return opts
}

// Retain active custom `NSSound` for the life of the short-lived CLI process so ARC does not
// immediately deallocate it mid-playback (`R3-L4`).
nonisolated(unsafe) private var activeCustomSound: NSSound?

private func applySound(_ soundSpec: String, to content: UNMutableNotificationContent) {
    let trimmed = soundSpec.trimmingCharacters(in: .whitespacesAndNewlines)
    if trimmed.isEmpty || trimmed.lowercased() == "none" {
        content.sound = nil
    } else if trimmed.lowercased() == "default" {
        content.sound = .default
    } else if trimmed.hasPrefix("/") {
        // Custom absolute sound file path (`R2-L7`): `UNNotificationSound(named:)` only resolves
        // bundle or `~/Library/Sounds` names (which honor macOS Focus policy). For arbitrary
        // absolute paths, play directly via a retained `NSSound` instance (`R3-L4`).
        content.sound = nil
        if FileManager.default.isReadableFile(atPath: trimmed),
           let custom = NSSound(contentsOfFile: trimmed, byReference: true) {
            activeCustomSound = custom
            custom.play()
        }
    } else {
        content.sound = UNNotificationSound(named: UNNotificationSoundName(trimmed))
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

private let opts = parseArgs(Array(CommandLine.arguments.dropFirst()))

if opts.cmd == "version" || opts.cmd == "--version" {
    writeJSON(
        [
            "name": "CallyardNotifier",
            "version": "0.1.0",
            "bundleIdentifier": Bundle.main.bundleIdentifier ?? "nil",
            "bundlePath": Bundle.main.bundlePath,
            "tempPathViolation": isUnsafeTempPath(Bundle.main.bundlePath),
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
            "title": opts.title,
            "body": opts.body,
            "level": opts.level,
            "sound": opts.sound,
            "actionKind": opts.actionKind,
            "bindingSha256": opts.bindingSha256,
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
private let delegate = NotifierDelegate(
    expectedConfirmationId: opts.cmd == "confirm" ? opts.notifId : nil,
    expectedBindingSha256: opts.cmd == "confirm" && !opts.bindingSha256.isEmpty ? opts.bindingSha256 : nil,
    outPath: opts.outPath
)
center.delegate = delegate

let approveAction = UNNotificationAction(
    identifier: approveActionId,
    title: "Approve",
    options: [.authenticationRequired]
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
center.setNotificationCategories([confirmCategory])

switch opts.cmd {
case "inspect":
    center.getNotificationSettings { st in
        var res = settingsDict(st)
        res["mode"] = "inspect"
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
    applyLevel(opts.level, to: content)
    applySound(opts.sound, to: content)
    let req = UNNotificationRequest(identifier: opts.notifId, content: content, trigger: nil)
    center.add(req) { addErr in
        let addErrDesc = addErr?.localizedDescription ?? "none"
        DispatchQueue.main.asyncAfter(deadline: .now() + opts.waitSec) {
            UNUserNotificationCenter.current().getDeliveredNotifications { delivered in
                let matched = delivered.filter { $0.request.identifier == opts.notifId }
                let matchedCount = matched.count
                let matchedLevels = matched.map { levelName($0.request.content.interruptionLevel) }
                UNUserNotificationCenter.current().getNotificationSettings { st in
                    var res = settingsDict(st)
                    res["mode"] = "notify"
                    res["requestedId"] = opts.notifId
                    res["requestedLevel"] = opts.level
                    res["requestedSound"] = opts.sound
                    res["addError"] = addErrDesc
                    res["matchedDeliveredCount"] = matchedCount
                    res["matchedDeliveredLevels"] = matchedLevels
                    writeJSON(res, to: opts.outPath)
                    if !opts.keepDelivered {
                        UNUserNotificationCenter.current().removeDeliveredNotifications(withIdentifiers: [opts.notifId])
                    }
                    DispatchQueue.main.asyncAfter(deadline: .now() + 0.15) { exit(0) }
                }
            }
        }
    }

case "confirm":
    let content = UNMutableNotificationContent()
    content.title = opts.title.isEmpty ? "Callyard Confirmation Required" : opts.title
    content.body = opts.body
    content.categoryIdentifier = confirmCategoryId
    content.userInfo = [
        "confirmationId": opts.notifId,
        "actionKind": opts.actionKind,
        "bindingSha256": opts.bindingSha256,
    ]
    applyLevel("timeSensitive", to: content)
    applySound(opts.sound, to: content)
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
