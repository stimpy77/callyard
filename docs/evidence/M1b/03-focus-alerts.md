# M1b-03 Evidence: macOS Focus, `timeSensitive`, Ad-Hoc Signing & `Sosumi` Audio

- **Generated (UTC):** `2026-12-21T20:15:59Z`
- **Script:** `probes/m1b/03-focus-alerts.py`
- **Probe Script SHA-256:** `9891dbb98d9df886a024ee79530e6c69507a551861145baa9e60c9883e49dda6`
- **Common Lib SHA-256:** `6a07ebdc131ba534cbc22d814d73e098a7f6a0c87863feb240811d8eb89824f9`
- **Qualification Run ID:** `m1b03-1797883760-88f265f9`
- **Helper Binary SHA-256:** `1ace18acdc4eb77922eb59f8981ce9419fc888953cca6e0d10eaf2741ea1fe2f`
- **Host OS / Toolchain:** `macOS 27.3 (26C62)`, Swift `6.4.4`, `cmux 2.0.0 (edc33293b4f8fae5f737580335ed9d7dc7d54364; ghostty 75b1fa096ece582a98cc4e8b2dbc32beb3d8281b)`
- **Environment Protection:** Disposable `CallyardNotifierProbe.app` built under `<repo>/target/m1b-03-notifier/` (never modifying `/Applications`, `~/Applications`, or system Focus settings); delivered notifications removed immediately after capture; zero personal signing-identity names stored.

## Verdict Summary

| Case ID | Harness | Route | Scenario | Status |
|---|---|---|---|---|
| `m1b-03-macos-codesign-status` | `macos-focus` | `adhoc-codesign` | `codesign-status` | `pass` |
| `m1b-03-macos-entitlements-plist` | `macos-focus` | `swift-un-app-bundle` | `entitlements-plist` | `pass` |
| `m1b-03-macos-notification-permission` | `macos-focus` | `swift-un-app-bundle` | `notification-permission` | `pass` |
| `m1b-03-macos-focus-allowed` | `macos-focus` | `swift-un-app-bundle` | `focus-allowed` | `pass` |
| `m1b-03-macos-focus-denied` | `macos-focus` | `swift-un-app-bundle` | `focus-denied` | `known_limitation_signed_off` |
| `m1b-03-macos-sosumi-audio` | `macos-focus` | `sosumi-aiff-and-paired-audio` | `sosumi-audio` | `pass` |

## Separated Five-Axis Observations (`Codex #9`)

1. **Code signing status:** Parsed count/flags from `security find-identity -v -p codesigning` (no personal identity strings retained) and verified ad-hoc signature via `codesign --verify --deep --strict`.
2. **Entitlements & `Info.plist` + Controlled Literal `/tmp` Location A/B:** Ad-hoc bundle WITH restricted `com.apple.developer.usernotifications.time-sensitive` exited `SIGKILL (-9)` with captured kernel AMFI/ASP `Unsatisfied Entitlements` / `load code signature error 4` logs; relocating the **exact same `.app` bundle** (identical `bundle_id` & `binary_sha256`) from literal `/tmp` to non-`/tmp` (`<repo>/target`) flipped `usernoted` provisional auth from rejected to granted.
3. **Notification permission state:** Recorded user-authorized `UNNotificationSettings` (`authorizationStatus=authorized`, `alertSetting=enabled`, `soundSetting=enabled`, `timeSensitiveSetting=notSupported`) and `usernoted` `.timeSensitive` → `.active` downgrade.
4. **Focus mode behavior (Allowed Apps membership vs. denied on same `run_id` & matching `activeModeUUID`):** Captured `usernoted` `BehaviorResolution` + `Delivering` + `NotificationCenter` logs across Focus OFF, Focus ON denied (`interruptionSuppression: delay delivery`, `Not playing sound ... isMuted: true`, paired live `NSSound` fallback played to completion), and Focus ON Allowed Apps (`shouldPresent: true`, `interruptionSuppression: none`, `resolutionReason: mode configuration for application`, `hasSound: true`, zero sound-suppression log, `is_muted=null` [no mute log emitted], plus post-delivery operator audible confirmation bound to the exact `request_id`). Note: `timeSensitiveSetting` remained `notSupported` throughout; this qualifies `$0/yr` Focus Allowed Apps membership rather than OS-entitled `.timeSensitive`.
5. **Distinct `Sosumi` audio & paired fallback:** Verified live `NSSound` playback (`playRequested=true`, `nsSoundPlayStarted=true`, `nsSoundDidFinishPlaying=true`) + `afplay` + read-only `cmux notify --help` audit confirming `cmux` lacks sound/urgency flags.

## Redacted Raw Probe Telemetry

```json
{
  "static": {
    "run_id": "m1b03-1797883760-88f265f9",
    "probe_script_sha256": "9891dbb98d9df886a024ee79530e6c69507a551861145baa9e60c9883e49dda6",
    "common_lib_sha256": "6a07ebdc131ba534cbc22d814d73e098a7f6a0c87863feb240811d8eb89824f9",
    "macos_version": "macOS 27.3 (26C62)",
    "macos_build": "26C62",
    "swift_version": "6.4.4",
    "cmux_version": "cmux 2.0.0 (edc33293b4f8fae5f737580335ed9d7dc7d54364; ghostty 75b1fa096ece582a98cc4e8b2dbc32beb3d8281b)",
    "codesigning_identities": {
      "security_rc": 0,
      "valid_identities_count": 0,
      "has_developer_id_application": false,
      "has_apple_development": false
    },
    "main_app": {
      "app_path": "<repo>/target/m1b-03-notifier/CallyardNotifierProbe.app",
      "bin_path": "<repo>/target/m1b-03-notifier/CallyardNotifierProbe.app/Contents/MacOS/CallyardNotifierProbe",
      "binary_sha256": "1ace18acdc4eb77922eb59f8981ce9419fc888953cca6e0d10eaf2741ea1fe2f",
      "bundle_id": "dev.callyard.notifier.probe",
      "info_plist": {
        "CFBundleExecutable": "CallyardNotifierProbe",
        "CFBundleIdentifier": "dev.callyard.notifier.probe",
        "CFBundleName": "CallyardNotifierProbe",
        "CFBundlePackageType": "APPL",
        "CFBundleShortVersionString": "0.1.0",
        "CFBundleVersion": "1",
        "LSUIElement": true,
        "NSUserNotificationAlertStyle": "alert"
      },
      "with_restricted_ts_entitlement": false,
      "codesign_rc": 0,
      "codesign_verify_rc": 0,
      "codesign_details": [
        "Identifier=dev.callyard.notifier.probe",
        "CodeDirectory v=20400 size=436 flags=0x2(adhoc) hashes=7+3 location=embedded",
        "Signature=adhoc",
        "TeamIdentifier=not set"
      ],
      "adhoc_signature": true,
      "embedded_entitlements_bytes": 0,
      "has_time_sensitive_entitlement": false
    },
    "restricted_entitlement_adhoc_test": {
      "codesign_rc": 0,
      "codesign_verify_rc": 0,
      "has_time_sensitive_entitlement": true,
      "direct_launch_rc": -9,
      "exit_signal_sigkill": true,
      "amfi_diagnostic_observed": true,
      "amfi_diagnostic_sample": [
        "Unsatisfied Entitlements:",
        "2026-12-21 13:09:22.854 Df kernel[0:9ba8b3] proc 73614: load code signature error 4 for file \"CyProbeRestrictedEnt\"",
        "2026-12-21 13:09:22.854 Df kernel[0:9ba8b4] (AppleSystemPolicy) ASP: Security policy would not allow process: 73614, <tmp>/cy3-ent-ra19ozrc/CyProbeRestrictedEnt.app/Contents/MacOS/CyProbeRestrictedEnt"
      ],
      "codesign_details": [
        "Identifier=dev.callyard.notifier.probe.restricted",
        "CodeDirectory v=20400 size=575 flags=0x2(adhoc) hashes=7+7 location=embedded",
        "Signature=adhoc",
        "TeamIdentifier=not set"
      ]
    },
    "same_bundle_location_ab": {
      "bundle_id": "dev.callyard.notifier.probe.locab",
      "tmp_dir_class": "/tmp",
      "tmp_dir_resolved": "/private/tmp/cy3-locab-5ftz0esj",
      "nontmp_dir_class": "<repo>/target",
      "tmp_binary_sha256": "1e830bafa33041c01a6910d3c641ca7dadf8d0640874b68c87b3cb4052132125",
      "nontmp_binary_sha256": "1e830bafa33041c01a6910d3c641ca7dadf8d0640874b68c87b3cb4052132125",
      "binary_sha256_identical": true,
      "tmp_request_granted": false,
      "tmp_request_error": "Notifications are not allowed for this application",
      "tmp_authorization_status": "notDetermined",
      "nontmp_request_granted": true,
      "nontmp_request_error": "none",
      "nontmp_authorization_status": "provisional"
    },
    "cmux_notify_help": "USAGE\n  cmux notify [--title <text>] [--subtitle <text>] [--body <text>]\n    [--surface <term_id>|current] [--workspace <ws_id>|current]\n    [--reply] [--desktop true|false]\n  cmux notify --clear [--surface <term_id>|current] [--workspace <ws_id>|current]\n\nThe flags of the macOS `cmux notify`. The notification belongs to the caller's\nterminal unless --surface names another terminal or --workspace names a\nworkspace (--workspace current asks for a session-level row). --clear\n--workspace <ws_id> clears that workspace's notifications and those of its\nterminals; --workspace current clears the whole session. --title defaults to \"Notification\". --reply asks for a\nbanner with a Reply field when the notification belongs to a terminal: its\ntext is typed into that terminal, then Return. --desktop false posts no\nbanner. --window and --id-format are accepted and ignored.",
    "cmux_notify_has_sound_or_urgency": false,
    "sosumi_audio": {
      "path": "/System/Library/Sounds/Sosumi.aiff",
      "exists": true,
      "size_bytes": 443352,
      "ns_sound_play_check": {
        "durationSec": 1.5392291666666666,
        "mode": "audio-check",
        "nsSoundDidFinishPlaying": true,
        "nsSoundFinishFlag": true,
        "nsSoundLoaded": true,
        "nsSoundPlayStarted": true,
        "pathExists": true,
        "playRequested": true
      },
      "afplay_rc": 0,
      "afplay_elapsed_sec": 2.386,
      "afplay_volume_tested": 0.05
    },
    "main_app_inspect": {
      "alertSetting": "enabled",
      "alertStyle": "banner",
      "authorizationStatus": "authorized",
      "badgeSetting": "notSupported",
      "bundleIdentifier": "dev.callyard.notifier.probe",
      "bundlePath": "<repo>/target/m1b-03-notifier/CallyardNotifierProbe.app",
      "criticalAlertSetting": "notSupported",
      "lockScreenSetting": "enabled",
      "mode": "inspect",
      "notificationCenterSetting": "enabled",
      "soundSetting": "enabled",
      "timeSensitiveSetting": "notSupported"
    },
    "captured_utc": "2026-12-21T20:09:29Z"
  },
  "focus_off": {
    "run_id": "m1b03-1797883760-88f265f9",
    "probe_script_sha256": "9891dbb98d9df886a024ee79530e6c69507a551861145baa9e60c9883e49dda6",
    "common_lib_sha256": "6a07ebdc131ba534cbc22d814d73e098a7f6a0c87863feb240811d8eb89824f9",
    "macos_build": "26C62",
    "bundle_id": "dev.callyard.notifier.probe",
    "binary_sha256": "1ace18acdc4eb77922eb59f8981ce9419fc888953cca6e0d10eaf2741ea1fe2f",
    "tag": "focus-off",
    "request_id": "cy-m1b03-focus-off-1797883805",
    "open_rc": 0,
    "post_result": {
      "addError": "none",
      "alertSetting": "enabled",
      "alertStyle": "banner",
      "authorizationStatus": "authorized",
      "badgeSetting": "notSupported",
      "bundleIdentifier": "dev.callyard.notifier.probe",
      "bundlePath": "<repo>/target/m1b-03-notifier/CallyardNotifierProbe.app",
      "criticalAlertSetting": "notSupported",
      "deliveredCount": 1,
      "lockScreenSetting": "enabled",
      "matchedDeliveredCount": 1,
      "matchedDeliveredLevels": [
        "active"
      ],
      "mode": "post",
      "notificationCenterSetting": "enabled",
      "requestedId": "cy-m1b03-focus-off-1797883805",
      "requestedLevel": "timeSensitive",
      "requestedSound": "Sosumi.aiff",
      "soundSetting": "enabled",
      "timeSensitiveSetting": "notSupported"
    },
    "daemon_logs": {
      "request_id_matched": true,
      "reduced_from_time_sensitive": true,
      "reduced_reason": "missing authorization",
      "interruption_suppression": "none",
      "resolution_reason": "disabled",
      "active_mode_uuid": "(null)",
      "resolved_urgency": "Default",
      "should_present": true,
      "effective_style": "banner",
      "has_sound": true,
      "is_muted": null,
      "sound_suppressed_observed": false,
      "matched_log_lines": [
        "2026-12-21 13:10:06.046 Df usernoted[945:9badbe] [com.apple.unc:application] Reducing interruption level from .timeSensitive for notification from dev.callyard.notifier.probe - missing authorization",
        "2026-12-21 13:10:06.168 Df usernoted[945:9badbf] [com.apple.donotdisturb:BehaviorResolution] [com.apple.usernotifications.pipeline:8F20CD73-6AA0-45C0-9D44-155A7D65F18F] Resolved event behavior=<DNDClientEventBehavior: 0x75a734e100; interruptionSuppression: none; intelligentBehavior: unused; resolutionReason: disabled; activeModeUUID: (null); eventDetails: <DNDClientEventDetails: 0x75a6cb8a80; identifier: 'cy-m1b03-focus-off-1797883805'; bundleIdentifier: dev.callyard.notifier.probe; platform: unknown; type: Default; urgency: Default; sender: (null); threadIdentifier: 0; filterCritera: (null); notifyAnyway: 0; behavior: Default; forwardingBehavior: (null); title: (null); subtitle: (null); body: (null); shouldAdjustEventBehaviorForMirroring: 0>>, details=<DNDMutableClientEventDetails: 0x75a6cbae80; identifier: 'cy-m1b03-focus-off-1797883805'; bundleIdentifier: dev.callyard.notifier.probe; platform: unknown; type: Default; urgency: Default; sender: (null); threadIdentifier: 0; filterCritera: (null); notifyAnyway: 0; behavior: Default; forwardingBehavior: (null); title: (null); subtitle: (null); body: (null); shouldAd",
        "2026-12-21 13:10:06.271 Df usernoted[945:9bb0c1] [com.apple.unc:application] Delivering <NotificationRecord app:\"dev.callyard.notifier.probe\" ident:\"4A3C-4741\" req:\"cy-m1b03-focus-off-1797883805\" uuid:\"E523D1ED\" source:\"9660D6A3\" alertStyle:\"banner\" dismissAfterDefaultAction:true> to [ .alert .lockScreen .notificationCenter ]: askBeforePresenting: false, effectiveStyle: banner, hasSound: true, shouldPresent: true"
      ]
    },
    "paired_fallback_nssound": null,
    "operator_audible_confirmed": null,
    "captured_utc": "2026-12-21T20:10:09Z"
  },
  "focus_denied": {
    "run_id": "m1b03-1797883760-88f265f9",
    "probe_script_sha256": "9891dbb98d9df886a024ee79530e6c69507a551861145baa9e60c9883e49dda6",
    "common_lib_sha256": "6a07ebdc131ba534cbc22d814d73e098a7f6a0c87863feb240811d8eb89824f9",
    "macos_build": "26C62",
    "bundle_id": "dev.callyard.notifier.probe",
    "binary_sha256": "1ace18acdc4eb77922eb59f8981ce9419fc888953cca6e0d10eaf2741ea1fe2f",
    "tag": "focus-denied",
    "request_id": "cy-m1b03-focus-denied-1797883854",
    "open_rc": 0,
    "post_result": {
      "addError": "none",
      "alertSetting": "enabled",
      "alertStyle": "banner",
      "authorizationStatus": "authorized",
      "badgeSetting": "notSupported",
      "bundleIdentifier": "dev.callyard.notifier.probe",
      "bundlePath": "<repo>/target/m1b-03-notifier/CallyardNotifierProbe.app",
      "criticalAlertSetting": "notSupported",
      "deliveredCount": 1,
      "lockScreenSetting": "enabled",
      "matchedDeliveredCount": 1,
      "matchedDeliveredLevels": [
        "active"
      ],
      "mode": "post",
      "notificationCenterSetting": "enabled",
      "requestedId": "cy-m1b03-focus-denied-1797883854",
      "requestedLevel": "timeSensitive",
      "requestedSound": "Sosumi.aiff",
      "soundSetting": "enabled",
      "timeSensitiveSetting": "notSupported"
    },
    "daemon_logs": {
      "request_id_matched": true,
      "reduced_from_time_sensitive": true,
      "reduced_reason": "missing authorization",
      "interruption_suppression": "delay delivery",
      "resolution_reason": "mode configuration type",
      "active_mode_uuid": "E56F886F-9806-4D33-B740-0AFE6ECC48D8",
      "resolved_urgency": "Default",
      "should_present": true,
      "effective_style": "banner",
      "has_sound": true,
      "is_muted": true,
      "sound_suppressed_observed": true,
      "matched_log_lines": [
        "2026-12-21 13:10:54.619 Df usernoted[945:9bbe14] [com.apple.unc:application] Reducing interruption level from .timeSensitive for notification from dev.callyard.notifier.probe - missing authorization",
        "2026-12-21 13:10:54.754 Df usernoted[945:9bbe14] [com.apple.donotdisturb:BehaviorResolution] [com.apple.usernotifications.pipeline:4565B727-4B2D-4B2A-9A76-EB5EB372F72C] Resolved event behavior=<DNDClientEventBehavior: 0x75a734d040; interruptionSuppression: delay delivery; intelligentBehavior: unused; resolutionReason: mode configuration type; activeModeUUID: E56F886F-9806-4D33-B740-0AFE6ECC48D8; eventDetails: <DNDClientEventDetails: 0x75a65fdb80; identifier: 'cy-m1b03-focus-denied-1797883854'; bundleIdentifier: dev.callyard.notifier.probe; platform: unknown; type: Default; urgency: Default; sender: (null); threadIdentifier: 0; filterCritera: (null); notifyAnyway: 0; behavior: Default; forwardingBehavior: (null); title: (null); subtitle: (null); body: (null); shouldAdjustEventBehaviorForMirroring: 0>>, details=<DNDMutableClientEventDetails: 0x75a65fff00; identifier: 'cy-m1b03-focus-denied-1797883854'; bundleIdentifier: dev.callyard.notifier.probe; platform: unknown; type: Default; urgency: Default; sender: (null); threadIdentifier: 0; filterCritera: (null); notifyAnyway: 0; behavior: Default; forwardingBehavior: (n",
        "2026-12-21 13:10:54.862 Df usernoted[945:9badbf] [com.apple.unc:application] Delivering <NotificationRecord app:\"dev.callyard.notifier.probe\" ident:\"91F8-47FE\" req:\"cy-m1b03-focus-denied-1797883854\" uuid:\"92BF09AD\" source:\"9660D6A3\" alertStyle:\"banner\" dismissAfterDefaultAction:true> to [ .alert .lockScreen .notificationCenter ]: askBeforePresenting: false, effectiveStyle: banner, hasSound: true, shouldPresent: true",
        "2026-12-21 13:10:54.863 Df NotificationCenter[1070:23b4] [com.apple.unc:dnd] Not playing sound for <NotificationRecord app:\"dev.callyard.notifier.probe\" ident:\"91F8-47FE\" req:\"cy-m1b03-focus-denied-1797883854\" uuid:\"92BF09AD\" source:\"9660D6A3\" alertStyle:\"banner\" dismissAfterDefaultAction:true>: consoleConnected: true, isMuted: true, hasSound: true, darkWake: false"
      ]
    },
    "paired_fallback_nssound": {
      "open_rc": 0,
      "durationSec": 1.5392291666666666,
      "mode": "audio-check",
      "nsSoundDidFinishPlaying": true,
      "nsSoundFinishFlag": true,
      "nsSoundLoaded": true,
      "nsSoundPlayStarted": true,
      "pathExists": true,
      "playRequested": true
    },
    "operator_audible_confirmed": null,
    "captured_utc": "2026-12-21T20:11:00Z"
  },
  "focus_allowed": {
    "run_id": "m1b03-1797883760-88f265f9",
    "probe_script_sha256": "9891dbb98d9df886a024ee79530e6c69507a551861145baa9e60c9883e49dda6",
    "common_lib_sha256": "6a07ebdc131ba534cbc22d814d73e098a7f6a0c87863feb240811d8eb89824f9",
    "macos_build": "26C62",
    "bundle_id": "dev.callyard.notifier.probe",
    "binary_sha256": "1ace18acdc4eb77922eb59f8981ce9419fc888953cca6e0d10eaf2741ea1fe2f",
    "tag": "focus-allowed",
    "request_id": "cy-m1b03-focus-allowed-1797884135",
    "open_rc": 0,
    "post_result": {
      "addError": "none",
      "alertSetting": "enabled",
      "alertStyle": "banner",
      "authorizationStatus": "authorized",
      "badgeSetting": "notSupported",
      "bundleIdentifier": "dev.callyard.notifier.probe",
      "bundlePath": "<repo>/target/m1b-03-notifier/CallyardNotifierProbe.app",
      "criticalAlertSetting": "notSupported",
      "deliveredCount": 1,
      "lockScreenSetting": "enabled",
      "matchedDeliveredCount": 1,
      "matchedDeliveredLevels": [
        "active"
      ],
      "mode": "post",
      "notificationCenterSetting": "enabled",
      "requestedId": "cy-m1b03-focus-allowed-1797884135",
      "requestedLevel": "timeSensitive",
      "requestedSound": "Sosumi.aiff",
      "soundSetting": "enabled",
      "timeSensitiveSetting": "notSupported"
    },
    "daemon_logs": {
      "request_id_matched": true,
      "reduced_from_time_sensitive": true,
      "reduced_reason": "missing authorization",
      "interruption_suppression": "none",
      "resolution_reason": "mode configuration for application",
      "active_mode_uuid": "E56F886F-9806-4D33-B740-0AFE6ECC48D8",
      "resolved_urgency": "Default",
      "should_present": true,
      "effective_style": "banner",
      "has_sound": true,
      "is_muted": null,
      "sound_suppressed_observed": false,
      "matched_log_lines": [
        "2026-12-21 13:15:35.666 Df usernoted[945:9bdd8b] [com.apple.unc:application] Reducing interruption level from .timeSensitive for notification from dev.callyard.notifier.probe - missing authorization",
        "2026-12-21 13:15:35.799 Df usernoted[945:9bdd26] [com.apple.donotdisturb:BehaviorResolution] [com.apple.usernotifications.pipeline:18FC96C4-7C3C-417E-98E5-928ED263C21A] Resolved event behavior=<DNDClientEventBehavior: 0x75a734e240; interruptionSuppression: none; intelligentBehavior: unused; resolutionReason: mode configuration for application; activeModeUUID: E56F886F-9806-4D33-B740-0AFE6ECC48D8; eventDetails: <DNDClientEventDetails: 0x75a65ffd00; identifier: 'cy-m1b03-focus-allowed-1797884135'; bundleIdentifier: dev.callyard.notifier.probe; platform: unknown; type: Default; urgency: Default; sender: (null); threadIdentifier: 0; filterCritera: (null); notifyAnyway: 0; behavior: Default; forwardingBehavior: (null); title: (null); subtitle: (null); body: (null); shouldAdjustEventBehaviorForMirroring: 0>>, details=<DNDMutableClientEventDetails: 0x75a65fe900; identifier: 'cy-m1b03-focus-allowed-1797884135'; bundleIdentifier: dev.callyard.notifier.probe; platform: unknown; type: Default; urgency: Default; sender: (null); threadIdentifier: 0; filterCritera: (null); notifyAnyway: 0; behavior: Default; forwardingBehavior:",
        "2026-12-21 13:15:35.908 Df usernoted[945:9bdd26] [com.apple.unc:application] Delivering <NotificationRecord app:\"dev.callyard.notifier.probe\" ident:\"F439-1ED9\" req:\"cy-m1b03-focus-allowed-1797884135\" uuid:\"FD06E31C\" source:\"9660D6A3\" alertStyle:\"banner\" dismissAfterDefaultAction:true> to [ .alert .lockScreen .notificationCenter ]: askBeforePresenting: false, effectiveStyle: banner, hasSound: true, shouldPresent: true"
      ]
    },
    "paired_fallback_nssound": null,
    "operator_audible_confirmed": null,
    "captured_utc": "2026-12-21T20:15:39Z"
  },
  "operator_audible_confirmation": {
    "confirmed": true,
    "run_id": "m1b03-1797883760-88f265f9",
    "request_id": "cy-m1b03-focus-allowed-1797884135",
    "confirmed_utc": "2026-12-21T20:15:59Z"
  }
}
```
