# Milestone M4 — Live Alerts, Swift Notifier, `callyard watch`, DND & Open Requests (`owed`)

- **Generated (UTC):** 2026-12-23T00:22:40Z
- **Callyard Binary SHA-256:** `167d9d349b4aff0fe22222e51b9c60acbfa4d897832754d659a40ca8ee6d1709`
- **Notifier Binary SHA-256:** `5d55b3dabcfdde23e8573f4e348e2f9855f45c9a4de2d54f68aa31df82d2aca7`
- **Probe Script SHA-256:** `814f8bed48d4e579e3aa33ee870230e9400d9b280d0728f64e971089dd0ff46e`
- **Operator Real Config Files Untouched:** `True`

## Verdict Summary

| Case ID | Status | Key Observations |
|---|---|---|
| `m4-live-swift-notifier-and-focus-policy` | `pass` | `{"adhoc_codesign_verified": true, "callyard_bin_sha256": "167d9d349b4aff0fe22222e51b9c60acbfa4d897832754d659a40ca8ee6d1709", "configurable_sound_non_sosumi_verified": true, "entitlement_zero_restricted_bytes": true, "focus_off_delivered": true, "focus_on_allowed_delivered": true, "focus_on_denied_banner_suppressed": true, "focus_on_denied_paired_audio_verified": true, "focus_on_denied_policy_verified": true, "notifier_bin_sha256": "5d55b3dabcfdde23e8573f4e348e2f9855f45c9a4de2d54f68aa31df82d2aca7", "probe_script_sha256": "814f8bed48d4e579e3aa33ee870230e9400d9b280d0728f64e971089dd0ff46e", "separated_qualification_fields": true}` |
| `m4-live-alerts-routing-controls-and-stale-click-safety` | `pass` | `{"callyard_bin_sha256": "167d9d349b4aff0fe22222e51b9c60acbfa4d897832754d659a40ca8ee6d1709", "cmux2_normal_alert_bypassed_pause_and_dnd": true, "configurable_sound_set_non_sosumi": true, "live_click_to_focus_verified": true, "mute_suppressed_and_restored": true, "notifier_bin_sha256": "5d55b3dabcfdde23e8573f4e348e2f9855f45c9a4de2d54f68aa31df82d2aca7", "notifier_callback_exec_verified": true, "offline_click_refused_with_resume_cmd": true, "per_conversation_10s_coalescing_verified": true, "probe_script_sha256": "814f8bed48d4e579e3aa33ee870230e9400d9b280d0728f64e971089dd0ff46e", "quiet_hours_silenced_urgent": true, "reused_same_surface_click_refused_zero_wrong_focus": true, "urgent_acl_oob_confirmed_in_standard": true}` |
| `m4-live-dnd-four-way-and-owed-single-reminder` | `pass` | `{"callyard_bin_sha256": "167d9d349b4aff0fe22222e51b9c60acbfa4d897832754d659a40ca8ee6d1709", "dnd_off_released_held_mail": true, "drop_held_dnd_preserved_count": 1, "drop_held_dropped_count": 1, "drop_include_dnd_dnd_preserved_count": 0, "drop_include_dnd_dropped_count": 3, "notifier_bin_sha256": "5d55b3dabcfdde23e8573f4e348e2f9855f45c9a4de2d54f68aa31df82d2aca7", "owed_reminder_delivered_to_recipient": true, "owed_reminder_rows_count": 1, "owed_single_reminder_fired_once_for_accepted_only": true, "paused_only_released_while_dnd_remained_held": true, "probe_script_sha256": "814f8bed48d4e579e3aa33ee870230e9400d9b280d0728f64e971089dd0ff46e", "resume_drop_held_and_include_dnd_verified": true, "resume_preserved_dnd_held_mail": true}` |
| `m4-live-watch-cmux2-dock-plain-tty-and-peer-acl` | `pass` | `{"callyard_bin_sha256": "167d9d349b4aff0fe22222e51b9c60acbfa4d897832754d659a40ca8ee6d1709", "cmux2_dock_cols": 44, "cmux2_narrow_dock_watch_rendered_yolo_and_state": true, "joined_peer_watch_denied": true, "live_event_updated_watch_frame": true, "narrow_stacked_layout_rendered": true, "notifier_bin_sha256": "5d55b3dabcfdde23e8573f4e348e2f9855f45c9a4de2d54f68aa31df82d2aca7", "plain_wide_terminal_watch_rendered": true, "probe_script_sha256": "814f8bed48d4e579e3aa33ee870230e9400d9b280d0728f64e971089dd0ff46e"}` |

## Redacted Live Telemetry (`automated_trace` + `focus_manual`)

```json
{
  "automated_trace": {
    "alpha_alert_row": {
      "alert_id": "alrt-01a2a0137b7977c8a473685b2e63ebc9",
      "coalesced_count": 1,
      "route_taken": "host:cmux2",
      "sender_name": "alpha",
      "suppressed_reason": null,
      "target_host_kind": "cmux2",
      "urgency": "normal"
    },
    "case3": {
      "dnd_off_released_count": 1,
      "drop_held": {
        "dnd_preserved_count": 1,
        "dropped_count": 1,
        "expired_count": 0,
        "released_count": 0
      },
      "drop_include_dnd": {
        "dnd_preserved_count": 0,
        "dropped_count": 3,
        "expired_count": 0,
        "released_count": 0
      },
      "reminder_delivered_accepted": true,
      "reminder_rows": 1,
      "t2_short_id": "w8q"
    },
    "claude_config_guard": {
      "claude_json_verified_clean": true,
      "exact_diff_keys": [
        "projects[<tmp>/cy-m4-live-p4i_txcm/workspace]"
      ],
      "exact_snapshot_restored": false,
      "external_edit_detected": false,
      "orig_existed": true,
      "restored_mode": "surgical_concurrent_preserved",
      "settings_json_unchanged": true,
      "settings_sha256_prefix": "a2bea42cf589"
    },
    "focus_alert_results": {
      "live_host_kind": "cmux2",
      "live_outcome": "focused",
      "notifier_callback_exec_ok": true,
      "notifier_callback_outcome": "stale_surface_reused",
      "offline_outcome": "session_offline",
      "reused_outcome": "stale_surface_reused"
    },
    "peer_watch_denied_ok": true,
    "watch_dock_cmux_reported_cols": 44,
    "watch_dock_cols": 44,
    "watch_dock_live_updated": true,
    "watch_dock_pty_measured_cols": 44,
    "watch_dock_resize_rc": 0,
    "watch_dock_screen": "[GUARDRAILS: YOLO]\nCALLYARD [PAUSED] [MUTED] m:5 owed:2 seq:57\n\n\u250cMembers (5)\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2510\n\u2502@alpha (offline) [URG]                    \u2502\n\u2502@beta (idle)                              \u2502\n\u2502@carol (idle) [DND]                       \u2502\n\u2502@reuse_new (idle)                         \u2502\n\u2502@reuse_old (offline)                      \u2502\n\u2502                                          \u2502\n\u2514\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2518\n\u250cOwed(2) / Alerts(5)\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2510\n\u2502OWED #w8q reuse_new->beta                 \u2502\n\u2502OWED #w8q reuse_new->carol                \u2502\n\u2502ALRT @reuse_old: old surface alert        \u2502\n\u2502URG @operator: quiet hours urgent         \u2502\n\u2502ALRT @operator: muted check               \u2502\n\u2514\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2518\n\u250cEvents (#57)\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2510\n\u2502#57 alerts_mute_changed                   \u2502\n\u2502#56 yard_paused                           \u2502\n\u2502#55 attachment_state_changed              \u2502\n\u2502#54 yard_resumed                          \u2502\n\u2502#53 message_sent: reuse_new               \u2502\n\u2502#52 attachment_state_changed              \u2502\n\u2502#51 attachment_state_changed              \u2502\n\u2514\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2518\nq:quit r:sync j/k:scroll\n",
    "watch_dock_screen_after_mute_off": "[GUARDRAILS: YOLO]\nCALLYARD [PAUSED] m:5 owed:2 seq:58\n\n\u250cMembers (5)\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2510\n\u2502@alpha (offline) [URG]                    \u2502\n\u2502@beta (idle)                              \u2502\n\u2502@carol (idle) [DND]                       \u2502\n\u2502@reuse_new (idle)                         \u2502\n\u2502@reuse_old (offline)                      \u2502\n\u2502                                          \u2502\n\u2514\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2518\n\u250cOwed(2) / Alerts(5)\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2510\n\u2502OWED #w8q reuse_new->beta                 \u2502\n\u2502OWED #w8q reuse_new->carol                \u2502\n\u2502ALRT @reuse_old: old surface alert        \u2502\n\u2502URG @operator: quiet hours urgent         \u2502\n\u2502ALRT @operator: muted check               \u2502\n\u2514\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2518\n\u250cEvents (#58)\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2510\n\u2502#58 alerts_mute_changed                   \u2502\n\u2502#57 alerts_mute_changed                   \u2502\n\u2502#56 yard_paused                           \u2502\n\u2502#55 attachment_state_changed              \u2502\n\u2502#54 yard_resumed                          \u2502\n\u2502#53 message_sent: reuse_new               \u2502\n\u2502#52 attachment_state_changed              \u2502\n\u2514\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2518\nq:quit r:sync j/k:scroll\n",
    "watch_plain_screen": "[GUARDRAILS: YOLO] \u2014 local roots may self-manage (process-only --dangerously-skip-guardrails)\nCALLYARD WATCH [PAUSED] m:5 owed:2 seq:58\n\u250cMembers (5)\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2510\u250cAlerts (5)\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2510\n\u2502@alpha [claude|offline] [URG] alpha live session  \u2502\u2502@reuse_old: old surface alert                 \u2502\n\u2502@beta [claude|idle] beta live session             \u2502\u2502URG @operator: quiet hours urgent             \u2502\n\u2502@carol [claude|idle] [DND] carol live session     \u2502\u2502@operator: muted check                        \u2502\n\u2502@reuse_new [claude|idle] new owner on same surface\u2502\u2502@operator (x2): op normal 2                   \u2502\n\u2502@reuse_old [claude|offline] old owner             \u2502\u2502@alpha: live cmux2 alert bypassing pause and..\u2502\n\u2502                                                  \u2502\u2502                                              \u2502\n\u2502                                                  \u2502\u2502                                              \u2502\n\u2502                                                  \u2502\u2514\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2518\n\u2502                                                  \u2502\u250cEvents (#58)\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2510\n\u2502                                                  \u2502\u2502#58 alerts_mute_changed                       \u2502\n\u2502                                                  \u2502\u2502#57 alerts_mute_changed                       \u2502\n\u2514\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2518\u2502#56 yard_paused                               \u2502\n\u250cOwed Requests (2)\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2510\u2502#55 attachment_state_changed                  \u2502\n\u2502#w8q @reuse_new->@beta (Accepted) [reminded]: M4 l\u2502\u2502#54 yard_resumed                              \u2502\n\u2502#w8q @reuse_new->@carol (Accepted): M4 live Type-2\u2502\u2502#53 message_sent: reuse_new                   \u2502\n\u2502                                                  \u2502\u2502#52 attachment_state_changed                  \u2502\n\u2502                                                  \u2502\u2502#51 attachment_state_changed                  \u2502\n\u2502                                                  \u2502\u2502#50 yard_paused                               \u2502\n\u2502                                                  \u2502\u2502#49 yard_resumed                              \u2502\n\u2502                                                  \u2502\u2502#48 message_sent: reuse_new                   \u2502\n\u2502                                                  \u2502\u2502#47 attachment_state_changed                  \u2502\n\u2514\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2518\u2514\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2518\nq / Esc: quit  |  r: refresh snapshot  |  j/k or Up/Down: scroll events"
  },
  "case1_automated": {
    "all_passed": true,
    "authorization_status": "notDetermined",
    "codesign_adhoc_present": true,
    "codesign_entitlements_rc": 0,
    "codesign_summary": "Executable=<home>/.local/share/callyard/CallyardNotifier.app/Contents/MacOS/CallyardNotifier\nIdentifier=dev.callyard.notifier\nFormat=app bundle with Mach-O thin (arm64)\nCodeDirectory v=20400 size=590 flags=0x2(adhoc) hashes=12+3 location=embedded\nSignature=adhoc\nInfo.plist entries=10\nTeamIdentifier=not set\nSealed Resources version=2 rules=13 files=0\nInternal requirements count=0 size=12\nTotal ",
    "configurable_sound_non_sosumi_verified": true,
    "dry_run_rich_alert": {
      "actionKind": "",
      "alertId": "alrt-qual-1",
      "bindingSha256": "",
      "body": "configurable sound qualification",
      "bundlePath": "<home>/.local/share/callyard/CallyardNotifier.app",
      "dryRun": true,
      "fallbackSound": "",
      "focusBin": "<repo>/target/debug/callyard",
      "focusRuntimeDir": "/tmp/cy-qual-rt",
      "id": "callyard-alert-1",
      "level": "timeSensitive",
      "mode": "notify",
      "pairedAudioFallback": true,
      "resumeCmd": "claude --resume s-qual-1",
      "sound": "Glass.aiff",
      "tempPathViolation": false,
      "title": "Callyard URGENT @backend"
    },
    "entitlement_zero_restricted_bytes": true,
    "notifier_bin_sha256": "5d55b3dabcfdde23e8573f4e348e2f9855f45c9a4de2d54f68aa31df82d2aca7",
    "qualify_glass": {
      "alertSetting": "notSupported",
      "alertStyle": "banner",
      "audio": {
        "requestedSound": "Glass.aiff",
        "resolvedSoundPath": "/System/Library/Sounds/Glass.aiff"
      },
      "authorizationStatus": "notDetermined",
      "badgeSetting": "notSupported",
      "bundleIdentifier": "dev.callyard.notifier",
      "bundlePath": "<home>/.local/share/callyard/CallyardNotifier.app",
      "criticalAlertSetting": "notSupported",
      "lockScreenSetting": "enabled",
      "mode": "qualify",
      "notificationCenterSetting": "enabled",
      "qualification": {
        "entitlement": {
          "criticalAlertSetting": "notSupported",
          "timeSensitiveSetting": "notSupported"
        },
        "permission": {
          "alertSetting": "notSupported",
          "alertStyle": "banner",
          "authorizationStatus": "notDetermined",
          "lockScreenSetting": "enabled",
          "notificationCenterSetting": "enabled",
          "soundSetting": "notSupported"
        },
        "signing": {
          "bundleIdentifier": "dev.callyard.notifier",
          "bundlePath": "<home>/.local/share/callyard/CallyardNotifier.app",
          "tempPathViolation": false
        }
      },
      "soundSetting": "notSupported",
      "timeSensitiveSetting": "notSupported"
    },
    "separated_qualification_fields": true,
    "signing_ok": true
  },
  "claude_config_guard": {
    "claude_json_verified_clean": true,
    "exact_diff_keys": [
      "projects[<tmp>/cy-m4-live-p4i_txcm/workspace]"
    ],
    "exact_snapshot_restored": false,
    "external_edit_detected": false,
    "orig_existed": true,
    "restored_mode": "surgical_concurrent_preserved",
    "settings_json_unchanged": true,
    "settings_sha256_prefix": "a2bea42cf589"
  },
  "claude_config_guard_restored": true,
  "focus_manual": {
    "confirmed_at": "2026-12-23T00:22:40Z",
    "focus_off_delivered": true,
    "focus_off_raw": {
      "addError": "none",
      "audio": {
        "pairedAudioFallbackRequested": false,
        "pairedFallbackClean": false,
        "pairedFallbackStarted": false,
        "requestedSound": "Glass.aiff",
        "soundStrategy": "un_named"
      },
      "authorizationStatus": "authorized",
      "mode": "notify",
      "requestedId": "m4-focus-focus-off-1797984899",
      "requestedLevel": "timeSensitive",
      "requestedSound": "Glass.aiff"
    },
    "focus_on_allowed_delivered": true,
    "focus_on_allowed_raw": {
      "addError": "none",
      "audio": {
        "pairedAudioFallbackRequested": false,
        "pairedFallbackClean": false,
        "pairedFallbackStarted": false,
        "requestedSound": "Glass.aiff",
        "soundStrategy": "un_named"
      },
      "authorizationStatus": "authorized",
      "mode": "notify",
      "requestedId": "m4-focus-focus-on-allowed-1797985155",
      "requestedLevel": "timeSensitive",
      "requestedSound": "Glass.aiff"
    },
    "focus_on_denied_banner_suppressed": true,
    "focus_on_denied_paired_audio_verified": true,
    "focus_on_denied_policy_verified": true,
    "focus_on_denied_raw": {
      "addError": "none",
      "audio": {
        "pairedAudioFallbackRequested": true,
        "pairedFallbackClean": true,
        "pairedFallbackStarted": true,
        "requestedSound": "Glass.aiff",
        "soundStrategy": "un_named"
      },
      "authorizationStatus": "authorized",
      "mode": "notify",
      "requestedId": "m4-focus-focus-on-denied-1797985233",
      "requestedLevel": "timeSensitive",
      "requestedSound": "Glass.aiff"
    }
  },
  "operator_config_hashes": {
    "<home>/.claude/settings.json": "a2bea42cf589d0bf883b7989531ae4991b31264bdeba34f1d2769e1feef1715a",
    "<home>/.codex/config.toml": "bcc2f469bc0700f31a24a2e25558be776d7e2d45abeec67dbee70e32b6d2f424",
    "<home>/.codex/hooks.json": "c19bb47f36947a3125de4f156a97b887acb3e94813197b2dc37f78307f8f1eed"
  },
  "operator_configs_untouched": true,
  "provenance": {
    "callyard_bin_sha256": "167d9d349b4aff0fe22222e51b9c60acbfa4d897832754d659a40ca8ee6d1709",
    "notifier_bin_sha256": "5d55b3dabcfdde23e8573f4e348e2f9855f45c9a4de2d54f68aa31df82d2aca7",
    "probe_script_sha256": "814f8bed48d4e579e3aa33ee870230e9400d9b280d0728f64e971089dd0ff46e",
    "recorded_at": "2026-12-23T00:14:48Z"
  },
  "versions": {
    "callyard": "callyard 0.1.0-dev",
    "claude": "2.1.356 (Claude Code)",
    "cmux": "cmux 2.0.0 (edc33293b4f8fae5f737580335ed9d7dc7d54364; ghostty 75b1fa096ece582a98cc4e8b2dbc32beb3d8281b)",
    "codex": "codex-cli 0.179.0",
    "swift_notifier": "0.2.0",
    "tmux": "tmux 3.8a"
  }
}
```
