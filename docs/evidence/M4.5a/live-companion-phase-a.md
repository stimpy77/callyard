# Milestone M4.5a Live Split Verification Evidence

- **Versions:** `callyard=callyard 0.1.0-dev; rustc=rustc 1.100.1 (20ddd0171 2026-11-25); tmux=tmux 3.8a; companion=0.1.0`
- **Provenance:** `callyard=6b293e6d62ae..`, `companion_signed=02ea3c587190..`, `probe=b449277739d5..`

## Rendered Metal Verification Screenshots (`GPUI_KIT_DRIVER`, Debug Build Only)

- `docs/evidence/M4.5a/shot-narrow-obsidian.png` (360×680 Switchboard Obsidian Dark)
- `docs/evidence/M4.5a/shot-wide-vellum.png` (780×680 Drafting Vellum Light)
- `docs/evidence/M4.5a/shot-compact-amber.png` (310×640 Amber Constellation Compact Narrow)
- `docs/evidence/M4.5a/shot-untrusted-live.png` (380×640 Live Unenrolled Recovery Banner)

## Structured Telemetry

```json
{
  "case1_trace": {
    "cdhash": "e582a5969bf212dde3c87ef6ec90037f4727add9",
    "gui_hits_in_root_workspace": [],
    "release_artifact_features": {
      "callyard-companion": [
        "default"
      ],
      "gpui": [
        "default",
        "font-kit",
        "wayland",
        "windows-manifest",
        "x11"
      ],
      "gpui-base": [
        "gpui-pre"
      ],
      "gpui-component": [
        "gpui-pre"
      ],
      "gpui-kit": [
        "assets",
        "component",
        "gpui-pre"
      ]
    },
    "signing_id": "dev.callyard.companion"
  },
  "case2_trace": {
    "accessory_policy_observed": "accessory",
    "app_reopen_count": 1,
    "disconnected_streams_on_revoke": 1,
    "enrolled_cdhash": "e582a5969bf212dde3c87ef6ec90037f4727add9",
    "gpui_input_focus_attached_observed": true,
    "launchservices_ppid": 1,
    "launchservices_tty": "??",
    "leaked_agent_vars": [],
    "lifecycle_events": [
      "companion_lifecycle: event=sidebar_opened policy=accessory tray_alive=true gpui_input_focus_attached=true os_window_active=false",
      "companion_lifecycle: event=sliver_opened panel=class=GPUIPanel nonactivating=true level=3 policy=accessory tray_alive=true",
      "companion_lifecycle: event=sidebar_closed via=native_should_close policy=accessory tray_alive=true",
      "companion_lifecycle: event=app_reopen policy=accessory",
      "companion_lifecycle: event=sidebar_opened policy=accessory tray_alive=true gpui_input_focus_attached=true os_window_active=false"
    ],
    "lifecycle_sequence": [
      "sidebar_opened",
      "sliver_opened",
      "sidebar_closed:native_should_close",
      "app_reopen",
      "sidebar_opened"
    ],
    "os_key_focus_and_ime_proven_by_background_probe": false,
    "os_window_active_observed_under_open_g": false,
    "post_revoke_reject_count": 1,
    "sidebar_close_count": 1,
    "sidebar_open_count": 2,
    "sliver_panel_configured": "class=GPUIPanel nonactivating=true level=3",
    "tray_alive_after_close_and_reopen": true,
    "unenrolled_reject_count": 1
  },
  "case3_trace": {
    "compact_button_count": 55,
    "composer_send_bounds": {
      "compact_310x640": {
        "height": 18.5,
        "width": 36.0,
        "x": 268.0,
        "y": 618.0
      },
      "narrow_360x680": {
        "height": 18.5,
        "width": 36.0,
        "x": 318.0,
        "y": 658.0
      },
      "untrusted_380x640": {
        "height": 18.5,
        "width": 36.0,
        "x": 338.0,
        "y": 618.0
      },
      "wide_780x680": {
        "height": 18.5,
        "width": 36.0,
        "x": 293.0,
        "y": 658.0
      }
    },
    "disarm_transition": {
      "after_enabled": true,
      "before_disabled": true,
      "mid_200ms_still_disabled": true
    },
    "modal_disarm_transition": {
      "approve_after_enabled": true,
      "approve_before_disabled": true,
      "approve_mid_200ms_still_disabled": true,
      "deny_after_enabled": true,
      "deny_before_disabled": true,
      "deny_mid_200ms_still_disabled": true
    },
    "narrow_button_count": 54,
    "screenshot_sha256": {
      "shot-compact-amber.png": "02f926e25d83efadca27988af4477a98cf4ee1290c9afd4a76212e726f012d2d",
      "shot-narrow-obsidian.png": "92a983c1ef7e19383eb339c9934471f8c814c6511e939082d157610f0a9e97b1",
      "shot-untrusted-live.png": "a7518ffb1a32079f497f6b88f4ff899e978440588ffaa9524b0e4c132a1fb998",
      "shot-wide-vellum.png": "0f8d0362e970228c82a309f5e554e3fbbdd397bd2fe92dbc3ec990096a69961b"
    },
    "screenshots": [
      "docs/evidence/M4.5a/shot-narrow-obsidian.png",
      "docs/evidence/M4.5a/shot-wide-vellum.png",
      "docs/evidence/M4.5a/shot-compact-amber.png",
      "docs/evidence/M4.5a/shot-untrusted-live.png"
    ],
    "ui_font_picker": {
      "browser_filtered_and_picked": true,
      "browser_scrolled": true,
      "discovered_font_count": 281,
      "picked_font_family": "Menlo",
      "prefs_130_bounds_verified": true,
      "reset_cleared": true,
      "reset_label_observed": true,
      "restored_label_observed": true
    },
    "untrusted_labels": [
      "Companion Preferences",
      "Switch visual theme",
      "Open command palette",
      "Copy trust command",
      "Retry Connection",
      "Hide",
      "Fold",
      "Roster",
      "Stream",
      "@all",
      "+ Group",
      "Info",
      "Request",
      "Send Operator Mail"
    ],
    "wide_button_count": 61
  },
  "provenance": {
    "callyard_bin_sha256": "6b293e6d62aed532d15e0b1c3cfa4aae36a4273ee7b70a6b8c8dabd5906588a6",
    "companion_driver_bin_sha256": "829c2517f6e19a37ed268b0e2128655a138c85a61456141857c6f665ecf942c3",
    "companion_raw_release_sha256": "dde1325d84b1c383bb5260c336dfc77e027a513eb8a071d24496061fa6a62563",
    "companion_signed_installed_sha256": "02ea3c587190bcd8f9634a2ab045efd484901917472df82afe892c274988fb1f",
    "companion_sources_sha256": "4b9d5e05fc8573cfd005dc33081a0b9457197ddea5155c846f4b798fc7d62f30",
    "probe_script_sha256": "b449277739d5161b2b3e45a760e044144f6dd8919355f0d3308c24b47210b9c3"
  },
  "versions": "callyard=callyard 0.1.0-dev; rustc=rustc 1.100.1 (20ddd0171 2026-11-25); tmux=tmux 3.8a; companion=0.1.0"
}
```
