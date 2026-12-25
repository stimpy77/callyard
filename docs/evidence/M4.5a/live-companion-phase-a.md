# Milestone M4.5a Live Split Verification Evidence

- **Versions:** `callyard=callyard 0.1.0-dev; rustc=rustc 1.100.1 (20ddd0171 2026-11-25); tmux=tmux 3.8a; companion=0.1.0`
- **Provenance:** `callyard=93fc0ff1a5e9..`, `companion_signed=5bc2176d2b52..`, `probe=9fd3e11bf024..`

## Rendered Metal Verification Screenshots (`GPUI_KIT_DRIVER`, Debug Build Only)

- `docs/evidence/M4.5a/shot-narrow-obsidian.png` (360×680 Switchboard Obsidian Dark)
- `docs/evidence/M4.5a/shot-wide-vellum.png` (780×680 Drafting Vellum Light)
- `docs/evidence/M4.5a/shot-compact-amber.png` (310×640 Amber Constellation Compact Narrow)
- `docs/evidence/M4.5a/shot-untrusted-live.png` (380×640 Live Unenrolled Recovery Banner)

## Structured Telemetry

```json
{
  "case1_trace": {
    "cdhash": "6e91082021bc56f31156de8e830f69beff354774",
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
    "enrolled_cdhash": "6e91082021bc56f31156de8e830f69beff354774",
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
        "y": 617.0
      },
      "narrow_360x680": {
        "height": 18.5,
        "width": 36.0,
        "x": 318.0,
        "y": 657.0
      },
      "untrusted_380x640": {
        "height": 18.5,
        "width": 36.0,
        "x": 338.0,
        "y": 617.0
      },
      "wide_780x680": {
        "height": 18.5,
        "width": 36.0,
        "x": 293.0,
        "y": 657.0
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
      "shot-compact-amber.png": "25bcbcbc4176a36142437fbf4af1bbdf76474c5764ceffbaf7680f5815be8605",
      "shot-narrow-obsidian.png": "c96775de141401fa14e35233b3118f15f214e204d8ab2ec00862ed7bd028c578",
      "shot-untrusted-live.png": "27ab4111d8ef28c326ca439981bea1d9469db0a302cbc61570520949cfa47439",
      "shot-wide-vellum.png": "dd36dce94f13259bb2f2e450977bf2503d1007eec122780fd2c522017c915c18"
    },
    "screenshots": [
      "docs/evidence/M4.5a/shot-narrow-obsidian.png",
      "docs/evidence/M4.5a/shot-wide-vellum.png",
      "docs/evidence/M4.5a/shot-compact-amber.png",
      "docs/evidence/M4.5a/shot-untrusted-live.png"
    ],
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
    "callyard_bin_sha256": "93fc0ff1a5e9ac79d6d2bdc954b18ea6b541f0c7059514331a4e014fab276764",
    "companion_driver_bin_sha256": "a35a55c59c70afdd213cefae236542c66fc7c431f4969cabaa185af563291d20",
    "companion_raw_release_sha256": "a554425c1032bce392f12391fa665e6f6c4851806df9941d537eda2a29f19d10",
    "companion_signed_installed_sha256": "5bc2176d2b5228c11e3839098f494fd27faf3f4123d44b2dc510f959b277e0f7",
    "companion_sources_sha256": "caf2245b0b95eb2a9bfd6928d33190212de68f02e12f35c19f8a6d9d295297e6",
    "probe_script_sha256": "9fd3e11bf024e30bf4386c46878cbe65c1704f149ccd4ca1babaa5ba1a67e3ea"
  },
  "versions": "callyard=callyard 0.1.0-dev; rustc=rustc 1.100.1 (20ddd0171 2026-11-25); tmux=tmux 3.8a; companion=0.1.0"
}
```
