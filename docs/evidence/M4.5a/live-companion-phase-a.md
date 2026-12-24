# Milestone M4.5a Live Split Verification Evidence

- **Versions:** `callyard=callyard 0.1.0-dev; rustc=rustc 1.100.1 (20ddd0171 2026-11-25); tmux=tmux 3.8a; companion=0.1.0`
- **Provenance:** `callyard=3fd3eddf06d8..`, `companion_signed=05555d45ff1b..`, `probe=ca17755024b6..`

## Rendered Metal Verification Screenshots (`GPUI_KIT_DRIVER`, Debug Build Only)

- `docs/evidence/M4.5a/shot-narrow-obsidian.png` (360×680 Switchboard Obsidian Dark)
- `docs/evidence/M4.5a/shot-wide-vellum.png` (780×680 Drafting Vellum Light)
- `docs/evidence/M4.5a/shot-compact-amber.png` (310×640 Amber Constellation Compact Narrow)
- `docs/evidence/M4.5a/shot-untrusted-live.png` (380×640 Live Unenrolled Recovery Banner)

## Structured Telemetry

```json
{
  "case1_trace": {
    "cdhash": "6817697e8e91fe38310a4872aac8acc5b25852b8",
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
    "disconnected_streams_on_revoke": 1,
    "enrolled_cdhash": "6817697e8e91fe38310a4872aac8acc5b25852b8",
    "launchservices_ppid": 1,
    "launchservices_tty": "??",
    "leaked_agent_vars": [],
    "post_revoke_reject_count": 1,
    "unenrolled_reject_count": 1
  },
  "case3_trace": {
    "compact_button_count": 54,
    "composer_send_bounds": {
      "compact_310x640": {
        "height": 32.0,
        "width": 50.0,
        "x": 252.0,
        "y": 600.0
      },
      "narrow_360x680": {
        "height": 32.0,
        "width": 50.0,
        "x": 302.0,
        "y": 640.0
      },
      "untrusted_380x640": {
        "height": 32.0,
        "width": 50.0,
        "x": 322.0,
        "y": 600.0
      },
      "wide_780x680": {
        "height": 32.0,
        "width": 50.0,
        "x": 271.0,
        "y": 640.0
      }
    },
    "narrow_button_count": 56,
    "screenshot_sha256": {
      "shot-compact-amber.png": "be90a2858b912c0d3284a2c0778ff042c2533532db30e2799ece1038aa2ab49b",
      "shot-narrow-obsidian.png": "ffc92bb98ccf001f88429a4a32fa5cb1a7a4457e0b301a5c64f8fe9d0ee79ded",
      "shot-untrusted-live.png": "d6cb10becf76310c51a0320d9ec1e58785fcac6d8e4a32f9129f730bb35eaa15",
      "shot-wide-vellum.png": "f36fad29bc49cdb570a910b333e5a715094ddef655a832095f8ed65fd2625368"
    },
    "screenshots": [
      "docs/evidence/M4.5a/shot-narrow-obsidian.png",
      "docs/evidence/M4.5a/shot-wide-vellum.png",
      "docs/evidence/M4.5a/shot-compact-amber.png",
      "docs/evidence/M4.5a/shot-untrusted-live.png"
    ],
    "untrusted_labels": [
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
      "Send Operator Mail",
      "Copy join command"
    ],
    "wide_button_count": 63
  },
  "provenance": {
    "callyard_bin_sha256": "3fd3eddf06d8c93ef872308bf9a9250622de70c4e1d533dd17dcc7646fe0508c",
    "companion_driver_bin_sha256": "53f16f21e08627dc570ba6187b2687b78795af2473fceb874ff5fd17b44717e8",
    "companion_raw_release_sha256": "3970ce44327c10472c57cc88c1ac87073ab65efaebfe7ad5e8b0a003c1936d67",
    "companion_signed_installed_sha256": "05555d45ff1bf6cf7b91ace02401593d5a81042c4419eaa653cc7c3c233593b7",
    "companion_sources_sha256": "9c7963b63374c2804dfdee60b7a88753878e6a61f838f1c602f16ae6eddcf403",
    "probe_script_sha256": "ca17755024b64cbcd4d7ca1710ab70aa64af474cb9024953f00ecb8c30a97dd1"
  },
  "versions": "callyard=callyard 0.1.0-dev; rustc=rustc 1.100.1 (20ddd0171 2026-11-25); tmux=tmux 3.8a; companion=0.1.0"
}
```
