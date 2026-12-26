# Milestone M4.5b — Live macOS Magnetic Docking, Edge Sliver, Split-Divider & Layout Evidence

- **Timestamp (UTC):** `2026-12-26T07:36:12Z`
- **Version:** `callyard=0.1.0-dev`
- **Cases Passed:** `3/3`

## Machine-Verified Trace

```json
{
  "milestone": "M4.5b",
  "versions": "callyard=0.1.0-dev",
  "timestamp_utc": "2026-12-26T07:36:12Z",
  "operator_home_config_untouched": true,
  "provenance": {
    "callyard_bin_sha256": "95c5cb3fe40a79f432fc9c47a387ae4ea1dbc75548b804d8fef1e04d94ecaa34",
    "companion_raw_release_sha256": "153ec6df6c704953cd770d7c617c21b7e78698e41d7711e208c2ca422cf7b96d",
    "companion_signed_installed_sha256": "57da6b481137e9ce99fa60e97b86720553000a8b4c7b4aaff556c80636862c30",
    "companion_driver_bin_sha256": "c3cde7a00617146e0478746e9d5a8a94ff3c74e534e80f3e30c76ff1419b44b3",
    "companion_sources_sha256": "a5349d01e97e992842ebc8787ed8a03cb8a2aaf8e3891cabdc3fd375229f7de6",
    "probe_script_sha256": "433ef040720e422ee0d7f460c7283f92a01ffff21aa14547b961148e55392c95"
  },
  "case1_trace": {
    "gui_hits_in_root_workspace": [],
    "signing_id": "dev.callyard.companion",
    "cdhash": "6fd413c0c77aa63df38d533a9b6c83bf55761aa5",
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
    "launchservices_ppid": 1,
    "release_dock_init": {
      "trust": "trusted",
      "displays": 1,
      "attachable_windows": 15,
      "hotkey_registered": 1,
      "hotkey_label": "\u2303\u2325Space"
    },
    "release_live_ax_restore": {
      "crash_recovery_source": "seeded_managed_dock_record",
      "target_original_frame": {
        "x": 100.0,
        "y": 90.0,
        "width": 980.0,
        "height": 561.0
      },
      "before_frame": {
        "x": 460.0,
        "y": 90.0,
        "width": 620.0,
        "height": 561.0
      },
      "after_frame": {
        "x": 100.0,
        "y": 90.0,
        "width": 980.0,
        "height": 561.0
      },
      "managed_dock_cleared": true
    },
    "sliver_nonactivating_panel_verified": true,
    "sidebar_accessory_verified": true,
    "accessibility_denied_fallback_verified": true,
    "denied_fallback_mode": "simulated_force_floating_dock"
  },
  "case2_trace": {
    "simulated_dock_states": [
      "stale_grant",
      "docked_left"
    ],
    "verified_visible_controls": {
      "id:btn-open-ax-settings": true,
      "id:btn-recheck-ax": true,
      "id:btn-save-layout": true,
      "id:btn-hk-ctrl+opt+space": true,
      "id:btn-restore-recovery": true,
      "id:btn-dismiss-recovery": true,
      "id:btn-collapse-sliver": true,
      "id:btn-dock-menu": true
    },
    "screenshots": [
      {
        "name": "shot-m45b-dock-modal-stale-grant.png",
        "path": "docs/evidence/M4.5b/shot-m45b-dock-modal-stale-grant.png",
        "bytes": 276618,
        "sha256": "9b8897b3c3425b546e97d6a2a43ad160a9280c83f36b10d0ef00854e6d82154c"
      },
      {
        "name": "shot-m45b-docked-rail-divider.png",
        "path": "docs/evidence/M4.5b/shot-m45b-docked-rail-divider.png",
        "bytes": 150236,
        "sha256": "90860cfb1908bdc5427c0d5d67d6a0856eeaa106c05256dab7088768110ac296"
      }
    ],
    "screenshot_sha256": {
      "shot-m45b-dock-modal-stale-grant.png": "9b8897b3c3425b546e97d6a2a43ad160a9280c83f36b10d0ef00854e6d82154c",
      "shot-m45b-docked-rail-divider.png": "90860cfb1908bdc5427c0d5d67d6a0856eeaa106c05256dab7088768110ac296"
    }
  },
  "case3_trace": {
    "hosts_verified": {
      "terminal": {
        "disposable_window_id": 9547,
        "before_attach_frame": {
          "x": 40.0,
          "y": 80.0,
          "width": 1076.0,
          "height": 618.0
        },
        "while_docked_frame": {
          "x": 460.0,
          "y": 80.0,
          "width": 660.0,
          "height": 618.0
        },
        "after_detach_frame": {
          "x": 40.0,
          "y": 80.0,
          "width": 1076.0,
          "height": 618.0
        },
        "shrink_px": 416.0,
        "restore_delta_px": 0.0,
        "managed_dock_present_while_docked": true,
        "managed_dock_cleared_after_detach": true,
        "attached_and_detached_ok": true
      },
      "cmux2": {
        "disposable_window_id": 9548,
        "before_attach_frame": {
          "x": 60.0,
          "y": 90.0,
          "width": 1060.0,
          "height": 620.0
        },
        "while_docked_frame": {
          "x": 340.0,
          "y": 90.0,
          "width": 780.0,
          "height": 620.0
        },
        "after_detach_frame": {
          "x": 60.0,
          "y": 90.0,
          "width": 1060.0,
          "height": 620.0
        },
        "shrink_px": 280.0,
        "restore_delta_px": 0.0,
        "managed_dock_present_while_docked": true,
        "managed_dock_cleared_after_detach": true,
        "attached_and_detached_ok": true
      },
      "rex": {
        "disposable_window_id": 9550,
        "before_attach_frame": {
          "x": 60.0,
          "y": 100.0,
          "width": 1060.0,
          "height": 600.0
        },
        "while_docked_frame": {
          "x": 340.0,
          "y": 100.0,
          "width": 780.0,
          "height": 600.0
        },
        "after_detach_frame": {
          "x": 60.0,
          "y": 100.0,
          "width": 1060.0,
          "height": 600.0
        },
        "shrink_px": 280.0,
        "restore_delta_px": 0.0,
        "managed_dock_present_while_docked": true,
        "managed_dock_cleared_after_detach": true,
        "attached_and_detached_ok": true
      }
    },
    "term_display_id": 1,
    "split_divider_initial_width": 460.0,
    "split_divider_persisted_width": 340.0,
    "split_divider_before_drag_host_frame": {
      "x": 460.0,
      "y": 80.0,
      "width": 660.0,
      "height": 618.0
    },
    "split_divider_after_drag_host_frame": {
      "x": 340.0,
      "y": 80.0,
      "width": 780.0,
      "height": 618.0
    },
    "sliver_panel_nonactivating_verified": true,
    "sliver_frontmost_pid_after": 16112,
    "sliver_expected_frontmost_pid": 16112,
    "sliver_companion_driver_pid": 62469,
    "sliver_before_collapse_host_frame": {
      "x": 40.0,
      "y": 80.0,
      "width": 1076.0,
      "height": 618.0
    },
    "sliver_while_docked_host_frame": {
      "x": 340.0,
      "y": 80.0,
      "width": 772.0,
      "height": 618.0
    },
    "sliver_after_collapse_host_frame": {
      "x": 40.0,
      "y": 80.0,
      "width": 1076.0,
      "height": 618.0
    },
    "sliver_reexpanded_host_frame": {
      "x": 340.0,
      "y": 80.0,
      "width": 772.0,
      "height": 618.0
    },
    "sliver_window_closed_after_click": true,
    "sliver_click_reexpand_verified": true,
    "host_restore_width_delta_px": 0.0,
    "vorssaint_layout_title_hint": "CALLYARD-M45B-DISP-62075",
    "vorssaint_layout_before": {
      "x": 460.0,
      "y": 250.0,
      "width": 580.0,
      "height": 371.0
    },
    "vorssaint_layout_after": {
      "x": 144.0,
      "y": 146.0,
      "width": 1012.0,
      "height": 656.0
    },
    "operator_preexisting_terminal_windows_untouched": true,
    "operator_preexisting_terminal_frames_before": [
      {
        "slot": 0,
        "frame": {
          "x": 610.0,
          "y": 215.0,
          "width": 980.0,
          "height": 618.0
        }
      },
      {
        "slot": 1,
        "frame": {
          "x": 0.0,
          "y": 0.0,
          "width": 1800.0,
          "height": 39.0
        }
      },
      {
        "slot": 2,
        "frame": {
          "x": 0.0,
          "y": 0.0,
          "width": 1800.0,
          "height": 39.0
        }
      },
      {
        "slot": 3,
        "frame": {
          "x": 0.0,
          "y": 0.0,
          "width": 1800.0,
          "height": 39.0
        }
      },
      {
        "slot": 4,
        "frame": {
          "x": 0.0,
          "y": 0.0,
          "width": 1800.0,
          "height": 39.0
        }
      },
      {
        "slot": 5,
        "frame": {
          "x": 0.0,
          "y": 669.0,
          "width": 500.0,
          "height": 500.0
        }
      }
    ],
    "operator_preexisting_terminal_frames_after": [
      {
        "slot": 0,
        "frame": {
          "x": 610.0,
          "y": 215.0,
          "width": 980.0,
          "height": 618.0
        }
      },
      {
        "slot": 1,
        "frame": {
          "x": 0.0,
          "y": 0.0,
          "width": 1800.0,
          "height": 39.0
        }
      },
      {
        "slot": 2,
        "frame": {
          "x": 0.0,
          "y": 0.0,
          "width": 1800.0,
          "height": 39.0
        }
      },
      {
        "slot": 3,
        "frame": {
          "x": 0.0,
          "y": 0.0,
          "width": 1800.0,
          "height": 39.0
        }
      },
      {
        "slot": 4,
        "frame": {
          "x": 0.0,
          "y": 0.0,
          "width": 1800.0,
          "height": 39.0
        }
      },
      {
        "slot": 5,
        "frame": {
          "x": 0.0,
          "y": 669.0,
          "width": 500.0,
          "height": 500.0
        }
      }
    ],
    "crash_recovery_frames": {
      "crash_recovery_source": "seeded_managed_dock_record",
      "saved_frame": {
        "x": 70.0,
        "y": 90.0,
        "width": 916.0,
        "height": 580.0
      },
      "shrunk_frame": {
        "x": 380.0,
        "y": 80.0,
        "width": 724.0,
        "height": 561.0
      },
      "auto_recovered_frame": {
        "x": 70.0,
        "y": 90.0,
        "width": 916.0,
        "height": 580.0
      },
      "manual_frame": {
        "x": 260.0,
        "y": 140.0,
        "width": 660.0,
        "height": 485.0
      },
      "after_manual_guard_frame": {
        "x": 260.0,
        "y": 140.0,
        "width": 660.0,
        "height": 485.0
      }
    },
    "crash_recovery_auto_restored": true,
    "crash_recovery_manual_preserved": true,
    "deep_focus_hint": {
      "outcome": "unsupported_with_hint",
      "focus_result_source": "live_daemon_replayed_via_driver_hook",
      "bundle_id": "com.apple.Terminal",
      "root_pid_matched": true,
      "resolved_gui_pid_matched_terminal": true,
      "companion_raise_event_verified": true,
      "companion_raise_os_outcome": "activated_app_only",
      "frontmost_before_raise_pid": 7238,
      "expected_focus_away_pid": 7238,
      "frontmost_after_raise_pid": 16112,
      "expected_raise_pid": 16112,
      "os_window_raise_frontmost_matched": true,
      "attachment_gen": 1,
      "stale_outcome": "stale_member_identity",
      "stale_os_window_hint_key_present": true,
      "stale_os_window_hint": null
    }
  }
}
```
