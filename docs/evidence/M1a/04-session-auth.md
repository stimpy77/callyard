# M1a-04 Evidence — Joint Transport & Speaking-Session Caller↔Attachment Auth

- **Timestamp (UTC):** `2026-12-20T23:04:52Z`
- **Probe Script:** `probes/m1a/04-session-auth.py`
- **Claude Code Version:** `2.1.353`
- **Codex CLI Version:** `0.179.0`

## Summary Matrix

| Case ID | Harness | Route | Sandbox Mode | Permission Mode | Status |
|---|---|---|---|---|---|
| `m1a-04-claude-joint-auth` | `claude` | `uds` | `sandbox-enabled` | `allowedTools-Bash` | `pass` |
| `m1a-04-codex-ww-joint-auth` | `codex` | `pretool-hook-uds` | `workspace-write` | `never` | `pass` |
| `m1a-04-codex-dfa-joint-auth` | `codex` | `pretool-hook-uds` | `danger-full-access` | `never` | `pass` |

## Client-Side Broker Endpoint Verification Suite (Requirement 6)

```json
{
  "valid_0700_socket": {
    "passed": true,
    "detail": "accepted valid 0700 dir + owned socket"
  },
  "symlinked_socket_refused": {
    "passed": true,
    "detail": "ERR_BROKER_ENDPOINT_SYMLINK: socket path is symlink"
  },
  "symlinked_dir_refused": {
    "passed": true,
    "detail": "ERR_BROKER_ENDPOINT_DIR_SYMLINK: parent dir is symlink"
  },
  "mode_0755_dir_refused": {
    "passed": true,
    "detail": "ERR_BROKER_ENDPOINT_BAD_MODE: parent dir mode 0o755 != 0o700"
  },
  "all_passed": true
}
```

## Adversarial Broker Security Verification Suite

```json
{
  "1_unauthenticated_operator_rejected": {
    "passed": true,
    "errors": [
      "ERR_UNAUTHORIZED_OPERATOR",
      "ERR_UNAUTHORIZED_OPERATOR",
      "ERR_UNAUTHORIZED_OPERATOR",
      "ERR_UNAUTHORIZED_OPERATOR",
      "ERR_NOT_OPERATOR_TERMINAL",
      "ERR_NOT_OPERATOR_TERMINAL"
    ]
  },
  "2_unverified_caller_pid_register_rejected": {
    "passed": true,
    "errors": [
      "ERR_UNVERIFIED_CALLER_PID",
      "ERR_UNVERIFIED_CALLER_PID",
      "ERR_UNVERIFIED_CALLER_PID"
    ]
  },
  "3_root_pid_cross_session_hijack_rejected": {
    "passed": true,
    "error": "ERR_ROOT_PID_BOUND_TO_OTHER_SESSION"
  },
  "4_unrelated_pid_send_from_hook_rejected": {
    "passed": true,
    "errors": [
      "ERR_PEER_PID_MISMATCH",
      "ERR_PEER_PID_MISMATCH"
    ]
  },
  "5_missing_attachment_id_rejected": {
    "passed": true,
    "errors": [
      "ERR_MISSING_ATTACHMENT_ID",
      "ERR_MISSING_ATTACHMENT_ID"
    ]
  },
  "6_replayed_tool_use_id_rejected": {
    "passed": true,
    "errors": [
      "ERR_REPLAYED_TOOL_USE_ID",
      "ERR_REPLAYED_TOOL_USE_ID"
    ]
  },
  "7_unrelated_pid_send_with_nonce_rejected": {
    "passed": true,
    "errors": [
      "ERR_PEER_PID_MISMATCH",
      "ERR_PEER_PID_MISMATCH"
    ]
  },
  "8_replayed_nonce_same_pid_rejected": {
    "passed": true,
    "error": "ERR_INVALID_OR_REPLAYED_NONCE"
  },
  "9_tampered_body_command_hash_rejected": {
    "passed": true,
    "error": "ERR_COMMAND_HASH_MISMATCH"
  },
  "10_expired_nonce_rejected": {
    "passed": true,
    "error": "ERR_NONCE_EXPIRED"
  },
  "11_stale_attachment_and_superseded_pid_claude_uds": {
    "passed": true,
    "rotated": true,
    "stale_errors": [
      "ERR_STALE_ATTACHMENT",
      "ERR_STALE_ATTACHMENT",
      "ERR_STALE_ATTACHMENT"
    ],
    "new_root_send_ok": true
  },
  "12_stale_attachment_and_superseded_pid_codex_hook": {
    "passed": true,
    "rotated": true,
    "stale_errors": [
      "ERR_STALE_ATTACHMENT",
      "ERR_STALE_ATTACHMENT"
    ],
    "new_root_send_ok": true
  },
  "13_invalid_peer_cred_rejected": {
    "passed": true,
    "errors": [
      "ERR_INVALID_PEER_CRED",
      "ERR_INVALID_PEER_CRED",
      "ERR_INVALID_PEER_CRED"
    ]
  },
  "14_unauthorized_session_takeover_rejected": {
    "passed": true,
    "takeover_errors": [
      "ERR_SESSION_TAKEOVER_UNAUTHORIZED",
      "ERR_SESSION_TAKEOVER_UNAUTHORIZED"
    ],
    "send_errors": [
      "ERR_PEER_PID_MISMATCH",
      "ERR_PEER_PID_MISMATCH",
      "ERR_PEER_PID_MISMATCH",
      "ERR_PEER_PID_MISMATCH"
    ]
  },
  "15_impostor_substring_comm_rejected": {
    "passed": true,
    "errors": [
      "ERR_UNVERIFIED_CALLER_PID",
      "ERR_UNVERIFIED_CALLER_PID"
    ],
    "live_mode_rejected": true,
    "path_strictness": {
      "relative_claude_rejected": true,
      "foreign_abs_claude_rejected": true,
      "relative_codex_rejected": true,
      "bare_without_pid_rejected": true
    }
  },
  "16_pending_reconnect_hijack_rejected": {
    "passed": true,
    "non_operator_uds_reconnect_error": "ERR_NOT_OPERATOR_TERMINAL",
    "approval_code_rejected_errors": [
      "ERR_UNAUTHORIZED_OPERATOR",
      "ERR_UNAUTHORIZED_OPERATOR",
      "ERR_UNAUTHORIZED_OPERATOR",
      "ERR_UNAUTHORIZED_OPERATOR"
    ],
    "duplicate_reconnect_error": "ERR_RECONNECT_ALREADY_PENDING",
    "missing_pid_errors": [
      "ERR_MISSING_EXPECTED_RECONNECT_PID",
      "ERR_MISSING_EXPECTED_RECONNECT_PID"
    ],
    "hijack_errors": [
      "ERR_HARNESS_MISMATCH",
      "ERR_RECONNECT_PID_MISMATCH"
    ],
    "slot_intact_after_hijacks": true,
    "expected_pid_claim_and_send_ok": true
  },
  "all_passed": true
}
```

## Claude Live-Profile Protection Diff (`~/.claude.json` & `~/.claude/settings.json`)

```json
{
  "backup_taken": true,
  "backup_mode_0600": true,
  "purge_rc": 0,
  "purge_ok": true,
  "purge_stderr": "shell-snapshots/ are not project-scoped and will not be touched\nbackups/ may still contain this project entry in old .claude.json snapshots (<HOME>/.claude/backups); at most 5 are kept and they rotate out automatically",
  "added_probe_projects_before_cleanup": [],
  "non_probe_projects_added": [],
  "non_probe_projects_removed": [],
  "bypass_changed_before_cleanup": false,
  "cleanup_applied": false,
  "remaining_probe_keys_after_cleanup": [],
  "final_bypass_matches_before": true,
  "top_level_added_before_cleanup": [],
  "top_level_removed_before_cleanup": [],
  "top_level_value_changed_before_cleanup": [
    "cachedExperimentData",
    "cachedExperimentFeatures",
    "cachedFeatureFlags",
    "cachedFeatureFlagsAt",
    "cachedGrowthBookFeatures",
    "cachedGrowthBookFeaturesAt",
    "groveChoiceSeenAt",
    "pluginUsage"
  ],
  "top_level_added": [],
  "top_level_removed": [],
  "top_level_value_changed": [
    "cachedExperimentData",
    "cachedExperimentFeatures",
    "cachedFeatureFlags",
    "cachedFeatureFlagsAt",
    "cachedGrowthBookFeatures",
    "cachedGrowthBookFeaturesAt",
    "groveChoiceSeenAt",
    "pluginUsage"
  ],
  "passed": true
}
```

## Per-Case Empirical Results

### `m1a-04-claude-joint-auth` (`claude` / `uds` / `sandbox-enabled`)

- **Status:** `pass`
- **Notes:** All 6 M1a-04 requirements + adversarial broker security suite passed jointly over Claude sandbox-enabled UDS (allowUnixSockets + PreToolUse root_pid/tool_use_id/command_sha256 single-use nonce binding); ~/.claude/settings.json SHA-256 unchanged and ~/.claude.json clean.

```json
{
  "1_two_sibling_roots": {
    "passed": true,
    "sid_a_present": true,
    "sid_b_present": true,
    "distinct_sids": true,
    "registered_in_broker": true,
    "rc_a": 0,
    "rc_b": 0
  },
  "2_outside_operator_approves_one": {
    "passed": true,
    "direct_non_operator_approval_rejected": true,
    "non_operator_error": "ERR_NOT_OPERATOR_TERMINAL",
    "outside_operator_terminal_hosts": [
      "tmux"
    ],
    "sid_a_handle": "@alpha",
    "sid_b_handle": null
  },
  "3_speaking_auth_and_anti_impersonation": {
    "passed": true,
    "root_a_legit_accepted": true,
    "root_a_live_nonce_replay_rejected": true,
    "root_b_spoof_rejected": true,
    "root_a_live_command_tamper_rejected": true
  },
  "4_reconnect_stale_attachment_refusal": {
    "passed": true,
    "operator_reconnect_rotated": true,
    "live_resume_rotated_attachment_and_pid": true,
    "pinned_expected_pid_matched": true,
    "prior_attachments_superseded": true,
    "prior_root_pid_superseded": true,
    "stale_att_and_pid_refused_in_real_two_proc_suite": true,
    "active_new_att_live_send_ok": true
  },
  "5_fork_isolation": {
    "passed": true,
    "fork_got_new_sid": true,
    "fork_spoof_refused": true,
    "fork_audit_summary": [
      {
        "op": "register_session",
        "ok": true,
        "error": null,
        "sid_is_fork": true
      },
      {
        "op": "register_session",
        "ok": true,
        "error": null,
        "sid_is_fork": true
      },
      {
        "op": "send",
        "ok": false,
        "error": "ERR_UNJOINED_OR_IMPERSONATION",
        "sid_is_fork": true
      }
    ]
  },
  "6_client_broker_endpoint_verify": {
    "passed": true,
    "suite": {
      "valid_0700_socket": {
        "passed": true,
        "detail": "accepted valid 0700 dir + owned socket"
      },
      "symlinked_socket_refused": {
        "passed": true,
        "detail": "ERR_BROKER_ENDPOINT_SYMLINK: socket path is symlink"
      },
      "symlinked_dir_refused": {
        "passed": true,
        "detail": "ERR_BROKER_ENDPOINT_DIR_SYMLINK: parent dir is symlink"
      },
      "mode_0755_dir_refused": {
        "passed": true,
        "detail": "ERR_BROKER_ENDPOINT_BAD_MODE: parent dir mode 0o755 != 0o700"
      },
      "all_passed": true
    }
  },
  "7_adversarial_broker_security_suite": {
    "passed": true,
    "suite": {
      "1_unauthenticated_operator_rejected": {
        "passed": true,
        "errors": [
          "ERR_UNAUTHORIZED_OPERATOR",
          "ERR_UNAUTHORIZED_OPERATOR",
          "ERR_UNAUTHORIZED_OPERATOR",
          "ERR_UNAUTHORIZED_OPERATOR",
          "ERR_NOT_OPERATOR_TERMINAL",
          "ERR_NOT_OPERATOR_TERMINAL"
        ]
      },
      "2_unverified_caller_pid_register_rejected": {
        "passed": true,
        "errors": [
          "ERR_UNVERIFIED_CALLER_PID",
          "ERR_UNVERIFIED_CALLER_PID",
          "ERR_UNVERIFIED_CALLER_PID"
        ]
      },
      "3_root_pid_cross_session_hijack_rejected": {
        "passed": true,
        "error": "ERR_ROOT_PID_BOUND_TO_OTHER_SESSION"
      },
      "4_unrelated_pid_send_from_hook_rejected": {
        "passed": true,
        "errors": [
          "ERR_PEER_PID_MISMATCH",
          "ERR_PEER_PID_MISMATCH"
        ]
      },
      "5_missing_attachment_id_rejected": {
        "passed": true,
        "errors": [
          "ERR_MISSING_ATTACHMENT_ID",
          "ERR_MISSING_ATTACHMENT_ID"
        ]
      },
      "6_replayed_tool_use_id_rejected": {
        "passed": true,
        "errors": [
          "ERR_REPLAYED_TOOL_USE_ID",
          "ERR_REPLAYED_TOOL_USE_ID"
        ]
      },
      "7_unrelated_pid_send_with_nonce_rejected": {
        "passed": true,
        "errors": [
          "ERR_PEER_PID_MISMATCH",
          "ERR_PEER_PID_MISMATCH"
        ]
      },
      "8_replayed_nonce_same_pid_rejected": {
        "passed": true,
        "error": "ERR_INVALID_OR_REPLAYED_NONCE"
      },
      "9_tampered_body_command_hash_rejected": {
        "passed": true,
        "error": "ERR_COMMAND_HASH_MISMATCH"
      },
      "10_expired_nonce_rejected": {
        "passed": true,
        "error": "ERR_NONCE_EXPIRED"
      },
      "11_stale_attachment_and_superseded_pid_claude_uds": {
        "passed": true,
        "rotated": true,
        "stale_errors": [
          "ERR_STALE_ATTACHMENT",
          "ERR_STALE_ATTACHMENT",
          "ERR_STALE_ATTACHMENT"
        ],
        "new_root_send_ok": true
      },
      "12_stale_attachment_and_superseded_pid_codex_hook": {
        "passed": true,
        "rotated": true,
        "stale_errors": [
          "ERR_STALE_ATTACHMENT",
          "ERR_STALE_ATTACHMENT"
        ],
        "new_root_send_ok": true
      },
      "13_invalid_peer_cred_rejected": {
        "passed": true,
        "errors": [
          "ERR_INVALID_PEER_CRED",
          "ERR_INVALID_PEER_CRED",
          "ERR_INVALID_PEER_CRED"
        ]
      },
      "14_unauthorized_session_takeover_rejected": {
        "passed": true,
        "takeover_errors": [
          "ERR_SESSION_TAKEOVER_UNAUTHORIZED",
          "ERR_SESSION_TAKEOVER_UNAUTHORIZED"
        ],
        "send_errors": [
          "ERR_PEER_PID_MISMATCH",
          "ERR_PEER_PID_MISMATCH",
          "ERR_PEER_PID_MISMATCH",
          "ERR_PEER_PID_MISMATCH"
        ]
      },
      "15_impostor_substring_comm_rejected": {
        "passed": true,
        "errors": [
          "ERR_UNVERIFIED_CALLER_PID",
          "ERR_UNVERIFIED_CALLER_PID"
        ],
        "live_mode_rejected": true,
        "path_strictness": {
          "relative_claude_rejected": true,
          "foreign_abs_claude_rejected": true,
          "relative_codex_rejected": true,
          "bare_without_pid_rejected": true
        }
      },
      "16_pending_reconnect_hijack_rejected": {
        "passed": true,
        "non_operator_uds_reconnect_error": "ERR_NOT_OPERATOR_TERMINAL",
        "approval_code_rejected_errors": [
          "ERR_UNAUTHORIZED_OPERATOR",
          "ERR_UNAUTHORIZED_OPERATOR",
          "ERR_UNAUTHORIZED_OPERATOR",
          "ERR_UNAUTHORIZED_OPERATOR"
        ],
        "duplicate_reconnect_error": "ERR_RECONNECT_ALREADY_PENDING",
        "missing_pid_errors": [
          "ERR_MISSING_EXPECTED_RECONNECT_PID",
          "ERR_MISSING_EXPECTED_RECONNECT_PID"
        ],
        "hijack_errors": [
          "ERR_HARNESS_MISMATCH",
          "ERR_RECONNECT_PID_MISMATCH"
        ],
        "slot_intact_after_hijacks": true,
        "expected_pid_claim_and_send_ok": true
      },
      "all_passed": true
    }
  },
  "env_claude_json_protected": {
    "backup_taken": true,
    "backup_mode_0600": true,
    "purge_rc": 0,
    "purge_ok": true,
    "purge_stderr": "shell-snapshots/ are not project-scoped and will not be touched\nbackups/ may still contain this project entry in old .claude.json snapshots (<HOME>/.claude/backups); at most 5 are kept and they rotate out automatically",
    "added_probe_projects_before_cleanup": [],
    "non_probe_projects_added": [],
    "non_probe_projects_removed": [],
    "bypass_changed_before_cleanup": false,
    "cleanup_applied": false,
    "remaining_probe_keys_after_cleanup": [],
    "final_bypass_matches_before": true,
    "top_level_added_before_cleanup": [],
    "top_level_removed_before_cleanup": [],
    "top_level_value_changed_before_cleanup": [
      "cachedExperimentData",
      "cachedExperimentFeatures",
      "cachedFeatureFlags",
      "cachedFeatureFlagsAt",
      "cachedGrowthBookFeatures",
      "cachedGrowthBookFeaturesAt",
      "groveChoiceSeenAt",
      "pluginUsage"
    ],
    "top_level_added": [],
    "top_level_removed": [],
    "top_level_value_changed": [
      "cachedExperimentData",
      "cachedExperimentFeatures",
      "cachedFeatureFlags",
      "cachedFeatureFlagsAt",
      "cachedGrowthBookFeatures",
      "cachedGrowthBookFeaturesAt",
      "groveChoiceSeenAt",
      "pluginUsage"
    ],
    "passed": true
  },
  "env_claude_settings_sha256_unchanged": {
    "passed": true,
    "sha256_before": "a2bea42cf589d0bf883b7989531ae4991b31264bdeba34f1d2769e1feef1715a",
    "sha256_after": "a2bea42cf589d0bf883b7989531ae4991b31264bdeba34f1d2769e1feef1715a"
  }
}
```

### `m1a-04-codex-ww-joint-auth` (`codex` / `pretool-hook-uds` / `workspace-write`)

- **Status:** `pass`
- **Notes:** All 6 M1a-04 requirements + adversarial broker security suite passed jointly over Codex workspace-write outside-sandbox PreToolUse updatedInput UDS bridge (with explicit attachment_id, tool_use_id, root_pid ancestry verification, and real `codex exec fork` isolation).

```json
{
  "1_two_sibling_roots": {
    "passed": true,
    "sid_a_present": true,
    "sid_b_present": true,
    "distinct_sids": true,
    "registered_in_broker": true,
    "rc_a": 0,
    "rc_b": 0
  },
  "2_outside_operator_approves_one": {
    "passed": true,
    "direct_non_operator_approval_rejected": true,
    "non_operator_error": "ERR_NOT_OPERATOR_TERMINAL",
    "outside_operator_terminal_hosts": [
      "tmux"
    ],
    "sid_a_handle": "@alpha",
    "sid_b_handle": null
  },
  "3_speaking_auth_and_anti_impersonation": {
    "passed": true,
    "root_a_legit_accepted": true,
    "root_b_spoof_rejected": true
  },
  "4_reconnect_stale_attachment_refusal": {
    "passed": true,
    "operator_reconnect_rotated": true,
    "live_resume_rotated_attachment_and_pid": true,
    "pinned_expected_pid_matched": true,
    "prior_attachments_superseded": true,
    "prior_root_pid_superseded": true,
    "stale_att_and_pid_refused_in_real_two_proc_suite": true,
    "active_new_att_live_send_ok": true
  },
  "5_fork_isolation": {
    "passed": true,
    "fork_mechanism": "codex exec fork",
    "fork_got_new_sid": true,
    "fork_spoof_refused": true
  },
  "6_client_broker_endpoint_verify": {
    "passed": true,
    "suite": {
      "valid_0700_socket": {
        "passed": true,
        "detail": "accepted valid 0700 dir + owned socket"
      },
      "symlinked_socket_refused": {
        "passed": true,
        "detail": "ERR_BROKER_ENDPOINT_SYMLINK: socket path is symlink"
      },
      "symlinked_dir_refused": {
        "passed": true,
        "detail": "ERR_BROKER_ENDPOINT_DIR_SYMLINK: parent dir is symlink"
      },
      "mode_0755_dir_refused": {
        "passed": true,
        "detail": "ERR_BROKER_ENDPOINT_BAD_MODE: parent dir mode 0o755 != 0o700"
      },
      "all_passed": true
    }
  },
  "7_adversarial_broker_security_suite": {
    "passed": true,
    "suite": {
      "1_unauthenticated_operator_rejected": {
        "passed": true,
        "errors": [
          "ERR_UNAUTHORIZED_OPERATOR",
          "ERR_UNAUTHORIZED_OPERATOR",
          "ERR_UNAUTHORIZED_OPERATOR",
          "ERR_UNAUTHORIZED_OPERATOR",
          "ERR_NOT_OPERATOR_TERMINAL",
          "ERR_NOT_OPERATOR_TERMINAL"
        ]
      },
      "2_unverified_caller_pid_register_rejected": {
        "passed": true,
        "errors": [
          "ERR_UNVERIFIED_CALLER_PID",
          "ERR_UNVERIFIED_CALLER_PID",
          "ERR_UNVERIFIED_CALLER_PID"
        ]
      },
      "3_root_pid_cross_session_hijack_rejected": {
        "passed": true,
        "error": "ERR_ROOT_PID_BOUND_TO_OTHER_SESSION"
      },
      "4_unrelated_pid_send_from_hook_rejected": {
        "passed": true,
        "errors": [
          "ERR_PEER_PID_MISMATCH",
          "ERR_PEER_PID_MISMATCH"
        ]
      },
      "5_missing_attachment_id_rejected": {
        "passed": true,
        "errors": [
          "ERR_MISSING_ATTACHMENT_ID",
          "ERR_MISSING_ATTACHMENT_ID"
        ]
      },
      "6_replayed_tool_use_id_rejected": {
        "passed": true,
        "errors": [
          "ERR_REPLAYED_TOOL_USE_ID",
          "ERR_REPLAYED_TOOL_USE_ID"
        ]
      },
      "7_unrelated_pid_send_with_nonce_rejected": {
        "passed": true,
        "errors": [
          "ERR_PEER_PID_MISMATCH",
          "ERR_PEER_PID_MISMATCH"
        ]
      },
      "8_replayed_nonce_same_pid_rejected": {
        "passed": true,
        "error": "ERR_INVALID_OR_REPLAYED_NONCE"
      },
      "9_tampered_body_command_hash_rejected": {
        "passed": true,
        "error": "ERR_COMMAND_HASH_MISMATCH"
      },
      "10_expired_nonce_rejected": {
        "passed": true,
        "error": "ERR_NONCE_EXPIRED"
      },
      "11_stale_attachment_and_superseded_pid_claude_uds": {
        "passed": true,
        "rotated": true,
        "stale_errors": [
          "ERR_STALE_ATTACHMENT",
          "ERR_STALE_ATTACHMENT",
          "ERR_STALE_ATTACHMENT"
        ],
        "new_root_send_ok": true
      },
      "12_stale_attachment_and_superseded_pid_codex_hook": {
        "passed": true,
        "rotated": true,
        "stale_errors": [
          "ERR_STALE_ATTACHMENT",
          "ERR_STALE_ATTACHMENT"
        ],
        "new_root_send_ok": true
      },
      "13_invalid_peer_cred_rejected": {
        "passed": true,
        "errors": [
          "ERR_INVALID_PEER_CRED",
          "ERR_INVALID_PEER_CRED",
          "ERR_INVALID_PEER_CRED"
        ]
      },
      "14_unauthorized_session_takeover_rejected": {
        "passed": true,
        "takeover_errors": [
          "ERR_SESSION_TAKEOVER_UNAUTHORIZED",
          "ERR_SESSION_TAKEOVER_UNAUTHORIZED"
        ],
        "send_errors": [
          "ERR_PEER_PID_MISMATCH",
          "ERR_PEER_PID_MISMATCH",
          "ERR_PEER_PID_MISMATCH",
          "ERR_PEER_PID_MISMATCH"
        ]
      },
      "15_impostor_substring_comm_rejected": {
        "passed": true,
        "errors": [
          "ERR_UNVERIFIED_CALLER_PID",
          "ERR_UNVERIFIED_CALLER_PID"
        ],
        "live_mode_rejected": true,
        "path_strictness": {
          "relative_claude_rejected": true,
          "foreign_abs_claude_rejected": true,
          "relative_codex_rejected": true,
          "bare_without_pid_rejected": true
        }
      },
      "16_pending_reconnect_hijack_rejected": {
        "passed": true,
        "non_operator_uds_reconnect_error": "ERR_NOT_OPERATOR_TERMINAL",
        "approval_code_rejected_errors": [
          "ERR_UNAUTHORIZED_OPERATOR",
          "ERR_UNAUTHORIZED_OPERATOR",
          "ERR_UNAUTHORIZED_OPERATOR",
          "ERR_UNAUTHORIZED_OPERATOR"
        ],
        "duplicate_reconnect_error": "ERR_RECONNECT_ALREADY_PENDING",
        "missing_pid_errors": [
          "ERR_MISSING_EXPECTED_RECONNECT_PID",
          "ERR_MISSING_EXPECTED_RECONNECT_PID"
        ],
        "hijack_errors": [
          "ERR_HARNESS_MISMATCH",
          "ERR_RECONNECT_PID_MISMATCH"
        ],
        "slot_intact_after_hijacks": true,
        "expected_pid_claim_and_send_ok": true
      },
      "all_passed": true
    }
  }
}
```

### `m1a-04-codex-dfa-joint-auth` (`codex` / `pretool-hook-uds` / `danger-full-access`)

- **Status:** `pass`
- **Notes:** All 6 M1a-04 requirements + adversarial broker security suite passed jointly over Codex danger-full-access outside-sandbox PreToolUse updatedInput UDS bridge (with explicit attachment_id, tool_use_id, root_pid ancestry verification, and real `codex exec fork` isolation).

```json
{
  "1_two_sibling_roots": {
    "passed": true,
    "sid_a_present": true,
    "sid_b_present": true,
    "distinct_sids": true,
    "registered_in_broker": true,
    "rc_a": 0,
    "rc_b": 0
  },
  "2_outside_operator_approves_one": {
    "passed": true,
    "direct_non_operator_approval_rejected": true,
    "non_operator_error": "ERR_NOT_OPERATOR_TERMINAL",
    "outside_operator_terminal_hosts": [
      "tmux"
    ],
    "sid_a_handle": "@alpha",
    "sid_b_handle": null
  },
  "3_speaking_auth_and_anti_impersonation": {
    "passed": true,
    "root_a_legit_accepted": true,
    "root_b_spoof_rejected": true
  },
  "4_reconnect_stale_attachment_refusal": {
    "passed": true,
    "operator_reconnect_rotated": true,
    "live_resume_rotated_attachment_and_pid": true,
    "pinned_expected_pid_matched": true,
    "prior_attachments_superseded": true,
    "prior_root_pid_superseded": true,
    "stale_att_and_pid_refused_in_real_two_proc_suite": true,
    "active_new_att_live_send_ok": true
  },
  "5_fork_isolation": {
    "passed": true,
    "fork_mechanism": "codex exec fork",
    "fork_got_new_sid": true,
    "fork_spoof_refused": true
  },
  "6_client_broker_endpoint_verify": {
    "passed": true,
    "suite": {
      "valid_0700_socket": {
        "passed": true,
        "detail": "accepted valid 0700 dir + owned socket"
      },
      "symlinked_socket_refused": {
        "passed": true,
        "detail": "ERR_BROKER_ENDPOINT_SYMLINK: socket path is symlink"
      },
      "symlinked_dir_refused": {
        "passed": true,
        "detail": "ERR_BROKER_ENDPOINT_DIR_SYMLINK: parent dir is symlink"
      },
      "mode_0755_dir_refused": {
        "passed": true,
        "detail": "ERR_BROKER_ENDPOINT_BAD_MODE: parent dir mode 0o755 != 0o700"
      },
      "all_passed": true
    }
  },
  "7_adversarial_broker_security_suite": {
    "passed": true,
    "suite": {
      "1_unauthenticated_operator_rejected": {
        "passed": true,
        "errors": [
          "ERR_UNAUTHORIZED_OPERATOR",
          "ERR_UNAUTHORIZED_OPERATOR",
          "ERR_UNAUTHORIZED_OPERATOR",
          "ERR_UNAUTHORIZED_OPERATOR",
          "ERR_NOT_OPERATOR_TERMINAL",
          "ERR_NOT_OPERATOR_TERMINAL"
        ]
      },
      "2_unverified_caller_pid_register_rejected": {
        "passed": true,
        "errors": [
          "ERR_UNVERIFIED_CALLER_PID",
          "ERR_UNVERIFIED_CALLER_PID",
          "ERR_UNVERIFIED_CALLER_PID"
        ]
      },
      "3_root_pid_cross_session_hijack_rejected": {
        "passed": true,
        "error": "ERR_ROOT_PID_BOUND_TO_OTHER_SESSION"
      },
      "4_unrelated_pid_send_from_hook_rejected": {
        "passed": true,
        "errors": [
          "ERR_PEER_PID_MISMATCH",
          "ERR_PEER_PID_MISMATCH"
        ]
      },
      "5_missing_attachment_id_rejected": {
        "passed": true,
        "errors": [
          "ERR_MISSING_ATTACHMENT_ID",
          "ERR_MISSING_ATTACHMENT_ID"
        ]
      },
      "6_replayed_tool_use_id_rejected": {
        "passed": true,
        "errors": [
          "ERR_REPLAYED_TOOL_USE_ID",
          "ERR_REPLAYED_TOOL_USE_ID"
        ]
      },
      "7_unrelated_pid_send_with_nonce_rejected": {
        "passed": true,
        "errors": [
          "ERR_PEER_PID_MISMATCH",
          "ERR_PEER_PID_MISMATCH"
        ]
      },
      "8_replayed_nonce_same_pid_rejected": {
        "passed": true,
        "error": "ERR_INVALID_OR_REPLAYED_NONCE"
      },
      "9_tampered_body_command_hash_rejected": {
        "passed": true,
        "error": "ERR_COMMAND_HASH_MISMATCH"
      },
      "10_expired_nonce_rejected": {
        "passed": true,
        "error": "ERR_NONCE_EXPIRED"
      },
      "11_stale_attachment_and_superseded_pid_claude_uds": {
        "passed": true,
        "rotated": true,
        "stale_errors": [
          "ERR_STALE_ATTACHMENT",
          "ERR_STALE_ATTACHMENT",
          "ERR_STALE_ATTACHMENT"
        ],
        "new_root_send_ok": true
      },
      "12_stale_attachment_and_superseded_pid_codex_hook": {
        "passed": true,
        "rotated": true,
        "stale_errors": [
          "ERR_STALE_ATTACHMENT",
          "ERR_STALE_ATTACHMENT"
        ],
        "new_root_send_ok": true
      },
      "13_invalid_peer_cred_rejected": {
        "passed": true,
        "errors": [
          "ERR_INVALID_PEER_CRED",
          "ERR_INVALID_PEER_CRED",
          "ERR_INVALID_PEER_CRED"
        ]
      },
      "14_unauthorized_session_takeover_rejected": {
        "passed": true,
        "takeover_errors": [
          "ERR_SESSION_TAKEOVER_UNAUTHORIZED",
          "ERR_SESSION_TAKEOVER_UNAUTHORIZED"
        ],
        "send_errors": [
          "ERR_PEER_PID_MISMATCH",
          "ERR_PEER_PID_MISMATCH",
          "ERR_PEER_PID_MISMATCH",
          "ERR_PEER_PID_MISMATCH"
        ]
      },
      "15_impostor_substring_comm_rejected": {
        "passed": true,
        "errors": [
          "ERR_UNVERIFIED_CALLER_PID",
          "ERR_UNVERIFIED_CALLER_PID"
        ],
        "live_mode_rejected": true,
        "path_strictness": {
          "relative_claude_rejected": true,
          "foreign_abs_claude_rejected": true,
          "relative_codex_rejected": true,
          "bare_without_pid_rejected": true
        }
      },
      "16_pending_reconnect_hijack_rejected": {
        "passed": true,
        "non_operator_uds_reconnect_error": "ERR_NOT_OPERATOR_TERMINAL",
        "approval_code_rejected_errors": [
          "ERR_UNAUTHORIZED_OPERATOR",
          "ERR_UNAUTHORIZED_OPERATOR",
          "ERR_UNAUTHORIZED_OPERATOR",
          "ERR_UNAUTHORIZED_OPERATOR"
        ],
        "duplicate_reconnect_error": "ERR_RECONNECT_ALREADY_PENDING",
        "missing_pid_errors": [
          "ERR_MISSING_EXPECTED_RECONNECT_PID",
          "ERR_MISSING_EXPECTED_RECONNECT_PID"
        ],
        "hijack_errors": [
          "ERR_HARNESS_MISMATCH",
          "ERR_RECONNECT_PID_MISMATCH"
        ],
        "slot_intact_after_hijacks": true,
        "expected_pid_claim_and_send_ok": true
      },
      "all_passed": true
    }
  }
}
```
