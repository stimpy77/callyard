# M1b-02 Evidence: `/clear` Predecessor Lineage, Reset-While-Queued & Attachment-Based Liveness

- **Generated (UTC):** `2026-12-21T20:02:36Z`
- **Script:** `probes/m1b/02-clear-lineage.py`
- **Probe Script SHA-256:** `e37f57df1285292140d940264446f68a103828f813bfc78a2edd55473cadacf7`
- **Common Lib SHA-256:** `6a07ebdc131ba534cbc22d814d73e098a7f6a0c87863feb240811d8eb89824f9`
- **Profile Isolation:** `ClaudeConfigGuard` (`claude_json_verified_clean=True`, `settings_json_unchanged=True`); `ProfileWatchdog` checked `9` operator files (`operator_profiles_unchanged=True`).

## Verdict Summary

| Case ID | Harness | Version | Permission Mode | Route | Status |
|---|---|---|---|---|---|
| `m1b-02-claude-clear-lineage` | `claude` | `2.1.354` | `default` | `session-end-start-process-pairing` | `pass` |
| `m1b-02-codex-clear-lineage` | `codex` | `0.179.0` | `approval-never` | `hook-and-rollout-lineage` | `pass` |
| `m1b-02-agy-clear-lineage` | `agy` | `1.6.1` | `default` | `session-start-hook-audit` | `pass` |
| `m1b-02-pi-clear-lineage` | `pi` | `1.10.0` | `default` | `extension-session-start` | `pass` |
| `m1b-02-omp-clear-lineage` | `omp` | `19.8.6` | `default` | `extension-session-switch` | `pass` |
| `m1b-02-opencode-clear-lineage` | `opencode` | `2.6.3` | `default` | `session-api-lineage` | `pass` |

## Redacted Raw Probe Telemetry

### 0. Operator Profile Watchdog
```json
{
  "operator_profiles_unchanged": true,
  "checked_files_count": 9,
  "changed_files": [],
  "preexisting_agy_convs_untouched": true,
  "missing_preexisting_agy_count": 0
}
```

### `claude`
```json
{
  "harness": "claude",
  "version": "2.1.354",
  "permission_mode": "default",
  "sandbox_mode": "strict-mcp-local-settings",
  "attachment_liveness_model": "probe_reference_model_driven_by_live_claude_hooks",
  "proc1_pid": 69572,
  "proc2_pid": 69617,
  "pid_still_alive_after_clear": true,
  "startup_sid": "0cc1acc5-234e-4552-b414-35c57a5525dd",
  "plugin_poll_count_pre": 9,
  "plugin_control_delivery_verified": true,
  "plugin_ctrl_pre_reply_preview": "CC_CTRL_SUM_25",
  "plugin_ctrl_post_acked": true,
  "aborted_on_clear_ids": [
    "q-pre-clear-1"
  ],
  "end_clear_sid": "0cc1acc5-234e-4552-b414-35c57a5525dd",
  "end_clear_reason": "clear",
  "end_clear_count": 1,
  "start_clear_sid": "f2d239b4-c286-449b-af19-e771afd61ed5",
  "start_clear_source": "clear",
  "start_clear_count": 1,
  "event_order_valid": true,
  "same_process_paired": true,
  "paired_old_sid_matches": true,
  "derived_from_record": {
    "type": "derived-from",
    "v": 1,
    "sessionId": "f2d239b4-c286-449b-af19-e771afd61ed5",
    "sessions": [
      {
        "type": "claude_code_session",
        "id": "0cc1acc5-234e-4552-b414-35c57a5525dd",
        "via": "clear"
      }
    ]
  },
  "derived_from_valid": true,
  "live_second_window_attached": true,
  "win2_session_end_observed": true,
  "reclaim_refused_while_live_second_window_attached": true,
  "reclaim_allowed_after_second_window_closed_with_live_pid": true,
  "new_sid_assistant_reply_preview": "CC_POST_CLEAR_SUM_42",
  "plugin_acked_queued_mail_on_new_sid": false,
  "reset_while_queued_no_bleed": true,
  "events_recorded": [
    {
      "event": "SessionStart",
      "session_id": "0cc1acc5-234e-4552-b414-35c57a5525dd",
      "source": "startup",
      "reason": null,
      "claude_pid": "69572",
      "ppid": 69572
    },
    {
      "event": "SessionStart",
      "session_id": "0cc1acc5-234e-4552-b414-35c57a5525dd",
      "source": "resume",
      "reason": null,
      "claude_pid": "69617",
      "ppid": 69617
    },
    {
      "event": "SessionEnd",
      "session_id": "0cc1acc5-234e-4552-b414-35c57a5525dd",
      "source": null,
      "reason": "clear",
      "claude_pid": "69572",
      "ppid": 69572
    },
    {
      "event": "SessionStart",
      "session_id": "f2d239b4-c286-449b-af19-e771afd61ed5",
      "source": "clear",
      "reason": null,
      "claude_pid": "69572",
      "ppid": 69572
    },
    {
      "event": "SessionEnd",
      "session_id": "0cc1acc5-234e-4552-b414-35c57a5525dd",
      "source": null,
      "reason": "prompt_input_exit",
      "claude_pid": "69617",
      "ppid": 69617
    }
  ],
  "claude_purge_rc": 0,
  "claude_purge_ok": true,
  "claude_config_guard": {
    "orig_existed": true,
    "restored_mode": "external_replacement_preserved",
    "exact_snapshot_restored": false,
    "external_edit_detected": false,
    "claude_json_verified_clean": true,
    "settings_json_unchanged": true,
    "exact_diff_keys": [
      "projects[<tmp>/cy-m1b02-lf8fv41y/cc-ws]"
    ],
    "settings_sha256_prefix": "a2bea42cf589"
  },
  "claude_settings_sha_unchanged": true,
  "claude_json_verified_clean": true
}
```

### `codex`
```json
{
  "harness": "codex",
  "version": "0.179.0",
  "permission_mode": "approval-never",
  "sandbox_mode": "workspace-write",
  "hook_trust_override": "dangerously-bypass-hook-trust",
  "proc_pid": 69701,
  "clear_created_new_sid_with_source_clear": true,
  "session_start_count": 3,
  "session_end_count": 0,
  "sid_1": "01a29a31-d8d8-7ee3-ae48-eb126921fc90",
  "sid_2_after_clear": "01a29a31-ed12-7532-8f89-32fb1478ec3a",
  "sid_3_after_new": "01a29a32-05d9-78e3-88bd-aa7e0762b0ba",
  "all_three_sids_distinct": true,
  "same_ppid_across_clear_and_new": true,
  "session_start_sources": [
    "startup",
    "clear",
    "startup"
  ],
  "clear_or_new_has_previous_id_field": false,
  "fork_contrast": {
    "fork_thread_id": "01a29a32-1bb1-7a43-8452-83cd0231c4bb",
    "rollout_forked_from_id": "01a29a31-d8d8-7ee3-ae48-eb126921fc90"
  },
  "reset_while_queued": {
    "thread_a_id": "01a29a32-1de8-7253-a14a-bb8ecc6a92da",
    "thread_b_id": "01a29a32-2123-7ea0-aea3-dc85e53685f4",
    "distinct_threads": true,
    "thread_a_busy_observed": true,
    "queue_add_ok": true,
    "queue_list_a_ok": true,
    "queue_list_b_ok": true,
    "queued_before_reset_count": 1,
    "queued_envelope_id_matched": true,
    "thread_b_queue_count": 0,
    "turn_b_started": true,
    "thread_b_assistant_reply_preview": "CDX_CLEAN_SUM_31",
    "thread_b_clean_token_observed": true,
    "thread_a_queued_token_bled_into_thread_b": false
  }
}
```

### `agy`
```json
{
  "harness": "agy",
  "version": "1.6.1",
  "permission_mode": "default",
  "sandbox_mode": "unsandboxed-no-server",
  "session_end_hook_configured": true,
  "cid_1": "faa970cd-b04a-4bf1-ade4-d67633992aae",
  "cid_2": "bbab1055-131f-4e82-b670-f4141a7a05e0",
  "distinct_conversation_ids": true,
  "cid_2_equals_root": true,
  "session_start_keys": [
    "artifactDirectoryPath",
    "conversationId",
    "cwd",
    "hookEventName",
    "lastUserInput",
    "modelName",
    "rootConversationId",
    "transcriptPath",
    "workspacePaths"
  ],
  "predecessor_or_clear_keys_present": [],
  "has_predecessor_lineage": false,
  "session_end_events_observed": 0,
  "session_end_hook_supported": false,
  "cleanup_cids_count": 2,
  "cleanup_rcs": [],
  "cleanup_all_zero": true,
  "agy_settings_guard_clean": true
}
```

### `pi`
```json
{
  "harness": "pi",
  "version": "1.10.0",
  "permission_mode": "default",
  "sandbox_mode": "isolated-agent-dir",
  "startup_sid": "01a29a32-6925-70af-883a-5820aa2346e9",
  "startup_file": "<tmp>/cy-m1b02-lf8fv41y/pi-sess/2026-12-21T20-02-04-712Z_01a29a32-6925-70af-883a-5820aa2346e9.jsonl",
  "new_sid": "01a29a32-778a-70af-883a-58236065a0c5",
  "new_file": "<tmp>/cy-m1b02-lf8fv41y/pi-sess/2026-12-21T20-02-08-394Z_01a29a32-778a-70af-883a-58236065a0c5.jsonl",
  "new_reason": "new",
  "new_prev_file": "<tmp>/cy-m1b02-lf8fv41y/pi-sess/2026-12-21T20-02-04-712Z_01a29a32-6925-70af-883a-5820aa2346e9.jsonl",
  "prev_file_matches_startup_file": true,
  "distinct_sids": true,
  "new_has_parent_session_in_header": false,
  "fork_sid": "01a29a32-9094-7699-9e7e-3fa176808513",
  "fork_reason": "startup",
  "fork_header_parent_session_matches": true,
  "fork_distinct_from_new": true,
  "resume_sid": "01a29a32-6925-70af-883a-5820aa2346e9",
  "resume_reason": "startup",
  "resume_keeps_same_sid_and_not_new": true,
  "switch_reason": "resume",
  "switch_sid": "01a29a32-6925-70af-883a-5820aa2346e9",
  "switch_prev_file": "<tmp>/cy-m1b02-lf8fv41y/pi-sess/2026-12-21T20-02-08-394Z_01a29a32-778a-70af-883a-58236065a0c5.jsonl",
  "switch_back_distinct_from_new": true
}
```

### `omp`
```json
{
  "harness": "omp",
  "version": "19.8.6",
  "permission_mode": "default",
  "sandbox_mode": "isolated-agent-dir",
  "startup_sid": "01a29a32-a837-7468-a8fd-dfe06d58e529",
  "startup_file": "<tmp>/cy-m1b02-lf8fv41y/omp-sess/2026-12-21T20-02-20-855Z_01a29a32-a837-7468-a8fd-dfe06d58e529.jsonl",
  "switch_event_name": "session_switch",
  "switch_reason": "new",
  "switch_sid": "01a29a32-bba0-7028-af22-fe860eba6923",
  "switch_file": "<tmp>/cy-m1b02-lf8fv41y/omp-sess/2026-12-21T20-02-25-824Z_01a29a32-bba0-7028-af22-fe860eba6923.jsonl",
  "switch_prev_file": "<tmp>/cy-m1b02-lf8fv41y/omp-sess/2026-12-21T20-02-20-855Z_01a29a32-a837-7468-a8fd-dfe06d58e529.jsonl",
  "prev_file_matches_startup_file": true,
  "distinct_sids": true,
  "switch_header_fork_trigger": null,
  "resume_sid": "01a29a32-a837-7468-a8fd-dfe06d58e529",
  "resume_keeps_same_sid_no_switch_new": true
}
```

### `opencode`
```json
{
  "harness": "opencode",
  "version": "2.6.3",
  "permission_mode": "default",
  "sandbox_mode": "isolated-home-ephemeral-db",
  "unauth_http_status": 401,
  "unauth_rejected_401": true,
  "orig_sid": "ses_d65cd28e6ffejEHomqVku50Mu4",
  "new_sid": "ses_d65cd1d48ffeqEkxw8nkCpRCbg",
  "new_parent_id": null,
  "new_fork": null,
  "new_has_predecessor_lineage": false,
  "fork_sid": "ses_d65cd1d40ffe5HVWbMUfNH9wSI",
  "fork_parent_id": null,
  "fork_source_session_id": "ses_d65cd28e6ffejEHomqVku50Mu4",
  "fork_matches_orig_and_not_subagent": true,
  "openapi_clear_paths": [],
  "listener_closed_on_cleanup": true
}
```
