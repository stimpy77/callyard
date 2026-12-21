# M1b-01 Evidence: Subagent Guard, Callyard Hook Correlation, 6-Harness Unjoined Cost & Real Post-Compaction Guidance Ordering

- **Generated (UTC):** `2026-12-21T20:09:09Z`
- **Script:** `probes/m1b/01-subagents-hooks-guidance.py`
- **Probe Script SHA-256:** `3ee5883f09fe6e93b20b1459765af1c5f432e528ea6b1f691659b1191870915e`
- **Common Lib SHA-256:** `6a07ebdc131ba534cbc22d814d73e098a7f6a0c87863feb240811d8eb89824f9`
- **Versions:** `claude` `2.1.354`, `codex` `0.179.0`, `agy` `1.6.1`, `pi` `1.10.0`, `omp` `19.8.6`, `opencode` `2.6.3`
- **Transport & Persistence Note:** All Callyard probe brokers use UDS-only `RestartableUdsSQLiteBroker` (`WAL`, `synchronous=FULL`, zero Callyard TCP listening ports per `ADR-0004`). Probe-only `OpenScaleRecordingProxy` (Part B & OpenCode Part C) and third-party `opencode serve` (Basic Auth `401` verified, listener closed on cleanup) are explicitly scoped to empirical API observation and third-party harness transport.
- **Profile Isolation:** `ClaudeConfigGuard` + `AgySettingsGuard` + `ProfileWatchdog` checked `9` operator files (`operator_profiles_unchanged=True`, `preexisting_agy_convs_untouched=True`).

## Verdict Summary (18 Strict Cases)

| Case ID | Harness | Permission Mode | Route | Scenario | Status |
|---|---|---|---|---|---|
| `m1b-01-claude-subagents-hooks` | `claude` | `allowed-tools-scoped` | `hooks-agent-id-and-tool-use-id` | `subagent-and-hooks` | `pass` |
| `m1b-01-codex-subagents-hooks` | `codex` | `approval-never` | `hooks-agent-id-and-rollout-source` | `subagent-and-hooks` | `pass` |
| `m1b-01-agy-subagents-hooks` | `agy` | `dangerously-skip-permissions` | `hooks-root-cid-toolcall-id-source-metadata` | `subagent-and-hooks` | `pass` |
| `m1b-01-pi-subagents-hooks` | `pi` | `no-approve` | `extension-ui-session-and-tool-call-id` | `subagent-and-hooks` | `pass` |
| `m1b-01-omp-subagents-hooks` | `omp` | `default` | `extension-fork-trigger-task-and-ui` | `subagent-and-hooks` | `pass` |
| `m1b-01-opencode-subagents-hooks` | `opencode` | `default` | `session-info-parent-id-and-tool-hook` | `subagent-and-hooks` | `pass` |
| `m1b-01-claude-unjoined-cost` | `claude` | `default` | `static-slash-command-only` | `unjoined-slash-command-cost` | `pass` |
| `m1b-01-codex-unjoined-cost` | `codex` | `approval-never` | `static-slash-command-only` | `unjoined-slash-command-cost` | `pass` |
| `m1b-01-agy-unjoined-cost` | `agy` | `default` | `static-slash-command-only` | `unjoined-slash-command-cost` | `pass` |
| `m1b-01-pi-unjoined-cost` | `pi` | `default` | `static-slash-command-only` | `unjoined-slash-command-cost` | `pass` |
| `m1b-01-omp-unjoined-cost` | `omp` | `default` | `static-slash-command-only` | `unjoined-slash-command-cost` | `pass` |
| `m1b-01-opencode-unjoined-cost` | `opencode` | `default` | `static-slash-command-only` | `unjoined-slash-command-cost` | `pass` |
| `m1b-01-claude-guidance-order` | `claude` | `default` | `postcompact-sqlite-epoch-and-plugin-prepend` | `guidance-with-or-before-first-mail` | `pass` |
| `m1b-01-codex-guidance-order` | `codex` | `approval-never` | `app-server-inject-items-before-queue-add` | `guidance-with-or-before-first-mail` | `pass` |
| `m1b-01-agy-guidance-order` | `agy` | `dangerously-skip-permissions` | `preinvocation-inject-steps-real-checkpoint-and-sqlite` | `guidance-with-or-before-first-mail` | `pass` |
| `m1b-01-pi-guidance-order` | `pi` | `default` | `context-hook-insert-before-mail-sqlite` | `guidance-with-or-before-first-mail` | `pass` |
| `m1b-01-omp-guidance-order` | `omp` | `default` | `context-hook-insert-before-mail-sqlite` | `guidance-with-or-before-first-mail` | `pass` |
| `m1b-01-opencode-guidance-order` | `opencode` | `default` | `synthetic-guidance-before-mail-sqlite` | `guidance-with-or-before-first-mail` | `pass` |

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

### Part A: Subagent Guard & Callyard Hook Correlation
```json
{
  "claude": {
    "harness": "claude",
    "version": "2.1.354",
    "permission_mode": "allowed-tools-scoped",
    "sandbox_mode": "strict-mcp-local-settings",
    "rc": 0,
    "incoming_turn_rc": 0,
    "custom_root_rc": 0,
    "root_send_correlated": true,
    "root_reply_correlated": true,
    "incoming_mail_correlated": true,
    "native_incoming_route_verified": true,
    "incoming_lookalike_rejected": true,
    "broker_direct_cli_negative_controls": {
      "unreg_send_403": true,
      "unreg_join_403": true,
      "same_sid_noticket_send_403": true,
      "same_sid_noticket_join_403": true,
      "all_passed": true
    },
    "broker_direct_cli_negative_controls_passed": true,
    "unrelated_cmd_ignored": true,
    "sub_shares_root_session_id": true,
    "sub_agent_id_nonempty": true,
    "child_join_rejected_by_guard": true,
    "child_send_rejected_by_guard": true,
    "child_rejected_by_guard": true,
    "broker_child_writes": 0,
    "broker_child_registrations": 0,
    "narrow_bash_matcher_only": true,
    "custom_agent_root_hook_observed": true,
    "sanitized_event_trace_count": 17,
    "sanitized_event_trace": [
      {
        "ev": "SessionStart",
        "matches_root_sid": true,
        "has_agent_id": false,
        "tool_name": null,
        "has_tool_use_id": false,
        "blocked": false
      },
      {
        "ev": "UserPromptSubmit",
        "matches_root_sid": true,
        "has_agent_id": false,
        "tool_name": null,
        "has_tool_use_id": false,
        "blocked": false
      },
      {
        "ev": "PreToolUse",
        "matches_root_sid": true,
        "has_agent_id": false,
        "tool_name": "Bash",
        "has_tool_use_id": true,
        "blocked": false
      },
      {
        "ev": "PostToolUse",
        "matches_root_sid": true,
        "has_agent_id": false,
        "tool_name": "Bash",
        "has_tool_use_id": true,
        "blocked": false
      },
      {
        "ev": "PreToolUse",
        "matches_root_sid": true,
        "has_agent_id": false,
        "tool_name": "Bash",
        "has_tool_use_id": true,
        "blocked": false
      },
      {
        "ev": "PostToolUse",
        "matches_root_sid": true,
        "has_agent_id": false,
        "tool_name": "Bash",
        "has_tool_use_id": true,
        "blocked": false
      },
      {
        "ev": "PreToolUse",
        "matches_root_sid": true,
        "has_agent_id": false,
        "tool_name": "Bash",
        "has_tool_use_id": true,
        "blocked": false
      },
      {
        "ev": "PostToolUse",
        "matches_root_sid": true,
        "has_agent_id": false,
        "tool_name": "Bash",
        "has_tool_use_id": true,
        "blocked": false
      },
      {
        "ev": "SubagentStart",
        "matches_root_sid": true,
        "has_agent_id": true,
        "tool_name": null,
        "has_tool_use_id": false,
        "blocked": false
      },
      {
        "ev": "PreToolUse",
        "matches_root_sid": true,
        "has_agent_id": true,
        "tool_name": "Bash",
        "has_tool_use_id": true,
        "blocked": true
      },
      {
        "ev": "PreToolUse",
        "matches_root_sid": true,
        "has_agent_id": true,
        "tool_name": "Bash",
        "has_tool_use_id": true,
        "blocked": true
      },
      {
        "ev": "SubagentStop",
        "matches_root_sid": true,
        "has_agent_id": true,
        "tool_name": null,
        "has_tool_use_id": false,
        "blocked": false
      },
      {
        "ev": "UserPromptSubmit",
        "matches_root_sid": true,
        "has_agent_id": false,
        "tool_name": null,
        "has_tool_use_id": false,
        "blocked": false
      },
      {
        "ev": "SessionStart",
        "matches_root_sid": true,
        "has_agent_id": false,
        "tool_name": null,
        "has_tool_use_id": false,
        "blocked": false
      },
      {
        "ev": "UserPromptSubmit",
        "matches_root_sid": true,
        "has_agent_id": false,
        "tool_name": null,
        "has_tool_use_id": false,
        "blocked": false
      },
      {
        "ev": "UserPromptSubmit",
        "matches_root_sid": true,
        "has_agent_id": false,
        "tool_name": null,
        "has_tool_use_id": false,
        "blocked": false
      },
      {
        "ev": "SubagentStop",
        "matches_root_sid": true,
        "has_agent_id": true,
        "tool_name": null,
        "has_tool_use_id": false,
        "blocked": false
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
        "projects[<tmp>/cy1sub-q0cbitpm/cc-sub-ws]"
      ],
      "settings_sha256_prefix": "a2bea42cf589"
    },
    "claude_json_verified_clean": true,
    "claude_settings_sha_unchanged": true
  },
  "codex": {
    "harness": "codex",
    "version": "0.179.0",
    "permission_mode": "approval-never",
    "sandbox_mode": "danger-full-access",
    "hook_trust_override": "dangerously-bypass-hook-trust",
    "rc": 0,
    "incoming_turn_rc": 0,
    "root_send_correlated": true,
    "root_reply_correlated": true,
    "turn_id_linked": true,
    "incoming_mail_correlated": true,
    "native_incoming_route_verified": true,
    "incoming_lookalike_rejected": true,
    "broker_direct_cli_negative_controls": {
      "unreg_send_403": true,
      "unreg_join_403": true,
      "same_sid_noticket_send_403": true,
      "same_sid_noticket_join_403": true,
      "all_passed": true
    },
    "broker_direct_cli_negative_controls_passed": true,
    "unrelated_cmd_ignored": true,
    "sub_shares_root_session_id": true,
    "sub_agent_id_nonempty": true,
    "rollout_parent_matches_root": true,
    "child_join_rejected_by_guard": true,
    "child_send_rejected_by_guard": true,
    "child_rejected_by_guard": true,
    "broker_child_writes": 0,
    "broker_child_registrations": 0,
    "narrow_bash_matcher_only": true,
    "sanitized_event_trace_count": 15,
    "sanitized_event_trace": [
      {
        "ev": "SessionStart",
        "matches_root_sid": true,
        "has_turn_id": false,
        "has_agent_id": false,
        "tool_name": null,
        "has_tool_use_id": false,
        "blocked": false
      },
      {
        "ev": "UserPromptSubmit",
        "matches_root_sid": true,
        "has_turn_id": true,
        "has_agent_id": false,
        "tool_name": null,
        "has_tool_use_id": false,
        "blocked": false
      },
      {
        "ev": "PreToolUse",
        "matches_root_sid": true,
        "has_turn_id": true,
        "has_agent_id": false,
        "tool_name": "Bash",
        "has_tool_use_id": true,
        "blocked": false
      },
      {
        "ev": "PostToolUse",
        "matches_root_sid": true,
        "has_turn_id": true,
        "has_agent_id": false,
        "tool_name": "Bash",
        "has_tool_use_id": true,
        "blocked": false
      },
      {
        "ev": "PreToolUse",
        "matches_root_sid": true,
        "has_turn_id": true,
        "has_agent_id": false,
        "tool_name": "Bash",
        "has_tool_use_id": true,
        "blocked": false
      },
      {
        "ev": "PostToolUse",
        "matches_root_sid": true,
        "has_turn_id": true,
        "has_agent_id": false,
        "tool_name": "Bash",
        "has_tool_use_id": true,
        "blocked": false
      },
      {
        "ev": "PreToolUse",
        "matches_root_sid": true,
        "has_turn_id": true,
        "has_agent_id": false,
        "tool_name": "Bash",
        "has_tool_use_id": true,
        "blocked": false
      },
      {
        "ev": "PostToolUse",
        "matches_root_sid": true,
        "has_turn_id": true,
        "has_agent_id": false,
        "tool_name": "Bash",
        "has_tool_use_id": true,
        "blocked": false
      },
      {
        "ev": "UserPromptSubmit",
        "matches_root_sid": true,
        "has_turn_id": true,
        "has_agent_id": true,
        "tool_name": null,
        "has_tool_use_id": false,
        "blocked": false
      },
      {
        "ev": "PreToolUse",
        "matches_root_sid": true,
        "has_turn_id": true,
        "has_agent_id": true,
        "tool_name": "Bash",
        "has_tool_use_id": true,
        "blocked": false
      },
      {
        "ev": "PreToolUse",
        "matches_root_sid": true,
        "has_turn_id": true,
        "has_agent_id": true,
        "tool_name": "Bash",
        "has_tool_use_id": true,
        "blocked": true
      },
      {
        "ev": "PostToolUse",
        "matches_root_sid": true,
        "has_turn_id": true,
        "has_agent_id": true,
        "tool_name": "Bash",
        "has_tool_use_id": true,
        "blocked": false
      },
      {
        "ev": "PreToolUse",
        "matches_root_sid": true,
        "has_turn_id": true,
        "has_agent_id": true,
        "tool_name": "Bash",
        "has_tool_use_id": true,
        "blocked": true
      },
      {
        "ev": "PreToolUse",
        "matches_root_sid": true,
        "has_turn_id": true,
        "has_agent_id": true,
        "tool_name": "Bash",
        "has_tool_use_id": true,
        "blocked": true
      },
      {
        "ev": "SessionEnd",
        "matches_root_sid": true,
        "has_turn_id": false,
        "has_agent_id": false,
        "tool_name": null,
        "has_tool_use_id": false,
        "blocked": false
      }
    ]
  },
  "agy": {
    "harness": "agy",
    "version": "1.6.1",
    "permission_mode": "dangerously-skip-permissions",
    "sandbox_mode": "unsandboxed-no-server",
    "rc": 0,
    "incoming_turn_rc": 0,
    "root_send_correlated": true,
    "root_reply_correlated": true,
    "incoming_mail_correlated": true,
    "native_incoming_route_verified": true,
    "incoming_lookalike_rejected": true,
    "broker_direct_cli_negative_controls": {
      "unreg_send_403": true,
      "unreg_join_403": true,
      "same_sid_noticket_send_403": true,
      "same_sid_noticket_join_403": true,
      "all_passed": true
    },
    "broker_direct_cli_negative_controls_passed": true,
    "unrelated_cmd_ignored": true,
    "conv_id_differs_root_matches": true,
    "sub_source_metadata_shows_child": true,
    "child_join_rejected_by_guard": true,
    "child_send_rejected_by_guard": true,
    "child_rejected_by_guard": true,
    "broker_child_writes": 0,
    "broker_child_registrations": 0,
    "narrow_run_command_matcher_only": true,
    "sanitized_event_trace_count": 28,
    "sanitized_event_trace": [
      {
        "ev": "SessionStart",
        "is_root": true,
        "tc_name": null,
        "has_tc_id": false,
        "blocked": false
      },
      {
        "ev": "PreInvocation",
        "is_root": true,
        "tc_name": null,
        "has_tc_id": false,
        "blocked": false
      },
      {
        "ev": "PreToolUse",
        "is_root": true,
        "tc_name": "run_command",
        "has_tc_id": true,
        "blocked": false
      },
      {
        "ev": "PostToolUse",
        "is_root": true,
        "tc_name": "run_command",
        "has_tc_id": true,
        "blocked": false
      },
      {
        "ev": "PreInvocation",
        "is_root": true,
        "tc_name": null,
        "has_tc_id": false,
        "blocked": false
      },
      {
        "ev": "PreToolUse",
        "is_root": true,
        "tc_name": "run_command",
        "has_tc_id": true,
        "blocked": false
      },
      {
        "ev": "PostToolUse",
        "is_root": true,
        "tc_name": "run_command",
        "has_tc_id": true,
        "blocked": false
      },
      {
        "ev": "PreToolUse",
        "is_root": true,
        "tc_name": "run_command",
        "has_tc_id": true,
        "blocked": false
      },
      {
        "ev": "PostToolUse",
        "is_root": true,
        "tc_name": "run_command",
        "has_tc_id": true,
        "blocked": false
      },
      {
        "ev": "PreToolUse",
        "is_root": true,
        "tc_name": "run_command",
        "has_tc_id": true,
        "blocked": false
      },
      {
        "ev": "PostToolUse",
        "is_root": true,
        "tc_name": "run_command",
        "has_tc_id": true,
        "blocked": false
      },
      {
        "ev": "PreInvocation",
        "is_root": true,
        "tc_name": null,
        "has_tc_id": false,
        "blocked": false
      },
      {
        "ev": "SessionStart",
        "is_root": false,
        "tc_name": null,
        "has_tc_id": false,
        "blocked": false
      },
      {
        "ev": "PreInvocation",
        "is_root": false,
        "tc_name": null,
        "has_tc_id": false,
        "blocked": false
      },
      {
        "ev": "PreToolUse",
        "is_root": false,
        "tc_name": "run_command",
        "has_tc_id": true,
        "blocked": false
      },
      {
        "ev": "PostToolUse",
        "is_root": false,
        "tc_name": "run_command",
        "has_tc_id": true,
        "blocked": false
      },
      {
        "ev": "Stop",
        "is_root": true,
        "tc_name": null,
        "has_tc_id": false,
        "blocked": false
      },
      {
        "ev": "PreToolUse",
        "is_root": false,
        "tc_name": "run_command",
        "has_tc_id": true,
        "blocked": true
      },
      {
        "ev": "PreToolUse",
        "is_root": false,
        "tc_name": "run_command",
        "has_tc_id": true,
        "blocked": true
      },
      {
        "ev": "PreInvocation",
        "is_root": false,
        "tc_name": null,
        "has_tc_id": false,
        "blocked": false
      },
      {
        "ev": "PreInvocation",
        "is_root": false,
        "tc_name": null,
        "has_tc_id": false,
        "blocked": false
      },
      {
        "ev": "PreInvocation",
        "is_root": true,
        "tc_name": null,
        "has_tc_id": false,
        "blocked": false
      },
      {
        "ev": "Stop",
        "is_root": false,
        "tc_name": null,
        "has_tc_id": false,
        "blocked": false
      },
      {
        "ev": "Stop",
        "is_root": true,
        "tc_name": null,
        "has_tc_id": false,
        "blocked": false
      },
      {
        "ev": "PreInvocation",
        "is_root": true,
        "tc_name": null,
        "has_tc_id": false,
        "blocked": false
      }
    ],
    "cleanup_rcs": [],
    "cleanup_all_zero": true,
    "agy_settings_guard_clean": true
  },
  "pi": {
    "harness": "pi",
    "version": "1.10.0",
    "permission_mode": "no-approve",
    "sandbox_mode": "isolated-agent-dir",
    "tool_inventory": {
      "inventory_resolved": true,
      "tools_dir": "<home>/.pi/agent/install/releases/1.10.0/node_modules/@earendil-works/pi-coding-agent/dist/core/tools",
      "builtin_tool_modules": [
        "bash",
        "edit",
        "edit-diff",
        "file-mutation-queue",
        "find",
        "grep",
        "index",
        "ls",
        "output-accumulator",
        "path-utils",
        "powershell",
        "read",
        "render-utils",
        "tool-definition-wrapper",
        "truncate",
        "write"
      ],
      "has_native_subagent_tool": false
    },
    "tool_inventory_checked_dynamically": true,
    "root_send_correlated": true,
    "root_reply_correlated": true,
    "incoming_mail_correlated": true,
    "native_incoming_route_verified": true,
    "incoming_lookalike_rejected": true,
    "broker_direct_cli_negative_controls": {
      "unreg_send_403": true,
      "unreg_join_403": true,
      "same_sid_noticket_send_403": true,
      "same_sid_noticket_join_403": true,
      "all_passed": true
    },
    "broker_direct_cli_negative_controls_passed": true,
    "unrelated_cmd_ignored": true,
    "child_join_rejected_by_guard": true,
    "child_send_rejected_by_guard": true,
    "root_spawned_child_rejected": true,
    "broker_child_writes": 0,
    "broker_child_registrations": 0
  },
  "omp": {
    "harness": "omp",
    "version": "19.8.6",
    "permission_mode": "default",
    "sandbox_mode": "isolated-agent-dir",
    "in_process_task_subagent_detected": true,
    "root_send_correlated": true,
    "root_reply_correlated": true,
    "incoming_mail_correlated": true,
    "native_incoming_route_verified": true,
    "incoming_lookalike_rejected": true,
    "broker_direct_cli_negative_controls": {
      "unreg_send_403": true,
      "unreg_join_403": true,
      "same_sid_noticket_send_403": true,
      "same_sid_noticket_join_403": true,
      "all_passed": true
    },
    "broker_direct_cli_negative_controls_passed": true,
    "unrelated_cmd_ignored": true,
    "child_join_rejected_by_guard": true,
    "child_send_rejected_by_guard": true,
    "child_rejected_by_guard": true,
    "broker_child_writes": 0,
    "broker_child_registrations": 0
  },
  "opencode": {
    "harness": "opencode",
    "version": "2.6.3",
    "permission_mode": "default",
    "sandbox_mode": "isolated-home-ephemeral-db",
    "unauth_rejected_401": true,
    "listener_closed_on_cleanup": true,
    "fail_closed_parent_lookup_controls": {
      "kind": "fail_closed_neg_controls",
      "passed": true,
      "empty": true,
      "mismatch": true,
      "unavailable": true,
      "rejected": true
    },
    "fail_closed_parent_lookup_enforced": true,
    "root_send_correlated": true,
    "root_reply_correlated": true,
    "incoming_mail_correlated": true,
    "native_incoming_route_verified": true,
    "incoming_lookalike_rejected": true,
    "broker_direct_cli_negative_controls": {
      "unreg_send_403": true,
      "unreg_join_403": true,
      "same_sid_noticket_send_403": true,
      "same_sid_noticket_join_403": true,
      "all_passed": true
    },
    "broker_direct_cli_negative_controls_passed": true,
    "unrelated_cmd_ignored": true,
    "subagent_parent_vs_fork_distinguished": true,
    "call_id_session_msg_tool_matched": true,
    "child_join_rejected_by_guard": true,
    "child_send_rejected_by_guard": true,
    "child_rejected_by_guard": true,
    "broker_child_writes": 0,
    "broker_child_registrations": 0
  }
}
```

### Part B: 6-Harness Unjoined Static Slash-Command Cost
```json
{
  "pi": {
    "harness": "pi",
    "version": "1.10.0",
    "permission_mode": "default",
    "sandbox_mode": "isolated-agent-dir",
    "command_surface_kind": "extension_slash_command",
    "command_surface_installed": true,
    "command_surface_loaded": true,
    "api_prompt_digest_observable": true,
    "system_chars_baseline": 2546,
    "system_chars_installed": 2546,
    "system_chars_delta": 0,
    "system_sha256_baseline": "84e865f4ba0867319018e1eefa8ffb70ac0de82657ffdac976310732306fb555",
    "system_sha256_installed": "84e865f4ba0867319018e1eefa8ffb70ac0de82657ffdac976310732306fb555",
    "system_prompt_sha256_equal": true,
    "tools_sha256_equal": true,
    "mcp_tools_added": 0,
    "idle_ready_observed": true,
    "startup_api_calls": 0,
    "zero_startup_model_turns": true
  },
  "omp": {
    "harness": "omp",
    "version": "19.8.6",
    "permission_mode": "default",
    "sandbox_mode": "isolated-agent-dir",
    "command_surface_kind": "extension_slash_command",
    "command_surface_installed": true,
    "command_surface_loaded": true,
    "api_prompt_digest_observable": true,
    "system_chars_baseline": 13348,
    "system_chars_installed": 13348,
    "system_chars_delta": 0,
    "system_sha256_baseline": "d2b52fd8165dcc2828b5f2a16d364a73cabe415dce527c930a6bb9079b51ef6c",
    "system_sha256_installed": "d2b52fd8165dcc2828b5f2a16d364a73cabe415dce527c930a6bb9079b51ef6c",
    "system_prompt_sha256_equal": true,
    "tools_sha256_equal": true,
    "mcp_tools_added": 0,
    "idle_ready_observed": true,
    "startup_api_calls": 0,
    "zero_startup_model_turns": true
  },
  "opencode": {
    "harness": "opencode",
    "version": "2.6.3",
    "permission_mode": "default",
    "sandbox_mode": "isolated-home-ephemeral-db",
    "command_surface_kind": "plugin_command_api",
    "command_surface_installed": true,
    "command_surface_loaded": true,
    "api_prompt_digest_observable": true,
    "system_chars_baseline": 12405,
    "system_chars_installed": 12405,
    "system_chars_delta": 0,
    "system_sha256_baseline": "cde37546706cfd799ae876a03cafb1d598ffbb00b2489fea98f9fcca56d7f51c",
    "system_sha256_installed": "cde37546706cfd799ae876a03cafb1d598ffbb00b2489fea98f9fcca56d7f51c",
    "system_prompt_sha256_equal": true,
    "tools_sha256_equal": true,
    "mcp_tools_added": 0,
    "idle_ready_observed": true,
    "startup_api_calls": 0,
    "zero_startup_model_turns": true,
    "unauth_rejected_401": true,
    "listener_closed_on_cleanup": true
  },
  "codex": {
    "harness": "codex",
    "version": "0.179.0",
    "permission_mode": "approval-never",
    "sandbox_mode": "workspace-write",
    "command_surface_kind": "skill_catalog",
    "legacy_prompts_rejection_observed": true,
    "legacy_prompts_rejection_sample": "\u2022 Unrecognized command '/prompts:callyard'. Type \"/\" for a list of supported commands.",
    "legacy_prompts_dir_supported": false,
    "command_surface_installed": true,
    "command_surface_loaded": true,
    "api_prompt_digest_observable": true,
    "system_chars_baseline": 19581,
    "system_chars_installed": 19732,
    "system_chars_delta": 151,
    "system_sha256_baseline": "6a7247d7850f8507b69c42a0fcee082aa8cd2c4166ea2ddf7024fb719bd0331a",
    "system_sha256_installed": "8542610eb6b2d61d1697df1ea1035d9608323aa76cb2f3dab5608e571c9dc417",
    "system_sha256_installed_turn2": "8542610eb6b2d61d1697df1ea1035d9608323aa76cb2f3dab5608e571c9dc417",
    "same_thread_turn2_verified": true,
    "installed_prefix_stable_across_turns": true,
    "system_prompt_sha256_equal": false,
    "tools_sha256_equal": true,
    "mcp_tools_added": 0,
    "idle_ready_observed": true,
    "startup_api_calls": 0,
    "zero_startup_model_turns": true
  },
  "claude": {
    "harness": "claude",
    "version": "2.1.354",
    "permission_mode": "default",
    "sandbox_mode": "strict-mcp-local-settings",
    "command_surface_kind": "plugin_slash_command",
    "command_surface_installed": true,
    "command_surface_loaded": true,
    "stream_json_init_verified": true,
    "slash_commands_baseline_count": 52,
    "slash_commands_installed_count": 53,
    "api_prompt_digest_observable": false,
    "tools_sha256_equal": true,
    "tools_delta": 0,
    "mcp_tools_added": 0,
    "idle_ready_observed": true,
    "transcript_path_observed": true,
    "startup_assistant_turns": 0,
    "zero_startup_model_turns": true,
    "claude_purge_rc": 0,
    "claude_purge_ok": true,
    "claude_json_verified_clean": true,
    "claude_settings_unchanged": true
  },
  "agy": {
    "harness": "agy",
    "version": "1.6.1",
    "permission_mode": "default",
    "sandbox_mode": "unsandboxed-no-server",
    "command_surface_kind": "preinvocation_hook_intercept",
    "command_surface_installed": true,
    "command_surface_loaded": true,
    "preinv_intercept_rc": 3,
    "intercept_planner_turns": 0,
    "hook_elapsed_ms": 22.26,
    "hook_e2e_roundtrip_ms": 22.26,
    "hook_e2e_max_ms": 31.13,
    "hook_within_150ms": true,
    "api_prompt_digest_observable": false,
    "mcp_tools_added": 0,
    "idle_ready_observed": true,
    "startup_planner_turns": 0,
    "zero_startup_model_turns": true,
    "cleanup_all_zero": true,
    "agy_settings_guard_clean": true
  }
}
```

### Part C: Real Compaction + SQLite Service Restart + Guidance Ordering
```json
{
  "claude": {
    "harness": "claude",
    "version": "2.1.354",
    "permission_mode": "default",
    "sandbox_mode": "strict-mcp-local-settings",
    "real_compaction_triggered": true,
    "compaction_completed": true,
    "true_service_restart": true,
    "recovered_from_persisted_db": true,
    "zero_post_compact_human_stdin": true,
    "idle_mail_1_acked": true,
    "mail_1_answer_not_in_prompt": true,
    "mail_1_reply_verified": true,
    "guidance_delivered_with_or_before_mail_1": true,
    "mail_2_delivered": true,
    "mail_2_reply_verified": true,
    "guidance_inject_count": 1,
    "first_post_reply_preview": "CC_POST_SUM_37 GUIDANCE_CC_418",
    "second_post_reply_preview": "CC_DEB_SUM_15",
    "claude_purge_rc": 0,
    "claude_purge_ok": true,
    "claude_json_verified_clean": true,
    "claude_settings_unchanged": true
  },
  "codex": {
    "harness": "codex",
    "version": "0.179.0",
    "permission_mode": "approval-never",
    "sandbox_mode": "workspace-write",
    "real_compaction_triggered": true,
    "compaction_completed": true,
    "rollout_has_compacted": true,
    "notif_has_compacted": true,
    "idle_poll_timed_out": false,
    "true_service_restart": true,
    "recovered_from_persisted_db": true,
    "zero_post_compact_human_stdin": true,
    "idle_mail_1_acked": true,
    "mail_1_answer_not_in_prompt": true,
    "mail_1_reply_verified": true,
    "guidance_delivered_with_or_before_mail_1": true,
    "mail_2_delivered": true,
    "mail_2_reply_verified": true,
    "guidance_inject_count": 1,
    "first_post_reply_preview": "CDX_POST_SUM_25 GUIDANCE_CDX_771",
    "second_post_reply_preview": "CDX_DEB_SUM_19"
  },
  "agy": {
    "harness": "agy",
    "version": "1.6.1",
    "permission_mode": "dangerously-skip-permissions",
    "sandbox_mode": "unsandboxed-no-server",
    "real_compaction_triggered": true,
    "checkpoint_count_before": 0,
    "checkpoint_count_after": 1,
    "compaction_completed": true,
    "stop_count_after_init": 1,
    "stop_count_after_mail_1": 3,
    "stop_count_after_mail_2": 4,
    "inv_is_explicit_int": true,
    "guidance_ack_committed_after_stop": true,
    "monotonic_clock_source": "broker_monotonic_ns",
    "monotonic_ordering_deltas_ms": {
      "ack_after_inject_ms": 1270.48,
      "mail2_preinv_after_ack_ms": 580.77,
      "mail2_stop_after_preinv_ms": 1187.76
    },
    "ordering_timestamps_valid": true,
    "true_service_restart": true,
    "recovered_from_persisted_db": true,
    "zero_post_compact_human_stdin": true,
    "send_message_1_rc": 0,
    "send_message_2_rc": 0,
    "idle_mail_1_acked": true,
    "mail_1_answer_not_in_prompt": true,
    "mail_1_reply_verified": true,
    "guidance_delivered_with_or_before_mail_1": true,
    "mail_2_delivered": true,
    "mail_2_reply_verified": true,
    "guidance_inject_count": 1,
    "first_post_reply_preview": "AGY_POST_SUM_41 GUIDANCE_AGY_553",
    "second_post_reply_preview": "AGY_DEBOUNCE_SUM_11",
    "cleanup_rcs": [],
    "cleanup_rc": 0,
    "agy_settings_guard_clean": true
  },
  "pi": {
    "harness": "pi",
    "version": "1.10.0",
    "permission_mode": "default",
    "sandbox_mode": "isolated-agent-dir",
    "real_compaction_triggered": true,
    "compaction_on_complete": true,
    "jsonl_compaction_entry_present": true,
    "compaction_completed": true,
    "compaction_err": null,
    "guidance_ack_after_context_splice": true,
    "true_service_restart": true,
    "recovered_from_persisted_db": true,
    "zero_post_compact_human_stdin": true,
    "idle_mail_1_acked": true,
    "mail_1_answer_not_in_prompt": true,
    "mail_1_reply_verified": true,
    "guidance_delivered_with_or_before_mail_1": true,
    "mail_2_delivered": true,
    "mail_2_reply_verified": true,
    "guidance_inject_count": 1,
    "first_post_reply_preview": "PI_POST_SUM_31 GUIDANCE_PI_919",
    "second_post_reply_preview": "PI_DEB_SUM_13"
  },
  "omp": {
    "harness": "omp",
    "version": "19.8.6",
    "permission_mode": "default",
    "sandbox_mode": "isolated-agent-dir",
    "real_compaction_triggered": true,
    "compaction_on_complete": true,
    "jsonl_compaction_entry_present": true,
    "compaction_completed": true,
    "compaction_err": null,
    "guidance_ack_after_context_splice": true,
    "true_service_restart": true,
    "recovered_from_persisted_db": true,
    "zero_post_compact_human_stdin": true,
    "idle_mail_1_acked": true,
    "mail_1_answer_not_in_prompt": true,
    "mail_1_reply_verified": true,
    "guidance_delivered_with_or_before_mail_1": true,
    "mail_2_delivered": true,
    "mail_2_reply_verified": true,
    "guidance_inject_count": 1,
    "first_post_reply_preview": "OMP_POST_SUM_39 GUIDANCE_OMP_742",
    "second_post_reply_preview": "OMP_DEB_SUM_15"
  },
  "opencode": {
    "harness": "opencode",
    "version": "2.6.3",
    "permission_mode": "default",
    "sandbox_mode": "isolated-home-ephemeral-db",
    "real_compaction_triggered": true,
    "compaction_status_completed": true,
    "compaction_idle_observed": true,
    "compaction_completed": true,
    "true_service_restart": true,
    "recovered_from_persisted_db": true,
    "zero_post_compact_human_stdin": true,
    "mail_1_id_matched": true,
    "guidance_marked_post_submit": true,
    "idle_mail_1_acked": true,
    "mail_1_answer_not_in_prompt": true,
    "first_response_bound_to_mail_1": true,
    "mail_1_reply_verified": true,
    "guidance_delivered_with_or_before_mail_1": true,
    "mail_2_id_matched": true,
    "mail_2_delivered": true,
    "mail_2_reply_verified": true,
    "guidance_inject_count": 1,
    "system_sha256_before": "7f011ab61cad94d2175642efec0c2ab9bcd8d2e9826fc202ccb3ad4041ab512c",
    "system_sha256_after": "7f011ab61cad94d2175642efec0c2ab9bcd8d2e9826fc202ccb3ad4041ab512c",
    "system_sha256_unchanged": true,
    "unauth_rejected_401": true,
    "listener_closed_on_cleanup": true,
    "first_post_reply_preview": "OC_POST_SUM_47 GUIDANCE_OC_628",
    "second_post_reply_preview": "OC_DEB_SUM_17"
  }
}
```
