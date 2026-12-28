# Milestone M5 — 6-Harness Live Qualification Matrix & Capability Table

- **Run ID:** `m5-1798437584-f0d54b`
- **Timestamp (UTC):** `2026-12-28T05:59:44Z`
- **Operator Profiles Unchanged (`ProfileWatchdog`):** `True`
- **Binary SHA-256 (`target/release/callyard`):** `e6b91cea7d519359d1e0f4927a3f31d24ccd9f51bcf48b890a2e1d44c73f5444`
- **Rust Sources SHA-256 (`crates/`):** `73fa5e8ca368e667f36cf8212b15f55d937e44faea83e45dce7bd62d257ef3ae`
- **Probe SHA-256 (`probes/m5/live-6-harness-matrix.py`):** `c5ee0e52e42fbb5fc9cd3cb9546e59e7732d017691a2e1d939b477a5b25d93a5`

## Requalified Harness Versions

| Harness | Qualified Version | Runtime / Binary |
|---|---|---|
| `claude` | `2.1.358 (Claude Code)` | Native Mach-O (`in-session-plugin` + `hook.sock`) |
| `codex` | `codex-cli 0.180.0` | Native Mach-O (`app-server` WS-over-UDS + `PreToolUse` UDS relay) |
| `agy` | `1.6.4` | Native Mach-O (shipped `adapters/agy-plugin` + RAM-only `AgyCredentialVault` + `agentapi`) |
| `pi` | `1.12.0` | Managed Node runtime (`adapters/pi-extension` over `plugin.sock`) |
| `omp` | `omp/19.8.14` | Native Mach-O (`adapters/omp-extension` over `plugin.sock`) |
| `opencode` | `opencode v2.6.7` | Native Mach-O (`adapters/opencode-plugin` over `plugin.sock`) |

## Full 6-Harness Capability Table (`accepted` / `approval_pending` / `visible` / `next_turn` / `inbox_only`)

> **Badge Legend:** `[M5-LIVE]` = measured live against the recorded current harness version in this run; `[M5-RUST-INT]` = verified by end-to-end Rust daemon/UDS integration tests in `crates/callyard-daemon/tests/m5_harnesses.rs` (e.g., LS-level `agy` sidecar bridge, which `agy` discovers under `~/.gemini/` rather than workspace `.agents/plugins/`); `[M1b/M2b/M4-BASELINE]` = prior-milestone live baseline retained for unchanged harness behaviors.

| Harness | Qualified Version | Live Idle Push (`accepted`) | Live Busy Delivery | Approval Hold (`approval_pending`) | Active Viewport & Slash (`visible`) | Next-Turn Fallback (`next_turn`) | Offline (`inbox_only`) | Subagent Guard | `/clear` Reclaim | Unjoined Static Cost |
|---|---|---|---|---|---|---|---|---|---|---|
| `claude` | `2.1.358 (Claude Code)` | [M5-LIVE] PASS ($.prompt.submit + ticketed CC_LIVE_221; retries=1) | [M2b-BASELINE] Queued busy turns | [M4-BASELINE] `PermissionRequest` -> `waiting_approval` | [M2b-BASELINE] Native viewport + `/callyard` | [M2b-BASELINE] `UserPromptSubmit` correlation | [M2b-BASELINE] SQLite inbox | [M1b/M2b-BASELINE] `agent_id == None` | [M1b/M2b-BASELINE] Same-PID `SessionEnd(clear)` + `SessionStart(clear)` | [M5-LIVE] Static `/callyard` (177 B), 0 parsed MCP servers, 0 unjoined startup turns |
| `codex` | `codex-cli 0.180.0` | [M5-LIVE] PASS (app-server WS push + relayed CDX_LIVE_224; retries=1) | [M2b-BASELINE] Server queue | [M4-BASELINE] Approval tracking | [M2b-BASELINE] Native viewport | [M2b-BASELINE] Broker queue reconciliation | [M2b-BASELINE] SQLite inbox | [M1b/M2b-BASELINE] `agent_id == None` + rollout `source` | [M1b-BASELINE] No automatic reclaim (`ADR-0010`) | [M5-LIVE] `.agents/skills/callyard/SKILL.md` (319 chars), 0 parsed MCP servers; [M1b-BASELINE] cache-stable across turns |
| `agy` | `1.6.4` | [M5-LIVE] PASS (agy-direct RAM vault) + PASS (reply) + PASS (peer round-trip); [M5-RUST-INT] `agy-sc` LS sidecar | [M5-LIVE] PASS (overlap pre/post-tool + AGYBUSY_143) | N/A (no native approval-wait hook; [M5-LIVE] PASS (pause/hold)) | [M5-LIVE] PASS (Stop:SYSTEM_MESSAGE) + TUI `silent_system_message_wake_no_title_banner` + PASS (/callyard 0-token) | [M5-LIVE] PASS (last_error visible) + PASS (1-env AGYFB_323) | [M5-LIVE] PASS (stored + exact agy --resume) | [M5-LIVE] PASS (PreToolUse child cid denied) + PASS (ACL 403) | N/A (no automatic reclaim per `ADR-0010`); [M5-LIVE] PASS (/clear unjoined) + PASS (2-win fence) | [M5-LIVE] `SKILL.md` (791 chars), 0 validated MCP servers, PASS (no stale slash replay) |
| `pi` | `1.12.0` | [M5-LIVE] PASS (pi.sendMessage) + PASS (reply) + PASS (pi->omp peer) | [M5-LIVE] PASS (working overlap + PI_BUSY_42) | N/A (no native approval-wait hook; [M5-LIVE] PASS (pause)+PASS (resume)) | [M5-LIVE] PASS (callyard-mail+message_start) + PASS (live /callyard (context-stripped)) | N/A (live push primary; [M5-LIVE] PASS (guidance before Mail #1)) | [M5-LIVE] PASS (stored + exact pi --session) | [M5-LIVE] PASS (-p --no-session denied) + PASS (ACL 403) | [M5-LIVE] PASS (open-win blocked) + PASS (live HTTP /observer-end + /new reclaim) | [M5-LIVE] `pi.registerCommand` (1), 0 unjoined startup turns, 0 prompt mutations, 0 MCP/tools; [M1b-BASELINE] API `system_sha256` delta=0 |
| `omp` | `omp/19.8.14` | [M5-LIVE] PASS (pi.sendMessage + reply) + PASS (omp->oc peer) | [M5-LIVE] PASS (working overlap + OMP_BUSY_56) | N/A (no native approval-wait hook; [M5-LIVE] PASS (pause)+PASS (resume)) | [M5-LIVE] PASS (callyard-mail+message_start) + PASS (live /callyard (context-stripped)) | N/A (live push primary; [M5-LIVE] PASS (guidance before Mail #1)) | [M5-LIVE] PASS (stored + exact omp --resume) | [M5-LIVE] PASS (same-PID task denied) + PASS (ACL 403) | [M5-LIVE] PASS (2nd-win autofork unjoined) + PASS (/new reclaim) | [M5-LIVE] `pi.registerCommand` (1), 0 unjoined startup turns, 0 prompt mutations, 0 MCP/tools; [M1b-BASELINE] API `system_sha256` delta=0 |
| `opencode` | `opencode v2.6.7` | [M5-LIVE] PASS (ctx.session.synthetic + reply) + PASS (svc-only restart) | [M5-LIVE] PASS (working overlap + OC_BUSY_54) | N/A (no native approval-wait hook; [M5-LIVE] PASS (pause)+PASS (resume)) | [M5-LIVE] PASS (msg_01cy+context) + PASS (/callyard non-waking resume:false (not context-stripped)) + PASS (err visible) | N/A (live push primary; [M5-LIVE] PASS (pre-Mail#1 guidance)+PASS (debounced)) | [M5-LIVE] PASS (stored + exact opencode --session) | [M5-LIVE] PASS (exact parentID denial) + PASS (ACL 403) | [M5-LIVE] PASS (fresh session unjoined) + PASS (fork excluded) + PASS (2-win obs-* fence) | [M5-LIVE] `command.transform` (PASS (registered)), 0 prompt mutations, 0 MCP/tools; [M1b-BASELINE] API `system_sha256` delta=0 |

## Live Case Verdicts

### `m5-live-pi-full-matrix` — `PASS`

- **Harness:** `pi` (`1.12.0`)
```json
{
  "agy_hooks_json_sha256": "076b1d0c61d25a880a2aa255a5c4737a9327cb0f2440866b5162fe82f9e68d1a",
  "agy_plugin_json_sha256": "da4321b06f2a44b4da0da327ab110fa0b136d72365e2efd41088fcecfec6c9e4",
  "agy_sidecar_json_sha256": "94e9bebea3258b944966be4b06177a15f8623334c7da9b6e2eceab5a5cad1cb3",
  "agy_skill_md_sha256": "5e4eea99dc13e33ccdddae8555449b40c5a71478ffa48222e7eca3c9b5e9df77",
  "brb_planned_restart_resume_note_handback": true,
  "busy_delivery_verified": true,
  "callyard_bin_sha256": "e6b91cea7d519359d1e0f4927a3f31d24ccd9f51bcf48b890a2e1d44c73f5444",
  "clear_new_reclaim_verified": true,
  "click_to_focus_verified": true,
  "idle_delivery_accepted": true,
  "incoming_hook_correlated": true,
  "joined_ok": true,
  "live_slash_command_verified": true,
  "m5_common_sha256": "01c9757ce53059c156220659c7a4358001cd766737a5303652c4dda0d2dc35de",
  "offline_resume_cmd_fallback": true,
  "omp_extension_core_sha256": "7d65dc81cb319770571361a8371efaa7f297f394d56f29f51d66dce65621a6b9",
  "omp_extension_index_sha256": "a1ecb1f960a766934e8e1642288ee75963cbe0af13fcd0c5f597162d1fec8f8b",
  "opencode_plugin_core_sha256": "cc503a8a13810882128133d11651480a521c801db01749633e80b15d3af08fee",
  "opencode_plugin_index_sha256": "7be8f64fe125f458aa2c465534ddbc2b4083a0476bff187204bae77e17f02038",
  "operator_gating_denied_live": true,
  "operator_profiles_unchanged": true,
  "outgoing_tool_call_correlated": true,
  "pause_held_verified": true,
  "pi_extension_core_sha256": "9842304e35631f19f60bb8d89e79471e7df4213a092e65d8d576f9145b92eda7",
  "pi_extension_index_sha256": "f5918c1cd77b58de9c8178a9e07b9a4e4862eeac71b4916355b45ae3bbc4d76c",
  "pi_node_executable_verified_live": true,
  "pi_tmux_host_captured": true,
  "post_compaction_guidance_restored_and_acked": true,
  "probe_script_sha256": "c5ee0e52e42fbb5fc9cd3cb9546e59e7732d017691a2e1d939b477a5b25d93a5",
  "resume_released_and_delivered": true,
  "run_id": "m5-1798437584-f0d54b",
  "rust_sources_sha256": "73fa5e8ca368e667f36cf8212b15f55d937e44faea83e45dce7bd62d257ef3ae",
  "service_restart_recovery_verified": true,
  "subagent_worker_rejected_affirmatively": true,
  "ticketed_reply_verified": true,
  "timestamp_utc": "2026-12-28T05:59:44Z",
  "two_window_live_observer_switch_detach_unblocks_reclaim": true,
  "two_window_reclaim_blocked_while_second_window_open": true,
  "two_window_single_receiver_fence": true
}
```

### `m5-live-omp-full-matrix` — `PASS`

- **Harness:** `omp` (`omp/19.8.14`)
```json
{
  "agy_hooks_json_sha256": "076b1d0c61d25a880a2aa255a5c4737a9327cb0f2440866b5162fe82f9e68d1a",
  "agy_plugin_json_sha256": "da4321b06f2a44b4da0da327ab110fa0b136d72365e2efd41088fcecfec6c9e4",
  "agy_sidecar_json_sha256": "94e9bebea3258b944966be4b06177a15f8623334c7da9b6e2eceab5a5cad1cb3",
  "agy_skill_md_sha256": "5e4eea99dc13e33ccdddae8555449b40c5a71478ffa48222e7eca3c9b5e9df77",
  "brb_planned_restart_resume_note_handback": true,
  "busy_delivery_verified": true,
  "callyard_bin_sha256": "e6b91cea7d519359d1e0f4927a3f31d24ccd9f51bcf48b890a2e1d44c73f5444",
  "clear_new_reclaim_verified": true,
  "click_to_focus_verified": true,
  "idle_delivery_and_ticketed_reply": true,
  "in_process_task_subagent_blocked_affirmatively": true,
  "incoming_hook_correlated": true,
  "joined_ok": true,
  "live_slash_command_verified": true,
  "m5_common_sha256": "01c9757ce53059c156220659c7a4358001cd766737a5303652c4dda0d2dc35de",
  "offline_resume_cmd_fallback": true,
  "omp_extension_core_sha256": "7d65dc81cb319770571361a8371efaa7f297f394d56f29f51d66dce65621a6b9",
  "omp_extension_index_sha256": "a1ecb1f960a766934e8e1642288ee75963cbe0af13fcd0c5f597162d1fec8f8b",
  "omp_registered_and_tmux_host_captured": true,
  "omp_second_window_autofork_stays_unjoined": true,
  "opencode_plugin_core_sha256": "cc503a8a13810882128133d11651480a521c801db01749633e80b15d3af08fee",
  "opencode_plugin_index_sha256": "7be8f64fe125f458aa2c465534ddbc2b4083a0476bff187204bae77e17f02038",
  "operator_gating_denied_live": true,
  "operator_profiles_unchanged": true,
  "outgoing_tool_call_correlated": true,
  "pause_held_verified": true,
  "pi_extension_core_sha256": "9842304e35631f19f60bb8d89e79471e7df4213a092e65d8d576f9145b92eda7",
  "pi_extension_index_sha256": "f5918c1cd77b58de9c8178a9e07b9a4e4862eeac71b4916355b45ae3bbc4d76c",
  "post_compaction_guidance_restored_and_acked": true,
  "probe_script_sha256": "c5ee0e52e42fbb5fc9cd3cb9546e59e7732d017691a2e1d939b477a5b25d93a5",
  "resume_released_and_delivered": true,
  "run_id": "m5-1798437584-f0d54b",
  "rust_sources_sha256": "73fa5e8ca368e667f36cf8212b15f55d937e44faea83e45dce7bd62d257ef3ae",
  "service_restart_recovery_verified": true,
  "timestamp_utc": "2026-12-28T05:59:44Z",
  "two_window_single_receiver_fence": true
}
```

### `m5-live-opencode-full-matrix` — `PASS`

- **Harness:** `opencode` (`opencode v2.6.7`)
```json
{
  "agy_hooks_json_sha256": "076b1d0c61d25a880a2aa255a5c4737a9327cb0f2440866b5162fe82f9e68d1a",
  "agy_plugin_json_sha256": "da4321b06f2a44b4da0da327ab110fa0b136d72365e2efd41088fcecfec6c9e4",
  "agy_sidecar_json_sha256": "94e9bebea3258b944966be4b06177a15f8623334c7da9b6e2eceab5a5cad1cb3",
  "agy_skill_md_sha256": "5e4eea99dc13e33ccdddae8555449b40c5a71478ffa48222e7eca3c9b5e9df77",
  "all_opencode_servers_unauth_401": true,
  "brb_planned_restart_resume_note_handback": true,
  "busy_delivery_verified": true,
  "callyard_bin_sha256": "e6b91cea7d519359d1e0f4927a3f31d24ccd9f51bcf48b890a2e1d44c73f5444",
  "click_to_focus_verified": true,
  "deterministic_synthetic_id_and_correlation": true,
  "fork_excluded_and_unjoined": true,
  "joined_ok": true,
  "live_slash_command_verified": true,
  "live_slash_error_visible_verified": true,
  "m5_common_sha256": "01c9757ce53059c156220659c7a4358001cd766737a5303652c4dda0d2dc35de",
  "offline_resume_cmd_fallback": true,
  "omp_extension_core_sha256": "7d65dc81cb319770571361a8371efaa7f297f394d56f29f51d66dce65621a6b9",
  "omp_extension_index_sha256": "a1ecb1f960a766934e8e1642288ee75963cbe0af13fcd0c5f597162d1fec8f8b",
  "opencode_broker_state_idle_after_turn": true,
  "opencode_guidance_debounced_mail_2": true,
  "opencode_new_session_isolated_unjoined": true,
  "opencode_plugin_core_sha256": "cc503a8a13810882128133d11651480a521c801db01749633e80b15d3af08fee",
  "opencode_plugin_index_sha256": "7be8f64fe125f458aa2c465534ddbc2b4083a0476bff187204bae77e17f02038",
  "opencode_registered_and_tmux_host_captured": true,
  "operator_gating_denied_live": true,
  "operator_profiles_unchanged": true,
  "outgoing_tool_call_correlated": true,
  "pause_held_verified": true,
  "pi_extension_core_sha256": "9842304e35631f19f60bb8d89e79471e7df4213a092e65d8d576f9145b92eda7",
  "pi_extension_index_sha256": "f5918c1cd77b58de9c8178a9e07b9a4e4862eeac71b4916355b45ae3bbc4d76c",
  "probe_script_sha256": "c5ee0e52e42fbb5fc9cd3cb9546e59e7732d017691a2e1d939b477a5b25d93a5",
  "restart_recovery_and_compaction_guidance_on_mail_1": true,
  "resume_released_and_delivered": true,
  "run_id": "m5-1798437584-f0d54b",
  "rust_sources_sha256": "73fa5e8ca368e667f36cf8212b15f55d937e44faea83e45dce7bd62d257ef3ae",
  "serve_1_port_closed": true,
  "serve_2_port_closed": true,
  "service_restart_recovery_verified": true,
  "slash_command_registered_zero_mcp": true,
  "subagent_parent_id_blocked_affirmatively": true,
  "synthetic_delivery_and_ticketed_reply": true,
  "third_party_serve_unauth_401": true,
  "timestamp_utc": "2026-12-28T05:59:44Z",
  "two_window_single_receiver_fence": true
}
```

### `m5-live-agy-full-matrix` — `PASS`

- **Harness:** `agy` (`1.6.4`)
```json
{
  "agy_brb_planned_restart_resume_note_handback": true,
  "agy_clear_fresh_session_unjoined": true,
  "agy_compaction_checkpoint_guidance_restored_and_acked": true,
  "agy_cross_harness_peer_roundtrip_replied": true,
  "agy_csrf_absent_from_sqlite": true,
  "agy_db_safe_cleanup_all_zero": true,
  "agy_hook_max_ms": 111.83,
  "agy_hook_within_150ms": true,
  "agy_hooks_json_sha256": "076b1d0c61d25a880a2aa255a5c4737a9327cb0f2440866b5162fe82f9e68d1a",
  "agy_joined_ok": true,
  "agy_live_agentapi_push_accepted": true,
  "agy_live_reply_verified": true,
  "agy_no_stale_slash_replay_on_agentapi_wakeup": true,
  "agy_plugin_json_sha256": "da4321b06f2a44b4da0da327ab110fa0b136d72365e2efd41088fcecfec6c9e4",
  "agy_plugin_validate_strict_passed": true,
  "agy_preexisting_conversations_intact": true,
  "agy_preserved_ambiguous_cids": [],
  "agy_pretool_ticket_minted_live": true,
  "agy_private_mail_acl_403_verified": true,
  "agy_service_restart_recovery_verified": true,
  "agy_session_registered_via_shipped_plugin": true,
  "agy_settings_guard_clean": true,
  "agy_shipped_plugin_loaded_verbatim": true,
  "agy_sidecar_json_sha256": "94e9bebea3258b944966be4b06177a15f8623334c7da9b6e2eceab5a5cad1cb3",
  "agy_skill_md_sha256": "5e4eea99dc13e33ccdddae8555449b40c5a71478ffa48222e7eca3c9b5e9df77",
  "agy_stop_system_message_correlated": true,
  "agy_subagent_blocked_affirmatively": true,
  "agy_tmux_host_captured": true,
  "agy_tui_pane_inspected_after_push": true,
  "agy_tui_rendered_wake_response": true,
  "agy_tui_title_banner_behavior": "silent_system_message_wake_no_title_banner",
  "agy_two_window_single_receiver_fence": true,
  "busy_delivery_verified": true,
  "callyard_bin_sha256": "e6b91cea7d519359d1e0f4927a3f31d24ccd9f51bcf48b890a2e1d44c73f5444",
  "click_to_focus_verified": true,
  "daemon_down_fail_open_ms": 7.56,
  "daemon_down_within_150ms": true,
  "durable_single_envelope_fallback_reached_model_and_confirmed": true,
  "live_push_failure_kept_visible": true,
  "m5_common_sha256": "01c9757ce53059c156220659c7a4358001cd766737a5303652c4dda0d2dc35de",
  "offline_resume_cmd_fallback": true,
  "omp_extension_core_sha256": "7d65dc81cb319770571361a8371efaa7f297f394d56f29f51d66dce65621a6b9",
  "omp_extension_index_sha256": "a1ecb1f960a766934e8e1642288ee75963cbe0af13fcd0c5f597162d1fec8f8b",
  "opencode_plugin_core_sha256": "cc503a8a13810882128133d11651480a521c801db01749633e80b15d3af08fee",
  "opencode_plugin_index_sha256": "7be8f64fe125f458aa2c465534ddbc2b4083a0476bff187204bae77e17f02038",
  "operator_gating_denied_live": true,
  "operator_profiles_unchanged": true,
  "outgoing_tool_call_correlated": true,
  "pause_held_verified": true,
  "pi_extension_core_sha256": "9842304e35631f19f60bb8d89e79471e7df4213a092e65d8d576f9145b92eda7",
  "pi_extension_index_sha256": "f5918c1cd77b58de9c8178a9e07b9a4e4862eeac71b4916355b45ae3bbc4d76c",
  "preinvocation_slash_joined_zero_token_intercept": true,
  "preinvocation_slash_rc": 3,
  "preinvocation_slash_unjoined_acl_intercept": true,
  "probe_script_sha256": "c5ee0e52e42fbb5fc9cd3cb9546e59e7732d017691a2e1d939b477a5b25d93a5",
  "run_id": "m5-1798437584-f0d54b",
  "rust_sources_sha256": "73fa5e8ca368e667f36cf8212b15f55d937e44faea83e45dce7bd62d257ef3ae",
  "timestamp_utc": "2026-12-28T05:59:44Z"
}
```

### `m5-live-six-harness-cross-delivery-and-requalification` — `PASS`

- **Harness:** `all-6` (`callyard=callyard 0.1.0-dev; claude=2.1.358 (Claude Code); codex=codex-cli 0.180.0; agy=1.6.4; pi=1.12.0; omp=omp/19.8.14; opencode=opencode v2.6.7`)
```json
{
  "agy_hooks_json_sha256": "076b1d0c61d25a880a2aa255a5c4737a9327cb0f2440866b5162fe82f9e68d1a",
  "agy_plugin_json_sha256": "da4321b06f2a44b4da0da327ab110fa0b136d72365e2efd41088fcecfec6c9e4",
  "agy_sidecar_json_sha256": "94e9bebea3258b944966be4b06177a15f8623334c7da9b6e2eceab5a5cad1cb3",
  "agy_skill_md_sha256": "5e4eea99dc13e33ccdddae8555449b40c5a71478ffa48222e7eca3c9b5e9df77",
  "all_hooks_daemon_down_within_150ms": true,
  "callyard_bin_sha256": "e6b91cea7d519359d1e0f4927a3f31d24ccd9f51bcf48b890a2e1d44c73f5444",
  "claude_config_guard_clean": true,
  "claude_requal_proof": {
    "autonomous_computed": true,
    "idle_verified_before_send": true,
    "in_reply_to_matched": true,
    "native_route_matched": true,
    "retries_used": 1,
    "ticket_consumed_for_reply": true
  },
  "claude_upgraded_live_idle_push_and_reply": true,
  "claude_upgraded_live_requalified": true,
  "codex_profile_guard_clean": true,
  "codex_requal_proof": {
    "autonomous_computed": true,
    "idle_verified_before_send": true,
    "in_reply_to_matched": true,
    "native_route_matched": true,
    "relay_matched_reply": true,
    "retries_used": 1
  },
  "codex_upgraded_live_idle_push_and_reply": true,
  "codex_upgraded_live_requalified": true,
  "daemon_down_fail_open_ms": {
    "agy": 8.32,
    "claude": 7.62,
    "codex": 7.4
  },
  "daemon_down_used_real_callyard_command": true,
  "daemon_zero_tcp_listening_ports": true,
  "live_cross_harness_omp_to_opencode_roundtrip_replied": true,
  "live_cross_harness_pi_to_omp_roundtrip_replied": true,
  "m5_common_sha256": "01c9757ce53059c156220659c7a4358001cd766737a5303652c4dda0d2dc35de",
  "omp_extension_core_sha256": "7d65dc81cb319770571361a8371efaa7f297f394d56f29f51d66dce65621a6b9",
  "omp_extension_index_sha256": "a1ecb1f960a766934e8e1642288ee75963cbe0af13fcd0c5f597162d1fec8f8b",
  "omp_private_mail_acl_403_verified": true,
  "opencode_cross_server_auth_401_and_port_closed": true,
  "opencode_plugin_core_sha256": "cc503a8a13810882128133d11651480a521c801db01749633e80b15d3af08fee",
  "opencode_plugin_index_sha256": "7be8f64fe125f458aa2c465534ddbc2b4083a0476bff187204bae77e17f02038",
  "opencode_private_mail_acl_403_verified": true,
  "operator_profiles_unchanged": true,
  "operator_watch_snapshot_works": true,
  "pi_extension_core_sha256": "9842304e35631f19f60bb8d89e79471e7df4213a092e65d8d576f9145b92eda7",
  "pi_extension_index_sha256": "f5918c1cd77b58de9c8178a9e07b9a4e4862eeac71b4916355b45ae3bbc4d76c",
  "private_mail_acl_403_verified": true,
  "probe_script_sha256": "c5ee0e52e42fbb5fc9cd3cb9546e59e7732d017691a2e1d939b477a5b25d93a5",
  "run_id": "m5-1798437584-f0d54b",
  "rust_sources_sha256": "73fa5e8ca368e667f36cf8212b15f55d937e44faea83e45dce7bd62d257ef3ae",
  "timestamp_utc": "2026-12-28T05:59:44Z",
  "ts_adapter_stalled_hook_hits": {
    "omp": {
      "context_stalled": 1,
      "session_start_20mb_stalled": 1,
      "tool_call_stalled": 1,
      "tool_result_stalled": 1
    },
    "opencode": {
      "context_stalled": 1,
      "execute_after_stalled": 1,
      "execute_before_stalled": 1,
      "hello_stalled": 1,
      "record_compaction_stalled": 1
    },
    "pi": {
      "context_stalled": 1,
      "session_start_20mb_stalled": 1,
      "tool_call_stalled": 1,
      "tool_result_stalled": 1
    }
  },
  "ts_adapter_stalled_hook_ms": {
    "omp": {
      "context_stalled": 121.36,
      "session_start_20mb_stalled": 123.14,
      "tool_call_stalled": 119.92,
      "tool_call_unrelated_20mb": 0.05,
      "tool_result_stalled": 121.81
    },
    "opencode": {
      "context_stalled": 120.94,
      "execute_after_stalled": 120.77,
      "execute_before_stalled": 120.68,
      "hello_stalled": 123.26,
      "record_compaction_stalled": 120.62
    },
    "pi": {
      "context_stalled": 120.7,
      "session_start_20mb_stalled": 126.71,
      "tool_call_stalled": 120.33,
      "tool_result_stalled": 120.24
    }
  },
  "ts_adapter_stalled_hook_within_150ms": true,
  "unjoined_static_cost": {
    "agy_mcp_servers": 0,
    "agy_skill_chars": 791,
    "claude_command_bytes": 177,
    "claude_mcp_servers": 0,
    "claude_unjoined_startup_turns": 0,
    "codex_mcp_servers": 0,
    "codex_skill_chars": 319,
    "omp_mcp_servers": 0,
    "omp_register_command_count": 1,
    "omp_unjoined_startup_turns": 0,
    "opencode_command_registered": true,
    "opencode_mcp_servers": 0,
    "pi_mcp_servers": 0,
    "pi_register_command_count": 1,
    "pi_unjoined_startup_turns": 0,
    "ts_system_prompt_mutations": 0
  },
  "unjoined_static_cost_measured": true
}
```
