# M5.5 Live Empirical Qualification Report — Devin CLI (`devin`)

- **Run ID:** `m55-1798448894-d3fd0d`
- **Timestamp (UTC):** `2026-12-28T09:08:14Z`
- **Devin Version:** `3000.18.13`
- **Overall Status:** `PASS`
- **Operator Devin Profile Unchanged:** `True`
- **Binary SHA-256 (`target/release/callyard`):** `c2ed83f44849aabc19dc685a1fc1b6c226e87a621fb749dbf9b0d4b810f31f60`
- **Adapter SHA-256 (`crates/callyard-harnesses/src/devin.rs`):** `74b147fcc002a39167ac00bbcfd8d947943cb61975a371a7434af8a5a191cd29`
- **Plugin Hooks SHA-256 (`adapters/devin-plugin/hooks.json`):** `634ee63c909384b5e3bfef24db4f9872b65851a980b3ff5c0ebd3d1f964ffe81`
- **Probe Script SHA-256 (`probes/m5.5/live-devin-qualification.py`):** `2ad646bd90753bd356951bf647234af503cad37059bf45a98f03c09e98aba16e`

## Qualification Observations

| Check | Verified |
|---|---|
| `plugin_installed_cleanly` | `True` |
| `plugin_zero_mcp_servers` | `True` |
| `plugin_zero_always_on_rules` | `True` |
| `daemon_down_within_150ms` | `True` |
| `daemon_zero_tcp_listening_ports` | `True` |
| `sibling_distinct_session_ids` | `True` |
| `devin_sandbox_mode_verified` | `True` |
| `devin_daemon_sock_captured` | `True` |
| `devin_tmux_host_captured` | `True` |
| `joined_both_siblings` | `True` |
| `idle_delivery_and_computed_reply_verified` | `True` |
| `sandbox_uds_tcp_decoy_write_blocked` | `True` |
| `outside_sandbox_hook_relay_verified` | `True` |
| `sibling_private_mail_acl_403_verified` | `True` |
| `busy_delivery_verified` | `True` |
| `pause_held_verified` | `True` |
| `resume_released_and_delivered` | `True` |
| `click_to_focus_verified` | `True` |
| `service_restart_recovery_verified` | `True` |
| `brb_planned_restart_ready_reply_verified` | `True` |
| `subagent_blocked_affirmatively` | `True` |
| `post_compact_recorded_epoch` | `True` |
| `post_compaction_guidance_restored_and_acked` | `True` |
| `offline_held_false_not_delivered_headlessly` | `True` |
| `offline_resume_cmd_exact` | `True` |
| `operator_devin_profile_unchanged` | `True` |

- **Daemon-down fail-open hook latencies (ms):** `{'session-start': 8.5, 'pre-tool-use': 6.34}`
