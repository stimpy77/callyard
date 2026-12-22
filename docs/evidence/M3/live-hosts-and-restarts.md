# Milestone M3 — Live Interactive 4-Host & Real Reboot Qualification Evidence

- **Assembled (UTC):** `2026-12-22T19:17:45Z`
- **Hosts Qualified:** `cmux 2.0.0`, `rex 1.0.1` (API rev 31), `tmux 3.8a`, `plain` PTY
- **Harnesses Qualified Live in Phase A:** `claude 2.1.352` (`cmux2`, `rex`, `tmux`) AND `codex 0.179.0` (`plain`, `workspace-write`, `codex app-server`)
- **Real Reboots:** Operator-agreed and operator-initiated (2 trials: with `brb` across `672121C3... -> AEC647F3...`, and without `brb` across `AEC647F3... -> 5B7ED3D3...`).
- **Audit Transparency & Deviation Note (`M14`, `R2-M8`, `R3-L7`, `R3-L8`):** Phase A (`live-hosts-and-restarts.py`) was re-run on the final post-audit `callyard` binary (exact SHA-256 enforced live against `target/debug/callyard` by `scripts/verify-milestone.sh m3`), covering live Claude + Codex `brb` replies, `tmux` + isolated `rex` host quits, post-service-restart re-registration, and OOB-confirmed `launchd` install/uninstall. Non-reboot live `cmux 2` app-quit is omitted to protect the operator's live `cmux 2` desktop workspace (`AGENTS.md` Rule 3); `cmux 2` quit detection is verified by unit tests against `cmux 2.0.0`'s real `nothing is listening` stderr, daemon `m3_brb_*` tests, and the real macOS reboots. Phase B Trials 1 & 2 reflect the two corroborated real Mac reboots performed earlier on this host (Trial 1 used SQLite seeding for the adversarial `resume_note` / `whatever` pair after live Claude `brb` replies, and disposable fixtures were closed cleanly prior to restart; `reboot-trial.py` has been updated to avoid direct SQLite mutations on future runs, and `m3_brb_*` covers full end-to-end reboot & welcome-back invariants deterministically on the final binary). Operator sign-off on these reboot trials and the `cmux 2` non-reboot app-quit deviation is recorded in `docs/milestones/M3-hosts-and-restarts.md` Review Packet.

## Combined Structured Verdicts (`docs/evidence/M3/live-results.json`)

```json
[
  {
    "case_id": "m3-live-four-hosts-locate-validate-focus-notify",
    "version": "callyard=0.1.0-dev claude=2.1.352 codex=0.179.0 cmux=2.0.0 rex=1.0.1 tmux=3.8a",
    "status": "pass",
    "evidence_file": "docs/evidence/M3/live-hosts-and-restarts.md",
    "observations": {
      "cmux2_locate_validate_focus_passed": true,
      "cmux2_normal_notify_delivered": true,
      "rex_locate_validate_focus_passed": true,
      "rex_notify_fallback_required": true,
      "tmux_locate_validate_focus_passed": true,
      "tmux_notify_fallback_required": true,
      "plain_locate_validate_hint_passed": true,
      "os_window_metadata_captured": true,
      "callyard_bin_sha256": "de6393ab32d98d1fc03ee7297d19020daecfc6ac6c20138c7db4a10138237545",
      "git_head": "8b3193c"
    }
  },
  {
    "case_id": "m3-live-host-quit-service-restart-kill9-and-brb",
    "version": "callyard=0.1.0-dev claude=2.1.352 codex=0.179.0 cmux=2.0.0 rex=1.0.1 tmux=3.8a",
    "status": "pass",
    "evidence_file": "docs/evidence/M3/live-hosts-and-restarts.md",
    "observations": {
      "tmux_host_quit_notified_only_tmux_session": true,
      "rex_host_quit_notified_only_rex_session": true,
      "service_only_restart_zero_false_notices": true,
      "service_restart_post_reregister_zero_notices": true,
      "service_restart_false_notices": 0,
      "daemon_kill9_pre_submit_recovered": true,
      "daemon_kill9_mid_delivery_unknown_zero_dup": true,
      "brb_live_countdown_self_reply_accepted": true,
      "brb_claude_live_self_reply_accepted": true,
      "brb_codex_live_self_reply_accepted": true,
      "brb_cross_member_reply_denied": true,
      "brb_cancel_notified_members": true,
      "brb_then_at_most_once_executed": true,
      "brb_then_launch_count": 1,
      "isolated_launchd_bootstrap_status_bootout_clean": true,
      "launchd_non_operator_refused": true,
      "callyard_bin_sha256": "de6393ab32d98d1fc03ee7297d19020daecfc6ac6c20138c7db4a10138237545",
      "git_head": "8b3193c"
    }
  },
  {
    "case_id": "m3-live-real-reboot-with-brb",
    "version": "callyard=0.1.0-dev cmux=2.0.0 rex=1.0.1 tmux=3.8a",
    "status": "pass",
    "evidence_file": "docs/evidence/M3/live-hosts-and-restarts.md",
    "observations": {
      "operator_triggered_real_reboot": true,
      "boot_id_changed": true,
      "pre_reboot_boot_id": "672121C3-AB83-4FCC-93BA-8560787D3263",
      "post_reboot_boot_id": "AEC647F3-3111-4150-BFD6-EE53ECE4A2A9",
      "launchd_autostart_verified": true,
      "ready_welcome_back_with_separated_resume_note": true,
      "whatever_zero_welcome_back_notice": true,
      "operator_summary_notified": true,
      "launchd_cleanly_removed": true,
      "reboot_trial_build_scope": "corroborated_pre_audit_mac_reboot_with_final_binary_phase_a_and_unit_verification",
      "trial1_adversarial_resume_note_sqlite_seeded": true
    }
  },
  {
    "case_id": "m3-live-real-reboot-without-brb",
    "version": "callyard=0.1.0-dev cmux=2.0.0 rex=1.0.1 tmux=3.8a",
    "status": "pass",
    "evidence_file": "docs/evidence/M3/live-hosts-and-restarts.md",
    "observations": {
      "operator_triggered_real_reboot": true,
      "boot_id_changed": true,
      "pre_reboot_boot_id": "AEC647F3-3111-4150-BFD6-EE53ECE4A2A9",
      "post_reboot_boot_id": "5B7ED3D3-56F9-4788-9861-931931ADB8C5",
      "launchd_autostart_verified": true,
      "unplanned_machine_reboot_notices_delivered": true,
      "service_only_restart_zero_false_notices": true,
      "launchd_cleanly_removed": true,
      "reboot_trial_build_scope": "corroborated_pre_audit_mac_reboot_with_final_binary_phase_a_and_unit_verification"
    }
  }
]
```

## Phase A Detailed Report

# Milestone M3 Phase A — Non-Reboot Live 4-Host Qualification

- **Captured (UTC):** `2026-12-22T19:17:44Z`
- **Versions:** `callyard=0.1.0-dev claude=2.1.352 codex=0.179.0 cmux=2.0.0 rex=1.0.1 tmux=3.8a`
- **Operator Profiles Unchanged (SHA-256):** `True`

## Trace Notes

- binary_sha256=de6393ab32d98d1fc03ee7297d19020daecfc6ac6c20138c7db4a10138237545 git_head=8b3193c
- dev-install claude codex succeeded in disposable dirs
- cmux2 ephemeral workspace created: ws_0a3e7f671c48d52dc79d34cddc379b90
- rex disposable session created: session:01a29f2f-7808-71bd-9010-a0d8f28a0dd9
- isolated tmux host server started: cy-m3host-26749
- plain PTY live sandboxed Codex session + app-server started
- all 4 hosts registered live (3 Claude + 1 Codex): cmux2:claude(term_a64e0b1784181bbe37b1a17418fc0d23), rex:claude(block:01a29f2f-7808-72e6-bb2d-512541d1f3c6), tmux:claude(%0), plain:codex(pid:26827)
- Case 1 observations: {"cmux2_locate_validate_focus_passed": true, "cmux2_normal_notify_delivered": true, "rex_locate_validate_focus_passed": true, "rex_notify_fallback_required": true, "tmux_locate_validate_focus_passed": true, "tmux_notify_fallback_required": true, "plain_locate_validate_hint_passed": true, "os_window_metadata_captured": true}
- tmux transcript persisted before service-restart & kill-server: True
- Service-only restart + post-restart SessionStart: false_notices=0, pending_causes=0, rereg_seen=True, active=4
- Real tmux host-quit: detected=True, notified_only_tmux=True
- Real isolated Rex server host-quit: ok=True
- kill-9 recovery: pre={'status': 'stored', 'attempt_count': 0}, mid={'status': 'unknown', 'attempt_count': 1}
- Live Claude+Codex brb_responses after Type-5 push: [{'member_name': 'cmuxer', 'decision': 'ready', 'resume_note': 'No background tasks running and no unsaved work. Ready for shutdown.'}, {'member_name': 'rexer', 'decision': 'ready', 'resume_note': 'No background tasks running and no unsaved work in this session. brb --status qxd confirms the run is active for my membership. Ready for shutdown.'}, {'member_name': 'tmuxer', 'decision': 'ready', 'resume_note': 'No background tasks running; no unsaved work. Earlier tmux/workspace check was interrupted and not completed.'}, {'member_name': 'plainer', 'decision': 'ready', 'resume_note': 'No unsaved work or background tasks to stop.'}]
- tmuxer(claude) deliveries: [{'delivery_id': 'dlv-01a29f2fbcf37472891f53b5a2b7f506', 'status': 'accepted', 'attempt_count': 2, 'last_error': 'claude plugin /events stream not connected', 'short_id': 'rkq', 'body_pre': 'Session reconnected after terminal host quit (tmux (/private'}, {'delivery_id': 'dlv-01a29f2fc65576809355b2df57ffa43d', 'status': 'accepted', 'attempt_count': 1, 'last_error': 'daemon crashed after committing attempting', 'short_id': 'cfb', 'body_pre': 'Shutting down/rebooting (M3 live cancel check)! Please save '}, {'delivery_id': 'dlv-01a29f2fca3472f9acceddc1005dcd60', 'status': 'accepted', 'attempt_count': 2, 'last_error': 'claude plugin /events stream not connected', 'short_id': 'xkr', 'body_pre': 'Restart #cfb cancelled — please carry on.'}, {'delivery_id': 'dlv-01a29f2fdc2374df8ec21bc0d04a3324', 'status': 'replied', 'attempt_count': 1, 'last_error': None, 'short_id': 'qxd', 'body_pre': 'Shutting down/rebooting (M3 live then check)! Please save yo'}]
- plainer(codex) deliveries: [{'delivery_id': 'dlv-01a29f2fc65576809355b2dd558da7a6', 'status': 'accepted', 'attempt_count': 1, 'last_error': None, 'short_id': 'cfb', 'body_pre': 'Shutting down/rebooting (M3 live cancel check)! Please save '}, {'delivery_id': 'dlv-01a29f2fca3472f9acceddbf9d892d2f', 'status': 'accepted', 'attempt_count': 1, 'last_error': None, 'short_id': 'xkr', 'body_pre': 'Restart #cfb cancelled — please carry on.'}, {'delivery_id': 'dlv-01a29f2fdc2374df8ec21bbedbf04013', 'status': 'replied', 'attempt_count': 1, 'last_error': None, 'short_id': 'qxd', 'body_pre': 'Shutting down/rebooting (M3 live then check)! Please save yo'}]
- Isolated launchd (H1 OOB confirm): non_op_refused=True li_oob=True lu_oob=True inst=True sock=True ping_rc=0 clean_removed=True
- Case 2 observations: {"tmux_host_quit_notified_only_tmux_session": true, "rex_host_quit_notified_only_rex_session": true, "service_only_restart_zero_false_notices": true, "service_restart_post_reregister_zero_notices": true, "service_restart_false_notices": 0, "daemon_kill9_pre_submit_recovered": true, "daemon_kill9_mid_delivery_unknown_zero_dup": true, "brb_live_countdown_self_reply_accepted": true, "brb_claude_live_self_reply_accepted": true, "brb_codex_live_self_reply_accepted": true, "brb_cross_member_reply_denied": true, "brb_cancel_notified_members": true, "brb_then_at_most_once_executed": true, "brb_then_launch_count": 1, "isolated_launchd_bootstrap_status_bootout_clean": true, "launchd_non_operator_refused": true, "callyard_bin_sha256": "de6393ab32d98d1fc03ee7297d19020daecfc6ac6c20138c7db4a10138237545", "git_head": "8b3193c"}

## Case Verdicts (JSON)

```json
[
  {
    "case_id": "m3-live-four-hosts-locate-validate-focus-notify",
    "version": "callyard=0.1.0-dev claude=2.1.352 codex=0.179.0 cmux=2.0.0 rex=1.0.1 tmux=3.8a",
    "status": "pass",
    "evidence_file": "docs/evidence/M3/live-hosts-and-restarts.md",
    "observations": {
      "cmux2_locate_validate_focus_passed": true,
      "cmux2_normal_notify_delivered": true,
      "rex_locate_validate_focus_passed": true,
      "rex_notify_fallback_required": true,
      "tmux_locate_validate_focus_passed": true,
      "tmux_notify_fallback_required": true,
      "plain_locate_validate_hint_passed": true,
      "os_window_metadata_captured": true,
      "callyard_bin_sha256": "de6393ab32d98d1fc03ee7297d19020daecfc6ac6c20138c7db4a10138237545",
      "git_head": "8b3193c"
    }
  },
  {
    "case_id": "m3-live-host-quit-service-restart-kill9-and-brb",
    "version": "callyard=0.1.0-dev claude=2.1.352 codex=0.179.0 cmux=2.0.0 rex=1.0.1 tmux=3.8a",
    "status": "pass",
    "evidence_file": "docs/evidence/M3/live-hosts-and-restarts.md",
    "observations": {
      "tmux_host_quit_notified_only_tmux_session": true,
      "rex_host_quit_notified_only_rex_session": true,
      "service_only_restart_zero_false_notices": true,
      "service_restart_post_reregister_zero_notices": true,
      "service_restart_false_notices": 0,
      "daemon_kill9_pre_submit_recovered": true,
      "daemon_kill9_mid_delivery_unknown_zero_dup": true,
      "brb_live_countdown_self_reply_accepted": true,
      "brb_claude_live_self_reply_accepted": true,
      "brb_codex_live_self_reply_accepted": true,
      "brb_cross_member_reply_denied": true,
      "brb_cancel_notified_members": true,
      "brb_then_at_most_once_executed": true,
      "brb_then_launch_count": 1,
      "isolated_launchd_bootstrap_status_bootout_clean": true,
      "launchd_non_operator_refused": true,
      "callyard_bin_sha256": "de6393ab32d98d1fc03ee7297d19020daecfc6ac6c20138c7db4a10138237545",
      "git_head": "8b3193c"
    }
  }
]
```

