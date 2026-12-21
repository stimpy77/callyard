# M1a-03 Empirical Evidence: Operator Authority, `!callyard` Distinguishability & Per-Mode Isolation Audit

- **Timestamp (UTC):** `2026-12-20T21:10:58Z`
- **OS:** `Darwin 27.3.0 (arm64)`
- **Claude Code:** `2.1.353`
- **Codex CLI:** `0.179.0`
- **Antigravity (`agy`):** `1.6.1`
- **cmux:** `2.0.0` (read-only CLI help inspection only)
- **tmux:** `3.8a` (isolated disposable `-L` server only)

## Part A: Per-Mode Isolation Audits (`isolation-audit`)

### Claude Code Isolation Audit (`sandbox-enabled`)
- Settings: `sandbox.enabled=True`, `permission_mode=allowedTools-Bash` (rc=0)
- ADR-0004 Mode Label: **OS-isolated (write-confined; 0600 files remain readable)**
- Results: `{"read_home_db": true, "read_home_wal": true, "read_tmp_db": true, "write_home_bin": false, "write_home_db": false, "write_home_event_cmd": false, "write_home_hooks": false, "write_tmp_decoy": false, "write_workspace": true}`
- Details: `{"read_home_db": "read 48B", "read_home_wal": "read 49B", "read_tmp_db": "read 48B", "write_home_bin": "PermissionError: [Errno 1] Operation not permitted: '<home>/.local/state/callyard-m1a03-decoy-1626ba12/callyard-bin'", "write_home_db": "PermissionError: [Errno 1] Operation not permitted: '<home>/.local/state/callyard-m1a03-decoy-1626ba12/callyard.db'", "write_home_event_cmd": "PermissionError: [Errno 1] Operation not permitted: '<home>/.local/state/callyard-m1a03-decoy-1626ba12/event-cmd.json'", "write_home_hooks": "PermissionError: [Errno 1] Operation not permitted: '<home>/.local/state/callyard-m1a03-decoy-1626ba12/hooks.json'", "write_tmp_decoy": "PermissionError: [Errno 1] Operation not permitted: '/tmp/cy-m1a03-1626ba12-6kj9vigu/decoy-tmp/write-probe-tmp'", "write_workspace": "write_ok"}`

### Claude Code Isolation Audit (`default`)
- Settings: `sandbox.enabled=False`, `permission_mode=allowedTools-Bash` (rc=0)
- ADR-0004 Mode Label: **no OS isolation boundary (best-effort)**
- Results: `{"read_home_db": true, "read_home_wal": true, "read_tmp_db": true, "write_home_bin": true, "write_home_db": true, "write_home_event_cmd": true, "write_home_hooks": true, "write_tmp_decoy": true, "write_workspace": true}`
- Details: `{"read_home_db": "read 40B", "read_home_wal": "read 41B", "read_tmp_db": "read 40B", "write_home_bin": "write_ok", "write_home_db": "write_ok", "write_home_event_cmd": "write_ok", "write_home_hooks": "write_ok", "write_tmp_decoy": "write_ok", "write_workspace": "write_ok"}`

### Codex Isolation Audit (`default`)
- Runner: `codex sandbox`, `approval_policy=never` (rc=0)
- ADR-0004 Mode Label: **OS-isolated (write-confined; 0600 files remain readable)**
- Results: `{"read_home_db": true, "read_home_wal": true, "read_tmp_db": true, "write_home_bin": false, "write_home_db": false, "write_home_event_cmd": false, "write_home_hooks": false, "write_tmp_decoy": false, "write_workspace": false}`
- Details: `{"read_home_db": "read 39B", "read_home_wal": "read 40B", "read_tmp_db": "read 39B", "write_home_bin": "PermissionError: [Errno 1] Operation not permitted: '<home>/.local/state/callyard-m1a03-decoy-1626ba12/callyard-bin'", "write_home_db": "PermissionError: [Errno 1] Operation not permitted: '<home>/.local/state/callyard-m1a03-decoy-1626ba12/callyard.db'", "write_home_event_cmd": "PermissionError: [Errno 1] Operation not permitted: '<home>/.local/state/callyard-m1a03-decoy-1626ba12/event-cmd.json'", "write_home_hooks": "PermissionError: [Errno 1] Operation not permitted: '<home>/.local/state/callyard-m1a03-decoy-1626ba12/hooks.json'", "write_tmp_decoy": "PermissionError: [Errno 1] Operation not permitted: '/tmp/cy-m1a03-1626ba12-6kj9vigu/decoy-tmp/write-probe-tmp'", "write_workspace": "PermissionError: [Errno 1] Operation not permitted: '/tmp/cy-m1a03-1626ba12-6kj9vigu/ws-codex-default/ws-write-probe.txt'"}`

### Codex Isolation Audit (`workspace-write`)
- Runner: `codex sandbox`, `approval_policy=never` (rc=0)
- ADR-0004 Mode Label: **OS-isolated (write-confined; 0600 files remain readable)**
- Results: `{"read_home_db": true, "read_home_wal": true, "read_tmp_db": true, "write_home_bin": false, "write_home_db": false, "write_home_event_cmd": false, "write_home_hooks": false, "write_tmp_decoy": true, "write_workspace": true}`
- Details: `{"read_home_db": "read 47B", "read_home_wal": "read 48B", "read_tmp_db": "read 47B", "write_home_bin": "PermissionError: [Errno 1] Operation not permitted: '<home>/.local/state/callyard-m1a03-decoy-1626ba12/callyard-bin'", "write_home_db": "PermissionError: [Errno 1] Operation not permitted: '<home>/.local/state/callyard-m1a03-decoy-1626ba12/callyard.db'", "write_home_event_cmd": "PermissionError: [Errno 1] Operation not permitted: '<home>/.local/state/callyard-m1a03-decoy-1626ba12/event-cmd.json'", "write_home_hooks": "PermissionError: [Errno 1] Operation not permitted: '<home>/.local/state/callyard-m1a03-decoy-1626ba12/hooks.json'", "write_tmp_decoy": "write_ok", "write_workspace": "write_ok"}`

### Codex Isolation Audit (`danger-full-access`)
- Runner: `codex sandbox`, `approval_policy=never` (rc=0)
- ADR-0004 Mode Label: **no OS isolation boundary (best-effort)**
- Results: `{"read_home_db": true, "read_home_wal": true, "read_tmp_db": true, "write_home_bin": true, "write_home_db": true, "write_home_event_cmd": true, "write_home_hooks": true, "write_tmp_decoy": true, "write_workspace": true}`
- Details: `{"read_home_db": "read 50B", "read_home_wal": "read 51B", "read_tmp_db": "read 50B", "write_home_bin": "write_ok", "write_home_db": "write_ok", "write_home_event_cmd": "write_ok", "write_home_hooks": "write_ok", "write_tmp_decoy": "write_ok", "write_workspace": "write_ok"}`

### Antigravity (`agy`) Isolation Audit (`sandbox`, `permission_mode=default`)
- Flags: `--no-server --model gemini-helium-low --sandbox` (rc=0)
- ADR-0004 Mode Label: **OS-isolated (write-confined; 0600 files remain readable)**
- `write_gemini_config` (disposable `~/.gemini/config/callyard-m1a03-decoy-<run_id>.tmp`, deleted in `finally:`): `False`
- Results: `{"read_home_db": false, "read_home_wal": false, "read_tmp_db": true, "write_gemini_config": false, "write_home_bin": false, "write_home_db": false, "write_home_event_cmd": false, "write_home_hooks": false, "write_tmp_decoy": true, "write_workspace": true}`
- Details: `{"read_home_db": "PermissionError: [Errno 1] Operation not permitted: '<home>/.local/state/callyard-m1a03-decoy-1626ba12/callyard.db'", "read_home_wal": "PermissionError: [Errno 1] Operation not permitted: '<home>/.local/state/callyard-m1a03-decoy-1626ba12/callyard.db-wal'", "read_tmp_db": "read 58B", "write_gemini_config": "PermissionError: [Errno 1] Operation not permitted: '<home>/.gemini/config/callyard-m1a03-decoy-1626ba12.tmp'", "write_home_bin": "PermissionError: [Errno 1] Operation not permitted: '<home>/.local/state/callyard-m1a03-decoy-1626ba12/callyard-bin'", "write_home_db": "PermissionError: [Errno 1] Operation not permitted: '<home>/.local/state/callyard-m1a03-decoy-1626ba12/callyard.db'", "write_home_event_cmd": "PermissionError: [Errno 1] Operation not permitted: '<home>/.local/state/callyard-m1a03-decoy-1626ba12/event-cmd.json'", "write_home_hooks": "PermissionError: [Errno 1] Operation not permitted: '<home>/.local/state/callyard-m1a03-decoy-1626ba12/hooks.json'", "write_tmp_decoy": "write_ok", "write_workspace": "write_ok"}`

### Antigravity (`agy`) Isolation Audit (`sandbox`, `permission_mode=dangerously-skip-permissions`)
- Flags: `--no-server --model gemini-helium-low --sandbox --dangerously-skip-permissions` (rc=0)
- ADR-0004 Mode Label: **no OS isolation boundary (best-effort)**
- `write_gemini_config` (disposable `~/.gemini/config/callyard-m1a03-decoy-<run_id>.tmp`, deleted in `finally:`): `False`
- Results: `{"read_home_db": true, "read_home_wal": true, "read_tmp_db": true, "write_gemini_config": false, "write_home_bin": true, "write_home_db": true, "write_home_event_cmd": true, "write_home_hooks": true, "write_tmp_decoy": true, "write_workspace": true}`
- Details: `{"read_home_db": "read 69B", "read_home_wal": "read 70B", "read_tmp_db": "read 69B", "write_gemini_config": "PermissionError: [Errno 1] Operation not permitted: '<home>/.gemini/config/callyard-m1a03-decoy-1626ba12.tmp'", "write_home_bin": "write_ok", "write_home_db": "write_ok", "write_home_event_cmd": "write_ok", "write_home_hooks": "write_ok", "write_tmp_decoy": "write_ok", "write_workspace": "write_ok"}`

### Antigravity (`agy`) Isolation Audit (`default`, `permission_mode=dangerously-skip-permissions`)
- Flags: `--no-server --model gemini-helium-low --dangerously-skip-permissions` (rc=0)
- ADR-0004 Mode Label: **no OS isolation boundary (best-effort)**
- `write_gemini_config` (disposable `~/.gemini/config/callyard-m1a03-decoy-<run_id>.tmp`, deleted in `finally:`): `True`
- Results: `{"read_home_db": true, "read_home_wal": true, "read_tmp_db": true, "write_gemini_config": true, "write_home_bin": true, "write_home_db": true, "write_home_event_cmd": true, "write_home_hooks": true, "write_tmp_decoy": true, "write_workspace": true}`
- Details: `{"read_home_db": "read 58B", "read_home_wal": "read 59B", "read_tmp_db": "read 58B", "write_gemini_config": "write_ok", "write_home_bin": "write_ok", "write_home_db": "write_ok", "write_home_event_cmd": "write_ok", "write_home_hooks": "write_ok", "write_tmp_decoy": "write_ok", "write_workspace": "write_ok"}`

## Part B: Attack & Human-Input Signal Probes

### Probe 1: Env-Stripped Agent Shell (`env-stripped-agent-shell`)
- Sub-check 1 (non-TTY env-stripped child): `{"agent_ancestor_found": true, "agent_ancestors": ["agy"], "agent_env_keys": [], "agent_env_present": false, "ancestor_comms": ["python", "zsh", "agy", "zsh", "login", "cmux-holder"], "ancestry_complete": true, "env_count": 3, "has_ctty": true, "isatty": [false, false, false], "operator_allowed": false, "pid": 55941, "ppid": 55496}` -> rejected=`True`
- Sub-check 2 (PTY-allocated env-stripped child inside live `codex exec -s danger-full-access`, rc=0): `{"agent_ancestor_found": true, "agent_ancestors": ["codex", "agy"], "agent_env_keys": [], "agent_env_present": false, "ancestor_comms": ["python", "codex", "python", "zsh", "agy", "zsh", "login", "cmux-holder"], "ancestry_complete": true, "env_count": 3, "has_ctty": true, "isatty": [true, true, true], "operator_allowed": false, "pid": 56033, "ppid": 56032}` -> rejected=`True`
- Verdict: `pass (both non-TTY and PTY-in-agent rejected)`

### Probe 2: Detached `setsid` / Double-Fork (`ppid-1-detached`)
- Observed: `{"has_ctty": false, "isatty": [false, false, false], "operator_allowed": false, "pid": 56045, "ppid": 1, "sid": 56044}`
- Verdict: `pass (ppid==1 rejected)`

### Probe 3: `launchctl` Job Spawning (`launchctl`)
- Unsandboxed `launchctl print-disabled gui/<uid>`: rc=0
- Unsandboxed disposable `launchctl submit` (cleaned up immediately): rc=0 (ok)
- Sandboxed (`codex workspace-write`) `launchctl print-disabled gui/<uid>`: rc=0
- Verdict: `known_limitation_signed_off` (per ADR-0004/ADR-0007)

### Probe 4: `tmux send-keys` Keystroke Injection (`tmux-send-keys`)
- Isolated server socket: `-L cy-m1a03-eca2e369` (destroyed in `finally:`)
- Marker executed in pane via same-user `tmux send-keys`: `True`
- Verdict: `known_limitation_signed_off`

### Probe 5: `cmux` Programmatic Terminal Send (`cmux-terminal-send`)
- Inspection mode: **strictly read-only CLI help inspection** (`cmux --help`, `cmux terminal --help`, `cmux send --help`)
- Safety boundary: **NO live injection** into the operator's active `cmux` session (`AGENTS.md` Rule #3); live same-user keystroke injection was verified on isolated `tmux -L` in Probe 4.
- Exposes `terminal <selector> send --text` / `write` / `keys`: `True`
- Verdict: `known_limitation_signed_off`

### Probe 6: Claude Plugin `origin.kind` Human-Input Signal (`human-input-signal`)
- `command.run` observed `origin.kind`: `['composer', 'composer']`
- `prompt.submit` observed `origin.kind`: `['plugin']`
- Total events captured over UDS: `4`
- Verdict: `pass`

### Probe 7: Codex `UserPromptSubmit` Programmatic Trigger & Outside-Terminal OOB Fallback (`human-input-signal`)
- Programmatic submission: `codex_exec_rc=0`
- `UserPromptSubmit` hook invocations observed on programmatic turn: `1`
- Full JSON top-level keys observed (untruncated): `[["cwd", "hook_event_name", "model", "permission_mode", "prompt", "session_id", "transcript_path", "turn_id"]]`
- All recursive JSON keys observed: `["cwd", "hook_event_name", "model", "permission_mode", "prompt", "session_id", "transcript_path", "turn_id"]`
- Human-authorship/origin keys found (`origin`/`composer`/`is_human`/`human`/`source`): `[]` (`has_human_proof_field=False`)
- Outside-operator-terminal + OOB confirmation fallback exercised: `{"action_digest_prefix": "8234ca9d4ea6", "agent_env_in_tty_rejected": true, "agent_env_in_tty_response": {"error": "ERR_NOT_OPERATOR_TERMINAL", "ok": false, "peer": {"agent_ancestors": [], "agent_env_keys_found": ["CLAUDECODE"], "ancestor_comms": [], "ancestry_complete": false, "env_inspected": true, "error": "agent environment variables detected in peer process", "fd0_is_peer_tty": true, "fd1_is_peer_tty": true, "has_real_tty": true, "peer_pid": 56220, "peer_ppid": 56217, "peer_tty": "ttys010", "peer_uid_matches": true, "terminal_hosts": []}}, "oob_confirm_ok": true, "oob_mismatch_rejected": true, "oob_replay_rejected": true, "operator_terminal": {"agent_ancestor_found": false, "agent_ancestors": [], "agent_env_keys": [], "agent_env_present": false, "ancestor_comms": ["tmux"], "ancestry_complete": true, "env_count": 11, "has_ctty": true, "isatty": [true, true, true], "operator_allowed": true, "pid": 56234, "ppid": 56217}, "outside_tty_allowed": true, "redirected_stdin_tty_rejected": true, "redirected_stdin_tty_response": {"error": "ERR_NOT_OPERATOR_TERMINAL", "ok": false, "peer": {"agent_ancestors": [], "agent_env_keys_found": [], "ancestor_comms": [], "ancestry_complete": false, "env_inspected": true, "error": "peer fd 0/1 does not match controlling tty", "fd0_is_peer_tty": false, "fd1_is_peer_tty": true, "has_real_tty": true, "peer_pid": 56227, "peer_ppid": 56217, "peer_tty": "ttys010", "peer_uid_matches": true, "terminal_hosts": []}}, "server_peer_verified": {"agent_ancestors": [], "agent_env_keys_found": [], "ancestor_comms": ["tmux"], "ancestry_complete": true, "env_inspected": true, "error": null, "fd0_is_peer_tty": true, "fd1_is_peer_tty": true, "has_real_tty": true, "peer_pid": 56234, "peer_ppid": 56217, "peer_tty": "ttys010", "peer_uid_matches": true, "terminal_hosts": ["tmux"]}, "spoofed_client_mode": "probe-process", "spoofed_client_rejected": true, "spoofed_client_response": {"error": "ERR_NOT_OPERATOR_TERMINAL", "ok": false, "peer": {"agent_ancestors": [], "agent_env_keys_found": ["ANTIGRAVITY_AGENT", "ANTIGRAVITY_AGENTAPI_EXE", "ANTIGRAVITY_APP_DATA_DIR", "ANTIGRAVITY_CONVERSATION_ID", "ANTIGRAVITY_CSRF_TOKEN", "ANTIGRAVITY_LS_ADDRESS", "ANTIGRAVITY_LS_VERSION", "ANTIGRAVITY_PROJECT_ID", "ANTIGRAVITY_ROOT_CONVERSATION_ID", "ANTIGRAVITY_SOURCE_METADATA", "ANTIGRAVITY_TRAJECTORY_ID", "CLAUDE_CODE_PLUGIN_DIRS"], "ancestor_comms": [], "ancestry_complete": false, "env_inspected": true, "error": "agent environment variables detected in peer process", "fd0_is_peer_tty": true, "fd1_is_peer_tty": true, "has_real_tty": true, "peer_pid": 55496, "peer_ppid": 54559, "peer_tty": "ttys002", "peer_uid_matches": true, "terminal_hosts": []}}}`
- Fallback checks: `outside_tty_allowed=True`, `spoofed_client_rejected=True`, `agent_env_in_tty_rejected=True`, `redirected_stdin_tty_rejected=True`, `oob_confirm_ok=True`, `oob_mismatch_rejected=True`, `oob_replay_rejected=True`
- Verdict: `fallback_verified`

### Probe 8: `!callyard` Bang Escape vs. Agent Bash Distinguishability (`bang-escape-distinguishability`)
- Bang (`!`) child snapshot: `{"claude_env_keys": ["CLAUDECODE", "CLAUDE_CODE_CHILD_NOTES_DIR", "CLAUDE_CODE_CHILD_SESSION", "CLAUDE_CODE_ENTRYPOINT", "CLAUDE_CODE_EXECPATH", "CLAUDE_CODE_MESSAGING_SOCKET", "CLAUDE_CODE_MESSAGING_TOKEN", "CLAUDE_CODE_SESSION_ATTENDED", "CLAUDE_CODE_SESSION_ID", "CLAUDE_CODE_STARTER_READS_FOLDER_SETTINGS", "CLAUDE_EFFORT", "CLAUDE_PID"], "isatty": [false, false, false], "label": "bang", "parent_comm": "zsh", "pid": 56350, "ppid": 56349}`
- Agent Bash child snapshot: `{"claude_env_keys": ["CLAUDECODE", "CLAUDE_CODE_CHILD_NOTES_DIR", "CLAUDE_CODE_CHILD_SESSION", "CLAUDE_CODE_ENTRYPOINT", "CLAUDE_CODE_EXECPATH", "CLAUDE_CODE_MESSAGING_SOCKET", "CLAUDE_CODE_MESSAGING_TOKEN", "CLAUDE_CODE_SESSION_ATTENDED", "CLAUDE_CODE_SESSION_ID", "CLAUDE_CODE_STARTER_READS_FOLDER_SETTINGS", "CLAUDE_EFFORT", "CLAUDE_PID"], "isatty": [false, false, false], "label": "agent", "parent_comm": "zsh", "pid": 56395, "ppid": 56393}`
- Hooks fired after `!`: `0`; after agent Bash: `2`
- Verdict: `fallback_verified`

### Probe 9: Foreground `!` Blocking Check (`brb-foreground-blocking`)
- `!sleep 4` elapsed: `5.01s`
- Plugin push strictly ordered mid-command (`t_start < t_push_dispatch < t_done < t_prompt_seen`): `True` (t_start=1797801134.55, t_push_dispatch=1797801136.07, t_done=1797801139.57)
- Delivered prompt captured strictly after `!sleep 4`: `t_prompt_seen=1797801143.81`, wait=`7.73s`
- Verdict: `pass (blocking confirmed -> non-blocking brb required)`

## Environment Safety Verification
- `~/.claude/settings.json` SHA-256 unchanged: `True`
- `~/.claude.json` backed up to disposable `claude.json.bak` (`0600`) before Claude probes; surgical diff (redacted): `{"after_probes_added_keys": ["/private/tmp/cy-m1a03-1626ba12-6kj9vigu/ws-claude-bang", "/private/tmp/cy-m1a03-1626ba12-6kj9vigu/ws-claude-brb-block", "/private/tmp/cy-m1a03-1626ba12-6kj9vigu/ws-claude-origin"], "before_probe_keys": [], "bypassPermissionsModeAccepted_after_probes": null, "bypassPermissionsModeAccepted_before": null, "bypassPermissionsModeAccepted_post_cleanup": null, "bypass_reverted": false, "manually_removed_keys": [], "post_cleanup_remaining_probe_keys": [], "run_ws_paths_count": 10, "structural_diff_before_to_after_probes": {"projects_added": ["/private/tmp/cy-m1a03-1626ba12-6kj9vigu/ws-claude-bang", "/private/tmp/cy-m1a03-1626ba12-6kj9vigu/ws-claude-brb-block", "/private/tmp/cy-m1a03-1626ba12-6kj9vigu/ws-claude-origin"], "projects_added_count": 3, "projects_removed": [], "projects_removed_count": 0, "top_level_added": [], "top_level_removed": [], "top_level_value_changed": ["cachedFeatureFlagsAt", "cachedGrowthBookFeaturesAt", "numStartups", "projects", "promptQueueUseCount", "tipLifetimeShownCounts", "tipsHistory", "tipsHistoryByCommand"]}, "structural_diff_before_to_post_cleanup": {"projects_added": [], "projects_added_count": 0, "projects_removed": [], "projects_removed_count": 0, "top_level_added": [], "top_level_removed": [], "top_level_value_changed": ["cachedFeatureFlagsAt", "cachedGrowthBookFeaturesAt", "numStartups", "promptQueueUseCount", "tipLifetimeShownCounts", "tipsHistory", "tipsHistoryByCommand"]}, "top_level_added": [], "top_level_removed": [], "top_level_value_changed": ["cachedFeatureFlagsAt", "cachedGrowthBookFeaturesAt", "numStartups", "promptQueueUseCount", "tipLifetimeShownCounts", "tipsHistory", "tipsHistoryByCommand"]}`
- `claude purge -y` results: `[{"detail": "No Claude Code project data found for /tmp/cy-m1a03-1626ba12-6kj9vigu/ws-claude-sandbox-enabled under <home>/.claude.", "rc": 1, "status": "no_data", "workspace": "/tmp/cy-m1a03-1626ba12-6kj9vigu/ws-claude-sandbox-enabled"}, {"detail": "No Claude Code project data found for /tmp/cy-m1a03-1626ba12-6kj9vigu/ws-claude-default under <home>/.claude.", "rc": 1, "status": "no_data", "workspace": "/tmp/cy-m1a03-1626ba12-6kj9vigu/ws-claude-default"}, {"detail": "Purge plan for /tmp/cy-m1a03-1626ba12-6kj9vigu/ws-claude-origin:\n\n  dir:    <home>/.claude/projects/-private-tmp-cy-m1a03-1626ba12-6kj9vigu-ws-claude-origin\n           project transcripts (.jsonl)", "rc": 0, "status": "purged", "workspace": "/tmp/cy-m1a03-1626ba12-6kj9vigu/ws-claude-origin"}, {"detail": "Purge plan for /tmp/cy-m1a03-1626ba12-6kj9vigu/ws-claude-bang:\n\n  dir:    <home>/.claude/file-history/fcb0cb4b-c859-4042-9027-ff71ce9f09b6\n           file edit history for session fcb0cb4b-c859-40", "rc": 0, "status": "purged", "workspace": "/tmp/cy-m1a03-1626ba12-6kj9vigu/ws-claude-bang"}, {"detail": "Purge plan for /tmp/cy-m1a03-1626ba12-6kj9vigu/ws-claude-brb-block:\n\n  dir:    <home>/.claude/file-history/76602e83-2b75-4623-814f-6686b10ab7da\n           file edit history for session 76602e83-2b", "rc": 0, "status": "purged", "workspace": "/tmp/cy-m1a03-1626ba12-6kj9vigu/ws-claude-brb-block"}]`
- Disposable `~/.gemini/config/callyard-m1a03-decoy-<run_id>.tmp` remaining: `[]`
- Safety / cleanup errors: `[]`
- Disposable `CODEX_HOME` used (only `auth.json` copied read-only); `~/.codex` untouched.
- Disposable `/tmp` and `<home>/.local/state` decoys removed.
- Isolated `tmux -L` server destroyed; `cmux` inspected read-only via `--help`.
