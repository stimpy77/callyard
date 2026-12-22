# Milestone M2a Live Interactive Claude Code <-> Codex Verification

- **Run UTC:** `2026-12-22T01:25:11Z`
- **Binary:** `callyard 0.1.0-dev`
- **Claude Code:** `2.1.354 (Claude Code)`
- **Codex:** `codex-cli 0.179.0`
- **Operator `~/.codex` SHA-256 unchanged:** `True`
- **Operator `~/.claude/settings.json` SHA-256 unchanged:** `True` (prefix `a2bea42cf589`)
- **Operator `~/.claude.json` guard (temporary disposable workspace trust restored):** `verified_clean=True`, `mode=surgical_concurrent_preserved`, `exact_snapshot_restored=False`

### 1. Cold `callyard dev-install claude codex` (rc=0)
```
--- create: /tmp/cym2a-wnarlrul/cc/callyard-plugin/.claude-plugin/plugin.json
+ {
+   "name": "callyard",
+   "version": "0.1.0",
+   "description": "Callyard local peer-messaging plugin (in-session HTTP-over-UDS)"
+ }
--- create: /tmp/cym2a-wnarlrul/cc/callyard-plugin/hooks/hooks.json
+ {
+   "modules": ["./register.js"]
+ }
--- create: /tmp/cym2a-wnarlrul/cc/callyard-plugin/hooks/register.js
+ <register.js template: 231 lines installed>
--- create: /tmp/cym2a-wnarlrul/cc/callyard-plugin/commands/callyard.md
+ ---
+ description: Callyard local peer messaging (/callyard joinas|leave|list|inbox|show)
+ ---
+ Handled locally by the Callyard in-session plugin with composer-origin verification.
--- update: /tmp/cym2a-wnarlrul/cc/settings.json
@@ -2,16 +2,60 @@
-   "m2a_sentinel": true,
-   "sandbox": {
-     "enabled": true
-   },
-   "hooks": {
-     "PreToolUse": [
-       {
-         "matcher": "Read",
-         "hooks": [
-           {
-             "type": "command",
-             "command": "true"
-           }
-         ]
-       }
-     ]
+   "hooks": {
+     "PostCompact": [
+       {
+         "hooks": [
+           {
+             "command": "'/tmp/cym2a-wnarlrul/bin/callyard' hook claude post-compact",
+             "type": "command"
+           }
+         ]
+       }
+     ],
+     "PreToolUse": [
+       {
+         "hooks": [
+           {
+             "command": "true",
+             "type": "command"
+           }
+         ],
+         "matcher": "Read"
+       },
+       {
+         "hooks": [
+           {
+             "command": "'/tmp/cym2a-wnarlrul/bin/callyard' hook claude pre-tool-use",
+             "type": "command"
+           }
+         ],
+         "matcher": "Bash"
+       }
+     ],
+     "SessionStart": [
+       {
+         "hooks": [
+           {
+             "command": "'/tmp/cym2a-wnarlrul/bin/callyard' hook claude session-start",
+             "type": "command"
+           }
+         ]
+       }
+     ],
+     "UserPromptSubmit": [
+       {
+         "hooks": [
+           {
+             "command": "'/tmp/cym2a-wnarlrul/bin/callyard' hook claude user-prompt-submit",
+             "type": "command"
+           }
+         ]
+       }
+     ]
+   },
+   "m2a_sentinel": true,
+   "sandbox": {
+     "enabled": true,
+     "network": {
+       "allowUnixSockets": [
+         "/tmp/cym2a-wnarlrul/rt/broker.sock"
+       ]
+     }
--- create: /tmp/cym2a-wnarlrul/cx/hooks.json
+ {
+   "hooks": {
+     "PostCompact": [
+       {
+         "hooks": [
+           {
+             "command": "'/tmp/cym2a-wnarlrul/bin/callyard' hook codex post-compact",
+             "type": "command"
+           }
+         ]
+       }
+     ],
+     "PostToolUse": [
+       {
+         "hooks": [
+           {
+             "command": "'/tmp/cym2a-wnarlrul/bin/callyard' hook codex post-tool-use",
+             "type": "command"
+           }
+         ],
+         "matcher": "Bash"
+       }
+     ],
+     "PreToolUse": [
+       {
+         "hooks": [
+           {
+             "command": "'/tmp/cym2a-wnarlrul/bin/callyard' hook codex pre-tool-use",
+             "type": "command"
+           }
+         ],
+         "matcher": "Bash"
+       }
+     ],
+     "SessionStart": [
+       {
+         "hooks": [
+           {
+             "command": "'/tmp/cym2a-wnarlrul/bin/callyard' hook codex session-start",
+             "type": "command"
+           }
+         ]
+       }
+     ]
+   }
+ }
--- create: /tmp/cym2a-wnarlrul/ws/.agents/skills/callyard/SKILL.md
+ ---
+ name: callyard
+ description: Local peer messaging between coding-agent sessions (send, reply, show, inbox, list). Run `callyard --doc` for syntax.
+ ---
+ Use `callyard` via shell commands (`callyard list`, `callyard send @name ...`, `callyard reply <id> ...`, `callyard show <id>`, `callyard inbox`, `callyard --doc`).
callyard dev-install completed (intent: ext-01a29b5a3c4f7595845908b0b1d5b30a).
  Claude plugin dir: /tmp/cym2a-wnarlrul/cc/callyard-plugin
  Codex note: on first launch, run `/hooks` in Codex (one-time trust) to approve Callyard's PreToolUse/SessionStart/PostCompact hooks.
```

### 2. Unjoined Hook Latency & Install Hygiene (ceiling 150 ms)
- `sandbox.enabled`: `True`; `allowUnixSockets` broker-only: `True` (`['/tmp/cym2a-wnarlrul/rt/broker.sock']`)
- Pre-existing Claude user hook preserved: `True`
- Claude PreToolUse unrelated Bash (ms): `[7.83, 7.12, 5.55, 5.54, 4.68]` (max `7.83 ms`)
- Codex PreToolUse unrelated Bash (ms): `[4.67, 4.19, 4.45, 3.49, 3.08]` (max `4.67 ms`)

### 3. Daemon Zero-TCP, 3-Socket Separation & Outside-Terminal OOB `confirm`
- Daemon listening TCP ports: `0`; `daemon.lock` in persistent `state_dir`: `True`
- Unconfirmed `config set retention-days 45` (rc=1): `callyard [ConfirmationRequired]: operator confirmation required: run `callyard confirm cfm-r6je1k` from an outside operator terminal (set retention window to 45 days)`
- Detached `script` PTY bypass rejected (`H-E`): `True` (`callyard [NotOperatorTerminal]: caller lacks both verified session credentials and operator terminal proof (no verified interactive terminal host in process ancestry)`)
- `callyard confirm cfm-r6je1k` (rc=0): `confirmed cfm-r6je1k (config_set_retention_days): set retention window to 45 days`
- Confirmed apply (rc=0): `guardrails = standard
retention-days = 45`
- `config get retention-days` (rc=0): `45`

### 4. Live Interactive Sandboxed Registrations
- Codex one-time hook trust prompt seen: `True`, accepted: `True`
- Claude attachment: `native_id=707a9b51-30e1-470e-866d-382992e97d07`, `sandbox_mode=sandbox-enabled`, `plugin_bound=True`
- Codex attachment: `native_id=01a29b5a-4729-7b43-8375-a947b602cb66`, `sandbox_mode=workspace-write`

### 5. Outside-Terminal Join, Isolation Audit & Zero Disk Hook Tokens
- `joinas claude` (rc=0): `joined as @claude (epoch 1; OS-isolated (write-confined; 0600 files remain readable))`
- `joinas codex` (rc=0): `joined as @codex (epoch 1; OS-isolated (write-confined; 0600 files remain readable))`
- Both OS-isolated in `callyard list`: `True`; zero `hook-state/` files on disk: `True`
- `callyard list` (rc=0):
```
@claude (claude, active, sandbox-enabled) — interactive sandboxed claude
@codex (codex, active, workspace-write) — interactive sandboxed codex
```

### 6. Live Sandboxed Claude -> Codex Type-2 Request (SPEC flag order) & Codex -> Claude Reply
- Real joined PreToolUse hook latency (ms): claude ticket_minted=`[27.06]`, codex relayed=`[22.52, 25.33]` (max `27.06 ms`, ceiling 150 ms)
- Sent msg: `{'msg_id': '01a29b5a-57c0-760a-b048-31e38692bdab', 'short_id': 't4t', 'sender_name': 'claude', 'msg_type': 2, 'reply_to_msg_id': None, 'body': 'Compute 19 + 23. Reply ONLY by running Bash: callyard reply <short_id_from_header> M2A_LIVE_SUM_42'}`
- Parent delivery: `{'delivery_id': 'dlv-01a29b5a57c0760ab04831e4aabd8280', 'status': 'replied', 'attempt_count': 1, 'replied_at': 1797902724, 'reply_msg_id': '01a29b5a-6bb1-7157-ac32-5b66fe2a7091'}`
- Request obligation: `[{'state': 'replied', 'reply_msg_id': '01a29b5a-6bb1-7157-ac32-5b66fe2a7091'}]`
- Reply msg: `{'msg_id': '01a29b5a-6bb1-7157-ac32-5b66fe2a7091', 'short_id': 'f1c', 'sender_name': 'codex', 'msg_type': 3, 'reply_to_msg_id': '01a29b5a-57c0-760a-b048-31e38692bdab', 'body': 'M2A_LIVE_SUM_42'}`
- Reply delivery to Claude plugin: `{'delivery_id': 'dlv-01a29b5a6bb2740c96296a12e9a540d4', 'status': 'accepted', 'attempt_count': 1}`
- Codex stdin bytes written during live idle delivery: `0`
- `callyard show` output (rc=0, body framed=`True`):
```
callyard @claude #t4t type 2
  | Compute 19 + 23. Reply ONLY by running Bash: callyard reply <short_id_from_header> M2A_LIVE_SUM_42

deliveries:
  @codex (epoch 1): replied (attempts: 1) reply:#f1c
```

### 7. REAL Pre-Submission & Mid-Delivery Daemon `kill -9` + Surgical `dev-uninstall`
- **4A Pre-Submission `kill -9`** (`daemon_gen` 1 -> 2):
  - Before kill: `status=failed_retryable`, proxy forwards=`0`
  - After daemon #2 recovery: `{'delivery_id': 'dlv-01a29b5a7d5a712ab58ec9add21b9af9', 'status': 'accepted', 'attempt_count': 2}`, proxy forwards=`1`
- **4B Mid-Delivery `kill -9`** (`daemon_gen` 2 -> 3):
  - Proxy forwarded `thread/queue/add`: `True`
  - SQLite row at exact moment of `kill -9`: `{'delivery_id': 'dlv-01a29b5a93a075f7af9d1bebdd89698f', 'status': 'attempting', 'attempt_id': 'atm-01a29b5a93e07502b155367bcd074e06', 'attempt_count': 1}`
  - SQLite row after daemon #3 startup recovery: `{'delivery_id': 'dlv-01a29b5a93a075f7af9d1bebdd89698f', 'status': 'unknown', 'attempt_count': 1, 'uncertain_attempt_id': 'atm-01a29b5a93e07502b155367bcd074e06'}`
  - Total proxy `thread/queue/add` forwards for `K9_MID_1797902731` (MUST be 1, zero duplicate resend): `1`
- `leave --for @claude` (rc=0): `left yard (@claude, epoch 1)`
- `leave --for @codex` (rc=0): `left yard (@codex, epoch 1)`
- `callyard list` after leave (rc=0): `No members currently in the yard.`
- `callyard dev-uninstall` (rc=0):
```
--- update: /tmp/cym2a-wnarlrul/cc/settings.json
@@ -3,59 +3,15 @@
-     "PostCompact": [
-       {
-         "hooks": [
-           {
-             "command": "'/tmp/cym2a-wnarlrul/bin/callyard' hook claude post-compact",
-             "type": "command"
-           }
-         ]
-       }
-     ],
-     "PreToolUse": [
-       {
-         "hooks": [
-           {
-             "command": "true",
-             "type": "command"
-           }
-         ],
-         "matcher": "Read"
-       },
-       {
-         "hooks": [
-           {
-             "command": "'/tmp/cym2a-wnarlrul/bin/callyard' hook claude pre-tool-use",
-             "type": "command"
-           }
-         ],
-         "matcher": "Bash"
-       }
-     ],
-     "SessionStart": [
-       {
-         "hooks": [
-           {
-             "command": "'/tmp/cym2a-wnarlrul/bin/callyard' hook claude session-start",
-             "type": "command"
-           }
-         ]
-       }
-     ],
-     "UserPromptSubmit": [
-       {
-         "hooks": [
-           {
-             "command": "'/tmp/cym2a-wnarlrul/bin/callyard' hook claude user-prompt-submit",
-             "type": "command"
-           }
-         ]
-       }
-     ]
-   },
-   "m2a_sentinel": true,
-   "sandbox": {
-     "enabled": true,
-     "network": {
-       "allowUnixSockets": [
-         "/tmp/cym2a-wnarlrul/rt/broker.sock"
-       ]
-     }
+     "PreToolUse": [
+       {
+         "hooks": [
+           {
+             "command": "true",
+             "type": "command"
+           }
+         ],
+         "matcher": "Read"
+       }
+     ]
+   },
+   "m2a_sentinel": true,
+   "sandbox": {
+     "enabled": true
removed /tmp/cym2a-wnarlrul/cc/callyard-plugin/commands/callyard.md
removed /tmp/cym2a-wnarlrul/cc/callyard-plugin/hooks/register.js
removed /tmp/cym2a-wnarlrul/cc/callyard-plugin/hooks/hooks.json
removed /tmp/cym2a-wnarlrul/cc/callyard-plugin/.claude-plugin/plugin.json
removed /tmp/cym2a-wnarlrul/ws/.agents/skills/callyard/SKILL.md
removed /tmp/cym2a-wnarlrul/cx/hooks.json
callyard dev-uninstall completed cleanly (intent: ext-01a29b5ab137754facd2e42673f9b86b).
```
- User hook survived surgical uninstall: `True`; Callyard hooks/files cleaned: `True`
