# M1a-01 Empirical Probe Evidence: Sandbox-Compatible IPC Transports & Socket Hygiene

- **Timestamp (UTC):** `2026-12-20T20:58:09Z`
- **Host:** `Darwin 27.3 (arm64)`
- **Probe Script:** `probes/m1a/01-sandbox-transports.py`
- **Harness Versions:** `claude 2.1.353`, `codex 0.179.0`, `agy 1.6.1`
- **Probe Socket Length:** `31` bytes (macOS `AF_UNIX` ceiling: 103 chars + NUL = 104 bytes)

## 1. Claude Code (`claude`)
- Binary: `<home>/.local/bin/claude` (`2.1.353`), model: `haiku` (effort `low`)
- `~/.claude/settings.json` SHA-256 before: `a2bea42cf589d0bf883b7989531ae4991b31264bdeba34f1d2769e1feef1715a`
- `~/.claude.json` SHA-256 before: `494ec4f3d21ade9c46fec33bff6c51b624b2b7a700151a211e207698d7d35b5b` (projects count: `11`, bypassPermissionsModeAccepted: `None`)

### `m1a-01-claude-sandbox-raw` → `candidate_failed`
- Broker hits: `0`, rc: `0`, elapsed: `4.66s`
- Output snippet:
```text
UDS_BLOCKED:PermissionError:[Errno 1] Operation not permitted

Warning: this sign-in can end at any time from now until 2026-12-23. Renewing it does not move that date. Run claude auth login now, or use claude setup-token for unattended jobs.
```

### `m1a-01-claude-sandbox-allow-uds` → `pass`
- Broker hits: `1` (peer_uid=501, peer_pid=45663), TCP 1.1.1.1:80 blocked: `True`, rc: `0`
- Output snippet:
```text
UDS_OK:{"ok": true, "peer_uid": 501, "peer_pid": 45663, "token": "tok-claude-sandbox-allow-uds-86aab015", "session_id": null, "via": "direct"}
TCP_BLOCKED_EPERM:errno=1:[Errno 1] Operation not permitted

Warning: this sign-in can end at any time from now until 2026-12-23. Renewing it does not move that date. Run claude auth login now, or use claude setup-token for unattended jobs.
```

### `m1a-01-claude-default-uds` → `pass`
- Broker hits: `1` (peer_uid=501, peer_pid=45772), rc: `0`
- Output snippet:
```text
UDS_OK:{"ok": true, "peer_uid": 501, "peer_pid": 45772, "token": "tok-claude-default-uds-b99f6545", "session_id": null, "via": "direct"}

Warning: this sign-in can end at any time from now until 2026-12-23. Renewing it does not move that date. Run claude auth login now, or use claude setup-token for unattended jobs.
```

- `~/.claude/settings.json` SHA-256 after: `a2bea42cf589d0bf883b7989531ae4991b31264bdeba34f1d2769e1feef1715a` (unchanged=`True`)
- `~/.claude.json` SHA-256 after purge: `ee6526486bc4f5790cefdc776fda852d369c0e31ba9810d77028db54984f0f7b`, post-cleanup: `ee6526486bc4f5790cefdc776fda852d369c0e31ba9810d77028db54984f0f7b` (unchanged=`False`)
- `~/.claude.json` structural diff (`before` -> `final`, redacted):
  - `top_level_added`: `[]`
  - `top_level_removed`: `[]`
  - `top_level_value_changed`: `["cachedExperimentData (dict subkeys added=['tengu_temporal_pudding'], removed=['tengu_eager_garden', 'tengu_floofy_sketch', 'tengu_tingly_anchor'], modified=[])", 'cachedExperimentFeatures (list len 15 -> 13, redacted)', "cachedFeatureFlags (dict subkeys added=[], removed=[], modified=['tengu_amber_moleskin', 'tengu_ancient_axolotl', 'tengu_cobalt_plinth_whin', 'tengu_cuddly_cascade', 'tengu_drifting_valley', 'tengu_eager_garden', 'tengu_encapsulated_sphinx', 'tengu_floofy_sketch', 'tengu_glistening_snowglobe', 'tengu_hashed_creek', 'tengu_iridescent_coral', 'tengu_jaunty_charm', 'tengu_jiggly_lantern', 'tengu_jiggly_whale', 'tengu_joyful_otter', 'tengu_lantern_spool', 'tengu_lantern_wick_text', 'tengu_magical_pixel', 'tengu_mcp_negotiation_server_denylist', 'tengu_memoized_twilight', 'tengu_mossy_lake', 'tengu_nifty_lemur', 'tengu_non_deferrable_builtins', 'tengu_patient_drawbridge', 'tengu_quiet_dolphin', 'tengu_quiet_lerdorf', 'tengu_saffron_credits_only_tiers', 'tengu_saffron_ladder', 'tengu_sepia_moth', 'tengu_shimmering_avalanche', 'tengu_soft_spark', 'tengu_sunny_locket', 'tengu_swirling_spark', 'tengu_tingly_anchor', 'tengu_toasty_breeze', 'tengu_umber_kestrel', 'tengu_vast_fog', 'tengu_velvet_hammer_fable_5', 'tengu_velvet_hammer_haiku_4_5', 'tengu_velvet_hammer_mythos_5', 'tengu_velvet_hammer_opus_4_7', 'tengu_velvet_hammer_sonnet_4_6', 'tengu_velvet_hammer_sonnet_5', 'tengu_virtual_gosling', 'tengu_wiggly_crystal'])", 'cachedFeatureFlagsAt (1797800159794 -> 1797800290176)', "cachedGrowthBookFeatures (dict subkeys added=[], removed=[], modified=['tengu_amber_moleskin', 'tengu_ancient_axolotl', 'tengu_cobalt_plinth_whin', 'tengu_cuddly_cascade', 'tengu_drifting_valley', 'tengu_eager_garden', 'tengu_encapsulated_sphinx', 'tengu_floofy_sketch', 'tengu_glistening_snowglobe', 'tengu_hashed_creek', 'tengu_iridescent_coral', 'tengu_jaunty_charm', 'tengu_jiggly_lantern', 'tengu_jiggly_whale', 'tengu_joyful_otter', 'tengu_lantern_spool', 'tengu_lantern_wick_text', 'tengu_magical_pixel', 'tengu_mcp_negotiation_server_denylist', 'tengu_memoized_twilight', 'tengu_mossy_lake', 'tengu_nifty_lemur', 'tengu_non_deferrable_builtins', 'tengu_patient_drawbridge', 'tengu_quiet_dolphin', 'tengu_quiet_lerdorf', 'tengu_saffron_credits_only_tiers', 'tengu_saffron_ladder', 'tengu_sepia_moth', 'tengu_shimmering_avalanche', 'tengu_soft_spark', 'tengu_sunny_locket', 'tengu_swirling_spark', 'tengu_tingly_anchor', 'tengu_toasty_breeze', 'tengu_umber_kestrel', 'tengu_vast_fog', 'tengu_velvet_hammer_fable_5', 'tengu_velvet_hammer_haiku_4_5', 'tengu_velvet_hammer_mythos_5', 'tengu_velvet_hammer_opus_4_7', 'tengu_velvet_hammer_sonnet_4_6', 'tengu_velvet_hammer_sonnet_5', 'tengu_virtual_gosling', 'tengu_wiggly_crystal'])", 'cachedGrowthBookFeaturesAt (1797800159794 -> 1797800290176)', "pluginUsage (dict subkeys added=[], removed=[], modified=['cmux-tui@inline'])"]`
  - `projects_added_before_cleanup`: `[]`
  - `projects_removed_by_cleanup`: `[]`
  - `projects_remaining_probe_keys`: `[]`
  - `bypassPermissionsModeAccepted` flipped after purge: `False` -> post-cleanup: `False`

## 2. Codex (`codex`)
- Binary: `<home>/.local/bin/codex` (`0.179.0`), model: `gpt-6.1-terra` (effort `low`)

### `m1a-01-codex-default-raw` → `candidate_failed`
- Broker hits: `0`, rc: `0`, elapsed: `7.3s`
- Output snippet:
```text
UDS_BLOCKED:PermissionError:[Errno 1] Operation not permitted

OpenAI Codex v0.179.0
--------
workdir: /tmp/cy-m1a01-w6g5jcbz/ws-codex-default-raw
model: gpt-6.1-terra
provider: openai
approval: never
sandbox: read-only
reasoning effort: low
reasoning summaries: none
session id: 01a2953f-999c-79c2-ac84-ff2574d9dfb3
--------
user
Run this exact shell command once and output its stdout verbatim:
python3 /tmp/cy-m1a01-w6g5jcbz/ws-codex-default-raw/probe_uds.py uds_only /tmp/cy-m1a01-w6g5jcbz/s/b.sock tok-codex-def-raw-3bf69125
warning: `--dangerously-bypass-hook-trust` is enabled. Enabled hooks m...[truncated]
```

### `m1a-01-codex-default-pretool` → `fallback_verified`
- Broker hits: `1` (session_id present: `True`), Bash direct UDS hits: `0`, rc: `0`
- Output snippet:
```text
BRIDGE_OK:{"ok": true, "peer_uid": 501, "peer_pid": 45995, "token": "tok-codex-def-pretool-8ea16d5f", "session_id": "01a2953f-b624-7013-a860-e69ae8e07bb6", "via": "codex-pretool-hook"}
BASH_UDS_BLOCKED:PermissionError:[Errno 1] Operation not permitted
NET_BLOCKED_EPERM:errno=1:[Errno 1] Operation not permitted

OpenAI Codex v0.179.0
--------
workdir: /tmp/cy-m1a01-w6g5jcbz/ws-codex-default-pretool
model: gpt-6.1-terra
provider: openai
approval: never
sandbox: read-only
reasoning effort: low
reasoning summaries: none
session id: 01a2953f-b624-7013-a860-e69ae8e07bb6
--------
user
Run this exact ...[truncated]
```

### `m1a-01-codex-ww-raw` → `candidate_failed`
- Broker hits: `0`, rc: `0`, elapsed: `6.21s`
- Output snippet:
```text
UDS_BLOCKED:PermissionError:[Errno 1] Operation not permitted

OpenAI Codex v0.179.0
--------
workdir: /tmp/cy-m1a01-w6g5jcbz/ws-codex-ww-raw
model: gpt-6.1-terra
provider: openai
approval: never
sandbox: workspace-write [workdir, /tmp, $TMPDIR]
reasoning effort: low
reasoning summaries: none
session id: 01a2953f-d204-7e30-a847-3f2e2e3afbae
--------
user
Run this exact shell command once and output its stdout verbatim:
python3 /tmp/cy-m1a01-w6g5jcbz/ws-codex-ww-raw/probe_uds.py uds_only /tmp/cy-m1a01-w6g5jcbz/s/b.sock tok-codex-ww-raw-5da073fa
warning: `--dangerously-bypass-hook-trust` is enab...[truncated]
```

### `m1a-01-codex-ww-config-uds` → `candidate_failed`
- Variant A (`enabled=false` + `unix_sockets`): hits=`0`, rc=`0`
```text
UDS_BLOCKED:PermissionError:[Errno 1] Operation not permitted
TCP_BLOCKED_EPERM:errno=1:[Errno 1] Operation not permitted

python3: warning: confstr() failed with code 5: couldn't get path of DARWIN_USER_TEMP_DIR; using /tmp instead
python3: error: couldn't create cache file '/tmp/xcrun_db-7ZBA1ZqT' (errno=Operation not permitted)
2026-12-20 13:58:43.838 xcodebuild[46089:7535481]  DVTFilePathFSEvents: Failed to start fs event stream.
2026-12-20 13:58:43.924 xcodebuild[46089:7535480] [MT] DVTDeveloperPaths: Failed to get length of DARWIN_USER_CACHE_DIR from confstr(3), error = Error Domain=NSPO...[truncated]
```
- Variant B (`enabled=true` + `allow_unix_sockets`): hits=`1`, TCP allowed=`True`, rc=`0`
```text
UDS_OK:{"ok": true, "peer_uid": 501, "peer_pid": 46108, "token": "tok-codex-cfg-b-6570839b", "session_id": null, "via": "direct"}
TCP_ALLOWED
```
- CLI `codex sandbox --allow-unix-socket`: hits=`1`, TCP blocked=`True`, rc=`0`
```text
UDS_OK:{"ok": true, "peer_uid": 501, "peer_pid": 46110, "token": "tok-codex-sandbox-cli-e0b0592e", "session_id": null, "via": "direct"}
TCP_BLOCKED_EPERM:errno=1:[Errno 1] Operation not permitted
```

### `m1a-01-codex-ww-pretool` → `fallback_verified`
- Broker hits: `1` (session_id present: `True`), Bash UDS hits: `0`, net_blocked: `True`
- Output snippet:
```text
BRIDGE_OK:{"ok": true, "peer_uid": 501, "peer_pid": 46187, "token": "tok-codex-ww-pretool-aadb65f7", "session_id": "01a2953f-f019-7d40-a9e0-beccd42502b8", "via": "codex-pretool-hook"}
BASH_UDS_BLOCKED:PermissionError:[Errno 1] Operation not permitted
NET_BLOCKED_EPERM:errno=1:[Errno 1] Operation not permitted

OpenAI Codex v0.179.0
--------
workdir: /tmp/cy-m1a01-w6g5jcbz/ws-codex-ww-pretool
model: gpt-6.1-terra
provider: openai
approval: never
sandbox: workspace-write [workdir, /tmp, $TMPDIR]
reasoning effort: low
reasoning summaries: none
session id: 01a2953f-f019-7d40-a9e0-beccd42502b8
----...[truncated]
```

### `m1a-01-codex-dfa-uds` → `pass`
- Broker hits: `1` (peer_uid=501, peer_pid=46287), rc: `0`
- Output snippet:
```text
UDS_OK:{"ok": true, "peer_uid": 501, "peer_pid": 46287, "token": "tok-codex-dfa-uds-ccb6862a", "session_id": null, "via": "direct"}

OpenAI Codex v0.179.0
--------
workdir: /tmp/cy-m1a01-w6g5jcbz/ws-codex-dfa-uds
model: gpt-6.1-terra
provider: openai
approval: never
sandbox: danger-full-access
reasoning effort: low
reasoning summaries: none
session id: 01a29540-0b49-7dc3-8e18-845b8db77e4d
--------
user
Run this exact shell command once and output its stdout verbatim:
python3 /tmp/cy-m1a01-w6g5jcbz/ws-codex-dfa-uds/probe_uds.py uds_only /tmp/cy-m1a01-w6g5jcbz/s/b.sock tok-codex-dfa-uds-ccb6862a...[truncated]
```

### `m1a-01-codex-dfa-pretool` → `pass`
- Broker hits: `1` (session_id present: `True`), rc: `0`
- Output snippet:
```text
BRIDGE_OK:{"ok": true, "peer_uid": 501, "peer_pid": 46366, "token": "tok-codex-dfa-pretool-b42b900b", "session_id": "01a29540-25a8-70d1-9092-6bde75401f09", "via": "codex-pretool-hook"}
BASH_UDS_ALLOWED
NET_ALLOWED

OpenAI Codex v0.179.0
--------
workdir: /tmp/cy-m1a01-w6g5jcbz/ws-codex-dfa-pretool
model: gpt-6.1-terra
provider: openai
approval: never
sandbox: danger-full-access
reasoning effort: low
reasoning summaries: none
session id: 01a29540-25a8-70d1-9092-6bde75401f09
--------
user
Run this exact shell command once and print its stdout verbatim:
callyard-probe-bridge tok-codex-dfa-pretool...[truncated]
```

### Supplementary Comparison: `/tmp` File-Drop Under Codex `workspace-write`
- Write to `/tmp` succeeded: `True` (rc=`0`)
- **Security/Auth Limitation (`M1a-04` impact):** A `/tmp` file drop provides only file `st_uid` (same OS user for all sessions) and **loses kernel-verified `SO_PEERCRED` / `LOCAL_PEERPID` and harness-verified `session_id`**, making it unsuitable for distinguishing sibling sessions without an out-of-band hook/relay. Therefore `pretool-hook-uds` strictly dominates file-drop.

## 3. Antigravity CLI (`agy`)
- Binary: `<home>/.local/bin/agy` (`1.6.1`), model: `gemini-helium-low`

### `m1a-01-agy-sandbox-raw` → `candidate_failed`
- `/tmp` UDS hits: `0`, `$HOME` UDS hits: `0`, `127.0.0.1` TCP hits: `0`, rc: `0`
- Output snippet:
```text
UDS_BLOCKED:PermissionError:[Errno 1] Operation not permitted
HOME_UDS_BLOCKED:PermissionError:[Errno 1] Operation not permitted
LOOPBACK_TCP_BLOCKED_EPERM:errno=1:[Errno 1] Operation not permitted
```

### `m1a-01-agy-sandbox-pretool` → `fallback_verified`
- Broker hits: `1` (conversationId present: `True`), Bash UDS hits: `0`, rc: `0`
- Output snippet:
```text
BRIDGE_OK:{"ok": true, "peer_uid": 501, "peer_pid": 46600, "token": "tok-agy-sbx-pretool-bbe9bf85", "session_id": "1848a4db-8749-4459-8deb-ff854a0640b7", "via": "agy-pretool-hook"}
BASH_UDS_BLOCKED:PermissionError:[Errno 1] Operation not permitted
NET_BLOCKED_EPERM:errno=1:[Errno 1] Operation not permitted
```

### `m1a-01-agy-default-uds` → `pass`
- Broker hits: `1` (peer_uid=501, peer_pid=46706), rc: `0`
- Output snippet:
```text
UDS_OK:{"ok": true, "peer_uid": 501, "peer_pid": 46706, "token": "tok-agy-def-uds-fa429110", "session_id": null, "via": "direct"}
```

## 4. OS Socket Directory Hygiene (`os`)
- Host OS: `macOS-27.3` (`arm64`)

### `m1a-01-socket-dir-hygiene` → `pass`
- 1. `0700` + owner UID: `True` (mode=0o700, uid=501)
- 2. `O_NOFOLLOW`/symlink refusal: `True` (dir_symlink_rejected=True, sock_symlink_rejected=True)
- 3. Pre-made `0755` / non-empty dir refusal: `True` (wrong_mode_rejected=True, nonempty_rejected=True)
- 4. `/tmp` cleanup deletion & safe rebind recovery: `True` (detected_missing=True, ino1=16470464, ino2=16470466)
- 5. macOS 104-byte `AF_UNIX` `sun_path` ceiling: `True` (len=103 bind_ok=True, len=104 rejected=True)

## Summary Matrix

| Case ID | Harness | Sandbox Mode | Route | Status |
|---|---|---|---|---|
| `m1a-01-claude-sandbox-raw` | `claude` | `sandbox-enabled` | `uds` | `candidate_failed` |
| `m1a-01-claude-sandbox-allow-uds` | `claude` | `sandbox-enabled` | `uds` | `pass` |
| `m1a-01-claude-default-uds` | `claude` | `default` | `uds` | `pass` |
| `m1a-01-codex-default-raw` | `codex` | `default` | `uds` | `candidate_failed` |
| `m1a-01-codex-default-pretool` | `codex` | `default` | `pretool-hook-uds` | `fallback_verified` |
| `m1a-01-codex-ww-raw` | `codex` | `workspace-write` | `uds` | `candidate_failed` |
| `m1a-01-codex-ww-config-uds` | `codex` | `workspace-write` | `uds` | `candidate_failed` |
| `m1a-01-codex-ww-pretool` | `codex` | `workspace-write` | `pretool-hook-uds` | `fallback_verified` |
| `m1a-01-codex-dfa-uds` | `codex` | `danger-full-access` | `uds` | `pass` |
| `m1a-01-codex-dfa-pretool` | `codex` | `danger-full-access` | `pretool-hook-uds` | `pass` |
| `m1a-01-agy-sandbox-raw` | `agy` | `sandbox` | `uds` | `candidate_failed` |
| `m1a-01-agy-sandbox-pretool` | `agy` | `sandbox` | `pretool-hook-uds` | `fallback_verified` |
| `m1a-01-agy-default-uds` | `agy` | `default` | `uds` | `pass` |
| `m1a-01-socket-dir-hygiene` | `os` | `host-os` | `uds` | `pass` |
