# ADR-0005: Sandbox-Compatible IPC Transports & Socket Directory Hygiene

- **Status:** `ACCEPTED`
- **Date:** 2026-12-19
- **Milestone:** `M1a`
- **Evidence:** [`docs/evidence/M1a/01-sandbox-transports.md`](../evidence/M1a/01-sandbox-transports.md), [`docs/evidence/M1a/01-sandbox-transports.result.json`](../evidence/M1a/01-sandbox-transports.result.json), rerunnable probe [`probes/m1a/01-sandbox-transports.py`](../../probes/m1a/01-sandbox-transports.py)

## Context

`M1a-01` empirically qualified IPC transports (not merely socket paths) across **Claude Code `2.1.353`**, **Codex `0.179.0`**, and **Antigravity CLI `agy 1.6.1`** under both default sandboxes and operator settings, plus macOS socket-directory hygiene:

| Harness | Sandbox Mode | Direct Bash UDS | Narrow Config UDS (TCP blocked) | Outside-Sandbox Hook / Plugin UDS |
|---|---|---|---|---|
| `claude 2.1.353` | `sandbox-enabled` | Blocked (`EPERM`) | **PASS** (`sandbox.network.allowUnixSockets`, TCP `1.1.1.1:80` blocked) | **PASS** (outside-sandbox `SessionStart`/`PreToolUse` hook UDS in `04-session-auth`; combining in-session HTTP plugin with `sandbox-enabled` verified in `M2a`) |
| `claude 2.1.353` | `default` | **PASS** | N/A | **PASS** (in-session plugin `$.http.fetch` / `$.http.stream` `socketPath` in `02-delivery-routes`) |
| `codex 0.179.0` | `default` | Blocked (`EPERM`) | N/A (`config.toml` cannot narrow without opening TCP) | **PASS** (`PreToolUse` `updatedInput` UDS relay; `BASH_UDS_BLOCKED` & `NET_BLOCKED`) |
| `codex 0.179.0` | `workspace-write` | Blocked (`EPERM`) | Failed (`enabled=false` ignores `unix_sockets`; `enabled=true` opens TCP `1.1.1.1:80`; CLI `--allow-unix-socket` not exposed to `codex exec`) | **PASS** (`PreToolUse` `updatedInput` UDS relay; `BASH_UDS_BLOCKED` & `NET_BLOCKED`) |
| `codex 0.179.0` | `danger-full-access` | **PASS** | N/A | **PASS** (same unified `PreToolUse` UDS relay with verified `session_id`) |
| `agy 1.6.1` | `sandbox` | Blocked (`/tmp` UDS, `$HOME` UDS, `127.0.0.1` TCP all `EPERM`) | None | **PASS** (`PreToolUse` `overwrite` UDS relay with verified `conversationId`) |
| `agy 1.6.1` | `default` | **PASS** | N/A | Not required (direct UDS verified in `01-sandbox-transports`; `PreToolUse` `overwrite` UDS relay verified under `sandbox`) |

We also verified macOS `AF_UNIX` socket-directory hygiene (`m1a-01-socket-dir-hygiene`):
- `0700` directory owned by `getuid()`, verified via `lstat` + `O_NOFOLLOW` + `fstat` dev/ino equality.
- Refuses symlinked socket directories, symlinked socket paths, wrong-mode (`0755`) directories, and pre-existing non-empty directories.
- Detects `/tmp` cleanup deletion and safely recreates/rebinds a fresh socket.
- Confirmed macOS `AF_UNIX` `sun_path` hard ceiling: `103` bytes + NUL (`104` bytes total) succeeds; `104` non-NUL bytes fails.

## Decision

1. **Primary Broker Transport:** Per-user Unix domain socket under a short, owner-only `0700` directory in `/tmp/callyard-<uid>/` (keeping full socket paths well below macOS's 103-byte non-NUL `sun_path` limit: e.g., `/tmp/callyard-501/broker.sock`, 29 bytes). Both length-prefixed JSON-RPC (for CLI & hook clients) and a local HTTP-over-UDS endpoint (for Claude Code's in-session plugin `$.http.fetch` / `$.http.stream` `socketPath`, per `ADR-0006`) live on Unix domain sockets inside this directory — **zero TCP/listening network ports in v1**.
2. **Per-Harness Sandboxed Transport Contract (NEVER recommending `network_access=true`):**
   - **Claude Code (`2.1.353`+):** Configure `sandbox.network.allowUnixSockets` to allow ONLY Callyard's socket path (keeps general TCP/internet 100% blocked) for Bash `callyard` CLI commands, alongside the in-session plugin's direct `$.http.fetch` / `$.http.stream` over `socketPath` (`ADR-0006`).
   - **Codex (`0.179.0`+):** Use the **outside-sandbox `PreToolUse` (`Bash`) hook with `updatedInput` UDS relay** as the unified transport across `default`, `workspace-write`, and `danger-full-access`. Codex spawns `PreToolUse` outside Seatbelt with harness-verified `session_id` and `tool_use_id`; the hook connects directly over UDS to Callyard, executes the authenticated operation, and rewrites the Bash command via `updatedInput` to print the broker output safely while keeping the agent's Bash tool confined with `NET_BLOCKED`. (Direct UDS remains available in `danger-full-access` and from outside operator terminals.)
   - **Antigravity CLI (`agy 1.6.1`+):** Use the **outside-sandbox `PreToolUse` (`run_command`) hook with `overwrite` UDS relay** under `--sandbox` (supplying verified `conversationId`), while direct UDS works in non-sandboxed `default` mode.
3. **Socket Directory Hygiene Invariant (enforced by daemon on startup/periodic check and by clients before connecting):**
   - Reject any symlinked parent or socket path (`O_NOFOLLOW` / `lstat` + `fstat` dev/ino verification).
   - Require `0700` mode and `st_uid == getuid()` on the runtime directory and `st_uid == getuid()` on the socket; refuse pre-made wrong-mode or unexpected non-empty directories.
   - Monitor for `/tmp` cleanup deletion and automatically recreate/rebind cleanly.
   - Keep runtime socket path lengths strictly `<= 80` bytes on macOS/POSIX for headroom under the 104-byte `sun_path` limit.
4. **Reject File-Drop Queues:** `/tmp` file-drop queues are NOT adopted as a transport because they lose OS peer credentials (`SO_PEERCRED` / `LOCAL_PEERPID`) and harness-verified session identity (`M1a-04`), and the outside-sandbox `PreToolUse` UDS relay eliminates any need for them.

## Alternatives Considered

- **`network_access=true` or Codex `[permissions.*.network] enabled=true`:** Rejected — empirically verified to open general internet (`1.1.1.1:80` `NET_OPEN`), violating least privilege.
- **`/tmp` file-drop queue:** Rejected — loses OS peer PID and speaking-session identity (`ADR-0008`), strictly dominated by outside-sandbox `PreToolUse` UDS relay.
- **Socket under `$HOME` (`~/.local/state/callyard/`):** Rejected as primary path because `agy --sandbox` blocks `$HOME` sockets and long home paths risk hitting macOS's 104-byte `AF_UNIX` `sun_path` limit.

## Consequences

- `M2a` (`callyard-daemon` + `callyard-cli`): Implement strict socket-dir hygiene (`0700`, owner UID, `O_NOFOLLOW`, `/tmp` recovery), length-prefixed JSON-RPC UDS, HTTP-over-UDS for Claude plugin, and `callyard hook codex pre-tool-use` outside-sandbox UDS relay (`updatedInput`).
- `M5` (`adapters/agy-plugin`): Reuse the identical outside-sandbox `PreToolUse` `overwrite` UDS relay pattern for `agy --sandbox`.
- `docs/PROBE_PLAYBOOK.md`: Re-check Codex `config.toml` narrow `allow_unix_sockets` when newer Codex releases ship; if Codex adds `enabled=false` narrow UDS later, this ADR can be refined.
