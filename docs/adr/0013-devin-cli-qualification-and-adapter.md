# ADR-0013: Devin CLI (`devin`) Empirical Qualification & Production Adapter

- **Status:** `ACCEPTED`
- **Date:** 2026-12-28
- **Milestone:** `M5.5`
- **Empirically Verified Against:** `devin 3000.18.13 (ff4183aacc5a)` on macOS ARM64 (`tardis.local`), disposable `XDG_DATA_HOME` / `XDG_CONFIG_HOME` / `XDG_CACHE_HOME` profiles (zero mutation to operator `~/.config/devin` or `~/.local/share/devin`)
- **Refines / Extends:** [`ADR-0005`](0005-sandbox-ipc-transports.md), [`ADR-0006`](0006-delivery-routes-and-ack-semantics.md), [`ADR-0007`](0007-operator-authority-and-isolation.md), [`ADR-0008`](0008-speaking-session-auth.md), [`ADR-0009`](0009-subagents-hooks-and-compaction-guidance.md), [`ADR-0010`](0010-clear-lineage-and-attachment-liveness.md)

## 1. Context

Devin CLI (`devin`, Windsurf/Cognition local coding agent) is installed on the operator's machine and requested as a first-class Callyard harness (`M5.5`). Following [`docs/PROBE_PLAYBOOK.md`](../PROBE_PLAYBOOK.md) §3, we empirically qualified `devin 3000.18.13` across all five onboarding dimensions (sandbox IPC transport, live idle/busy delivery & acknowledgement semantics, operator authority & isolation boundaries, speaking-session auth, and lifecycle/subagent/compaction behavior) before designing the production adapter.

## 2. Empirical Findings & Locked Decisions

### 2.1 Sandbox IPC Transport & Isolation (`ADR-0005`, `ADR-0007`)

- **Seatbelt Sandbox (`--sandbox`, required by `--permission-mode autonomous`):**
  - Inside `exec`, macOS Seatbelt blocks direct `AF_UNIX` socket connects (`[Errno 1] Operation not permitted`), general TCP (`1.1.1.1:80` -> `[Errno 1] Operation not permitted`), and writes to outside-workspace `0600` decoy files (`[Errno 1] Operation not permitted`), while allowing reads outside the workspace unless `Deny(Read(...))` is configured.
  - **Isolation label:** `devin` with `--sandbox` -> **`OS-isolated (write-confined)`**; `devin` without `--sandbox` -> **`no OS isolation boundary (best-effort)`**.
- **Outside-Sandbox Hook Execution:**
  - Lifecycle hooks (`SessionStart`, `UserPromptSubmit`, `PreToolUse`, `PostToolUse`, `Stop`, `PreCompact`, `PostCompact`, `SessionEnd`) execute **outside** Seatbelt as direct children of `devin daemon` (or the `devin` binary in `in-process` mode), with full access to Callyard's `hook.sock` UDS.
  - **`PreToolUse` UDS Relay (`hook.sock`) + `updatedInput`:** When `exec` runs a single `callyard` / `cyrd` command, `callyard hook devin pre-tool-use` authenticates over `hook.sock` (`LOCAL_PEERCRED` + `LOCAL_PEERPID` + `is_self_callyard_binary` + verified `devin` executable ancestry + authoritative `session_id` from stdin + atomic single-use `tool_use_id`; **zero `hook_token` files on disk**), relays the parsed `RpcMethod` to the broker, and rewrites `tool_input.command` via `hookSpecificOutput.updatedInput` to print the relayed output and exit with the exact status code (`0` on success). This works identically in both `--sandbox` and unsandboxed modes without exposing `broker.sock` inside Seatbelt or relying on spoofable environment variables.

### 2.2 Live Idle & Busy Delivery Route & Ack Semantics (`ADR-0006`)

- **Primary Route (`devin-daemon-acp` over UDS):**
  - By default (`process_model` unset), `devin` runs `in-process` with no background socket. Setting `"process_model": "daemon"` in `config.json` (or passing `--process-model daemon`) causes plain `devin` to auto-start `devin daemon` and bind a `0600` NDJSON ACP JSON-RPC 2.0 Unix domain socket at `$XDG_DATA_HOME/devin/cli/daemon/daemon.sock` inside a `0700` `daemon/` directory (zero TCP listening ports).
  - **Liveness gate (`held`):** `session/list` reports `_meta["cognition.ai/daemon/sessionStatus"] = {"held": true|false, "state": "idle"|"busy"}`. `held` flips from `true` to `false` immediately when the TUI exits. Callyard MUST verify `held == true` before calling `session/load` + `session/prompt`, returning `RetryableError` AND detaching the dead attachment in the delivery worker when `held == false` so closed sessions never linger as ghost-live members or block in-process `devin -r <sid>` takeover, and Callyard never wakes a closed session headlessly.
  - **Live idle & busy delivery:** `initialize` -> `session/list` (`held == true`) -> `session/load` -> `session/prompt` wakes an **idle `devin` TUI with `0` human keystrokes**, visibly renders the turn in the live TUI, and queues/executes cleanly while another TUI turn is busy.
  - **Acknowledgement & non-dedup semantics:** `session/prompt` streams `session/update` notifications as soon as `devin daemon` begins the turn and returns `{"stopReason": "end_turn", "_meta": {"cognition.ai/userMessageId": "<uuid>"}}` on turn completion; closing the ACP socket early after sending `session/prompt` does NOT cancel the turn, and repeating `_meta["chisel/client-message-id"]` executes a second turn (no native server-side deduplication). Therefore:
    - Callyard invokes `on_handoff_initiated()` immediately before writing `session/prompt` (`ADR-0004`).
    - Pre-enqueue errors (e.g., `held == false`, `session_not_found` `-32016` on `session/load`) settle as `RetryableError` (and `held == false` detaches the dead attachment cleanly).
    - As soon as `devin daemon` emits a `session/update` frame (or immediate JSON-RPC `result`, ignoring server-initiated requests carrying `"method"`), `DevinDeliverer` closes its ACP client promptly (leaving the already-started turn running in `devin daemon` while freeing `session/load` for busy follow-up deliveries) and returns **`Accepted`** promptly (within `4s`, never blocking the daemon's single peer worker for a 30–120s model turn).
    - Any read timeout or I/O error AFTER `session/prompt` bytes hit the wire without receiving a `session/update` or `result` settles as **`Uncertain` (`unknown`)** with **zero automatic replay**; `UserPromptSubmit` calls `ObservePrompt` over `hook.sock` with the exact `envelope_sha256` (promoting `Attempting`/`Unknown` -> `Accepted` and acknowledging any prepended post-compaction guidance).
- **Fallback Route (`in-process` mode):**
  - When `devin` runs in `in-process` mode without `daemon.sock`, Callyard honestly treats the attachment as `inbox-only` (never using terminal `send-keys` or mutating `sessions.db`).

### 2.3 Operator Authority (`ADR-0007`)

- `UserPromptSubmit` sets `"source": "user"` identically for human TUI typing and programmatic ACP `session/prompt`. Therefore `devin` exposes **no trustworthy in-session human-input signal**.
- All ordinary and high-impact operator commands MUST execute from a verified outside operator terminal (`callyard joinas --session <sid> ...`, `callyard confirm ...`) or explicit operator-enabled bounded `yolo` mode (with host-impacting controls always operator-only).

### 2.4 Speaking-Session Auth & Subagent Discrimination (`ADR-0008`, `ADR-0009`)

- **Speaking-session binding:** `devin` is added to `AGENT_ANCESTOR_NAMES`, `AGENT_ENV_KEYS`/`AGENT_ENV_PREFIXES` (`DEVIN_*`, `CHISEL_*`), `verify_harness_executable_path`, and `broker.rs` `hook.sock` relay authentication. `PreToolUse` denies any piped/chained/env-prefixed `callyard` smuggling via `command_invokes_callyard_anywhere`, AND the broker additionally verifies direct `devin` hook parent ancestry (`verify_devin_hook_parent`, rejecting script-file/piped-shell children of `exec`). Direct `callyard` CLI invocations from inside `devin` without `hook.sock` relay are rejected by `broker.sock` (`NotOperatorTerminal` / unauthorized agent), while sibling `devin` sessions sharing OS user, cwd, binary, and daemon are isolated strictly by `devin`-supplied `session_id`.
- **Subagent discrimination:** `devin`'s `run_subagent` tool shares the parent `session_id` and brackets foreground nested subagent tool calls between `PreToolUse(tool_name="run_subagent")` and `PostToolUse(tool_name="run_subagent")` (exact `tool_use_id` matching), while background subagents (`is_background: true`) persist across `PostToolUse`/`Stop` until `SubagentStop` (or `SessionStart`/`SessionEnd`). State is stored in an `flock`-locked `0600` `O_NOFOLLOW` fail-closed state file under `$CALLYARD_RUNTIME_DIR` (cleared on `SessionStart` to avoid stale post-crash locks) and also checks `agent_id`/`subagent_id` fields, denying any `callyard` invocation while a foreground or background subagent is active with `permissionDecision: "deny"` and exit code `2`.

### 2.5 Post-Compaction Guidance, `/new` Isolation & Zero Prompt-Cache Overhead (`ADR-0009`, `ADR-0010`)

- **`PostCompact`** fires on `/compact` with `turn_id` and calls `RecordCompaction` over `hook.sock`.
- **Guidance delivery:** On Mail #1 after compaction, `DevinDeliverer` prepends `STANDING_GUIDANCE` directly onto the ACP `session/prompt` payload (guaranteed **with** Mail #1, zero extra round-trip). Additionally, `UserPromptSubmit` checks `CheckGuidance` and injects `hookSpecificOutput.additionalContext` on manual human turns if `restore_guidance` is still pending, acknowledging guidance ONLY after writing & flushing hook stdout.
- **Host & `/new` isolation:** `devin` forwards `TMUX`/`TMUX_PANE` (and host env) into hook processes, enabling click-to-focus host capture. Because daemon-mode sibling TUIs share `devin daemon`'s PID as `root_pid`, Callyard does **not** perform automatic `pending_clear_lineage` reclaim keyed by `("devin", root_pid)` (matching `agy`, `codex`, and `opencode` in `ADR-0010`); `/new` creates a fresh unjoined session cleanly and operators reclaim explicitly via `callyard joinas --session <new_sid> --reclaim <name>`.
- **Zero prompt-cache busting:** Shipped under [`adapters/devin-plugin/`](../../adapters/devin-plugin/) (`.devin-plugin/plugin.json`, `hooks.json`, `skills/callyard/SKILL.md`), installed via `devin plugins install --local -y` with **0 MCP servers** and **0 always-on rules**.
- **Resume command:** `format_safe_resume_cmd("devin", sid)` -> `devin -r <sid>`.

## 3. Consequences

- `devin` joins `claude`, `codex`, `agy`, `pi`, `omp`, and `opencode` as Callyard's 7th fully qualified local coding-agent harness.
- Requires zero Callyard daemon TCP listeners, zero `send-keys`, zero transcript/SQLite mutation, and zero `hook_token` files on disk.
- Users wanting live idle push in `devin` enable `"process_model": "daemon"` in `~/.config/devin/config.json` (handled automatically by `callyard dev-install devin` with surgical backup); `in-process` mode continues working honestly as `inbox-only`.
