# ADR-0008: Speaking-Session Caller↔Attachment Authentication Binding

- **Status:** `ACCEPTED`
- **Date:** 2026-12-19
- **Milestone:** `M1a`
- **Evidence:** [`docs/evidence/M1a/04-session-auth.md`](../evidence/M1a/04-session-auth.md), [`docs/evidence/M1a/04-session-auth.result.json`](../evidence/M1a/04-session-auth.result.json), rerunnable probe [`probes/m1a/04-session-auth.py`](../../probes/m1a/04-session-auth.py)

## Context

`ADR-0004` requires the broker to derive sender identity from a verified caller↔attachment binding — never from CLI flags (`--from`), environment variables (`CALLYARD_SESSION_ID`), or process ancestry alone. `M1a-04` qualified speaking-session authentication **jointly** on the exact same `(harness, route, version, sandbox_mode, permission_mode)` tuples qualified in `ADR-0005` (`01-sandbox-transports`) and `ADR-0007` (`03-operator-auth`):

- **Claude Code `2.1.353`** (`route="uds"`, `sandbox_mode="sandbox-enabled"`, `permission_mode="allowedTools-Bash"` via `sandbox.network.allowUnixSockets` + outside-sandbox `SessionStart`/`PreToolUse` hook single-use nonce binding with `root_pid` ancestry, `tool_use_id`, canonical `command_sha256`, and TTL expiry; combined in-session plugin authentication under `sandbox-enabled` is deferred to `M2a`).
- **Codex `0.179.0`** (`route="pretool-hook-uds"`, `sandbox_mode="workspace-write"` AND `sandbox_mode="danger-full-access"`, both `permission_mode="never"` via outside-sandbox `PreToolUse` `updatedInput` UDS relay requiring explicit `attachment_id`, single-use `tool_use_id`, and verified `root_pid` ancestry).

Across all three qualified combinations, two live sibling top-level roots sharing the exact same OS user, working directory, harness binary, and host demonstrated all six required properties plus a 16-check adversarial broker security suite using real kernel `LOCAL_PEERCRED` (`peer_uid`) and `LOCAL_PEERPID` (`peer_pid`) credentials:
1. Distinct join registration (`sid_A != sid_B`) bound to each root's kernel-verified `root_pid` using strict exact executable matching (rejecting relative paths like `./other-dir/claude`, unverified callers, substring-comm impostors like `fake-claude-impostor`, cross-session PID hijacks, cross-harness reconnect hijacks `ERR_HARNESS_MISMATCH`, wrong-PID pending reconnect hijacks `ERR_RECONNECT_PID_MISMATCH`, and unauthorized session takeover `ERR_SESSION_TAKEOVER_UNAUTHORIZED`).
2. Outside operator approval of **only one** root executed from a real isolated `tmux -L` outside operator terminal using a single-use scope-bound `approval_code` (never writing the reusable `operator_token` to disk) and verified server-side (`approval_code` + `LOCAL_PEERCRED`/`LOCAL_PEERPID` + `lsof` FD 0/1 TTY + `ps ww`/`ps eww` clean env + fail-closed ancestor walk; rejecting unauthenticated calls `ERR_UNAUTHORIZED_OPERATOR`, rejecting `approval_code` on `reconnect_session`/`get_state`, and rejecting non-operator callers even with valid token `ERR_NOT_OPERATOR_TERMINAL`).
3. Speaking-session auth & anti-impersonation: `root_A` sends as `@alpha` (accepted); live in-sandbox nonce replay (`ERR_INVALID_OR_REPLAYED_NONCE`) and tampered body (`ERR_COMMAND_HASH_MISMATCH`) are rejected; `root_B` attempting to spoof `--from @alpha` and `CALLYARD_SESSION_ID=<sid_A>` is rejected (`ERR_UNJOINED_OR_IMPERSONATION`); unrelated OS PIDs presenting stolen `session_id`/`attachment_id`/nonces are rejected (`ERR_PEER_PID_MISMATCH`); omitted `attachment_id` is rejected (`ERR_MISSING_ATTACHMENT_ID`); expired nonces are rejected (`ERR_NONCE_EXPIRED`).
4. Reconnect & stale attachment refusal: rotating `att_A1` → `att_A2` and superseding `root_pid` via authenticated operator reconnect authorization bound strictly to `(rec.harness, expected_reconnect_pid)` and live `--resume` causes stale `attachment_id` and superseded `root_pid` callers (including a real two-process live test on both Claude UDS and Codex hook paths) to be rejected (`ERR_STALE_ATTACHMENT`) while the newly authorized active attachment succeeds.
5. Fork isolation: real `claude -p --resume <sid_A> --fork-session` and real `codex exec fork <sid_A>` both produce a brand-new `sid_fork != sid_A`, start unjoined in the broker, and are refused when spoofing `@alpha` or `sid_A`.
6. Client-side broker endpoint verification: clients verify `0700` parent directory mode, `st_uid == getuid()`, `lstat` + `O_NOFOLLOW` + `fstat` dev/ino equality, and owned non-symlink socket path — refusing symlinked sockets, symlinked parent directories, and `0755` directories.

## Decision

1. **Two Verified Binding Mechanisms (Zero Trust in CLI Flags or Env Vars):**
   - **Outside-Sandbox `PreToolUse` Relay (`codex` across all sandbox modes, `agy --sandbox`):** The harness invokes `callyard hook <harness> pre-tool-use` outside the sandbox with runtime-generated `session_id` (or `conversationId`), `tool_use_id`, and `tool_input`. The hook connects directly to Callyard's UDS (verified by `SO_PEERCRED` / `LOCAL_PEERPID` + `session_id` + active `attachment_id`), executes the authenticated action on the broker, and rewrites the tool command via `updatedInput` / `overwrite` to emit the broker response. Spoofed CLI flags or env vars inside the agent's command are ignored by the broker.
   - **Hook-Minted Single-Use Nonce (`claude`, qualified in `M1a-04`) & Planned In-Session Plugin Binding (`M2a`):** For Claude Code Bash calls over `sandbox.network.allowUnixSockets` UDS, `PreToolUse` registers a short-lived, single-use call nonce bound to `(session_id, active_attachment_id, tool_use_id, command_sha256)` on the broker (qualified jointly under `sandbox-enabled` in `M1a-04`). Replaying a spent nonce fails closed (`ERR_INVALID_OR_REPLAYED_NONCE`), while presenting a stale or superseded attachment fails closed (`ERR_STALE_ATTACHMENT`). For `/callyard` plugin actions in `M2a`, the in-session plugin will pass the runtime session ID from `$.session.info()` over its authenticated UDS connection (combined plugin authentication under `sandbox-enabled` is deferred to `M2a` qualification).
2. **Outside Operator Targeting for Unjoined Siblings:** `callyard joinas <name> --session <sid>` (and `leave`/`rename`/`describe --for @name`) targets an exact unjoined session ID when multiple sibling roots exist on the same machine, so outside approval binds precisely one root.
3. **Attachment Epoch Rotation & Fork Isolation:** Every `SessionStart` / reconnect creates a fresh `attachment_id` (incrementing `attachment_epoch`), immediately invalidating prior attachment bindings. Any forked session receives a new `session_id` from the harness and starts strictly unjoined; inherited environment variables or prompt context from the parent conversation cannot authorize sends as the parent handle.
4. **Mandatory Client-Side Broker Verification:** Every `callyard` CLI invocation and hook client MUST verify the broker directory (`0700`, `st_uid == getuid()`, non-symlink via `O_NOFOLLOW` + `fstat`) and socket (`st_uid == getuid()`, non-symlink `AF_UNIX`) before transmitting any request.
5. **Mode-Transparent Threat Boundary:** In modes without OS isolation (`claude default`, `codex danger-full-access`, `agy default`), these checks defend against confused, over-eager, or prompt-injected agents and accidental sibling mix-ups — not hostile unsandboxed code attacking same-user hook files or processes (`ADR-0004`, `ADR-0007`).

## Alternatives Considered

- **Trusting `CALLYARD_SESSION_ID` env var or `--from @handle` CLI flags:** Rejected — trivially spoofed by any sibling root or prompt-injected agent.
- **Process-ancestry (`PPID`) lookup alone:** Rejected — defeated by sibling roots sharing the same harness daemon/binary, detached processes (`ppid == 1`), and hooks invoked across helper trees.
- **Per-session `0600` bearer token file in `/tmp` or `$HOME`:** Rejected — `M1a-03` confirms default sandboxes can read same-user `0600` files, so a sibling root could read another session's token file.

## Consequences

- `M2a` (`callyard-store` + `callyard-daemon` + `callyard-cli`): Implement `attachments` table with monotonic `attachment_epoch`, single-use `PreToolUse` call-binding tokens, outside-sandbox `PreToolUse` UDS relay for Codex, `joinas --session <id>`, and mandatory client endpoint verification.
- `M2b` & `M5`: Extend the same verified caller↔attachment contract to `agy` (`conversationId`), `pi`, `omp`, and `opencode` adapters.

## Addendum (2026-12-28): Centralized Opt-In Override for Harness `!` Bang-Shell Escapes

- **Strict Default Preserved (`auth.bang-shell-session-auth = false`):** Direct `! cyrd ...` shell escapes inside harnesses like `agy` and Claude Code bypass `PreToolUse`/`PreInvocation` hooks and are rejected by default with actionable guidance directing the operator to `/callyard ...`, an outside terminal, or the explicit host-level override.
- **Operator-Controlled Centralized Override (`callyard config set auth.bang-shell-session-auth true`):**
  - Strictly orthogonal to `yolo` mode (never tied to `guardrails = yolo`).
  - Operator-only and OOB-confirmed to enable (`ActionClass::HighImpactHostControl`); disabling (`false`) immediately restores strict `ADR-0008` without friction.
  - Visibly surfaced in `callyard config list` and `callyard doctor`.
  - When enabled, the daemon inspects the peer's kernel ancestry (`verify_harness_executable` on the ancestor PID) and kernel OS environment (`sysctl KERN_PROCARGS2` on macOS / `/proc/<pid>/environ` on Linux — never trusting CLI flags or self-reported claims), rejects obvious subagents (`ANTIGRAVITY_CONVERSATION_ID != ANTIGRAVITY_ROOT_CONVERSATION_ID`), verifies `root_pid` ancestry against any already-registered active attachment, and binds strictly as a speaking session (`UnjoinedRoot` / `JoinedRoot`) — **never** granting operator authority.
  - Trade-off disclosed on confirmation: because the OS kernel cannot distinguish a human-typed `! cyrd` subshell from a non-hook script or Claude subagent running inside the same harness root process, operators opt in explicitly at the host daemon level only when they want `session-link`-style `! cyrd` ergonomics.
