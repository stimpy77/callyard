# ADR-0004: Broker Contracts, Hybrid Operator Threat Model & `brb` Semantics

- **Status:** `ACCEPTED`
- **Date:** 2026-12-18
- **Milestone:** `M0.2` (Plan revision integrating Codex's [`IMPLEMENTATION_PLAN_REVIEW.md`](../IMPLEMENTATION_PLAN_REVIEW.md) and Claude's [`PLAN_REVIEW_CLAUDE.md`](../PLAN_REVIEW_CLAUDE.md))
- **Supersedes / Refines:** `docs/SPEC.md` L92 (`--then` "exactly once" phrasing), L84/L89 (`!callyard brb` foreground blocking), and broker contracts in `docs/ARCHITECTURE.md`

## Context

Two independent reviews of the initial implementation plan surfaced critical security, concurrency, durability, and usability gaps that must be settled before `M1` probes and `M2` schema/RPC freezes:
1. A user-owned `0600` token file is readable inside default agent sandboxes (verified by Claude's review on Codex `0.179.0`) and cannot act as a cryptographic proof against same-user unsandboxed agents. Keystroke injection (`tmux send-keys`, `cmux` terminal send) into a same-user terminal cannot be prevented at the broker alone.
2. Distinguishing top-level roots from subagents does not authenticate *which* joined root sent a `callyard send` or `show` call when two roots share a user, cwd, harness, and host.
3. Lost CLI acknowledgements on `@all` broadcasts, races between worker claim/attempting and `pause`/`leave`/`dnd`, missing delivery transitions (`unknown → replied`, `claimed → stored`, `held_dnd` expiry), pending-message batching ambiguity, short-ID collisions across kinds, and shell-interpolated event commands each create concrete failure modes.
4. `SPEC.md` L92 specifies both that `--then` runs "exactly once" and that "an uncertain command is never rerun" — mathematically **at-most-once**. Additionally, `!callyard brb` blocking in the foreground inside a session can deadlock that session from replying to its own notice.

## Decision

### 1. Hybrid Operator Threat Model
- **What Callyard defends against:** Confused, over-eager, or prompt-injected agents invoking Callyard control commands, and peer messages impersonating the operator.
- **What Callyard does NOT defend against:** Hostile unsandboxed code running as the same OS user.
- **No bogus file-secret claims:** Drop the `0600` token file as a cryptographic/secret operator proof.
- **Per-mode isolation audit (`M1a-03` → `ADR-0007`):** Audit each `(harness, permission_mode)` — including unsandboxed modes such as Codex `danger-full-access` — for access to the database/WAL, hook configs, installed binaries, event commands, and approval surfaces. Label modes without OS isolation explicitly as **"no OS isolation boundary (best-effort human-intent gating)"** in status/doctor output while keeping them usable.
- **Authorization tiers (`guardrails` mode: `standard` [default] | `relaxed` | `yolo`):**
  - **`standard` *(default)*:** Ordinary operator actions (`joinas`, `leave`, `rename`, `describe`, `subscribe`, `unsubscribe`, `pause`, `resume`, `dnd`, `mute`, `quiet-hours`, `brb` without `--then`) require a verified harness human-input signal (e.g., Claude `origin == composer`) or an operator terminal outside any agent (rejecting detached `ppid 1` processes). High-impact operator actions (`purge`, `brb --then`, urgent-alert ACL changes, telemetry/event-command/installation edits, and changing `guardrails` mode) additionally require out-of-band confirmation (notification button or independent confirmation) bound atomically to `(action, target_conv_id, target_epoch, canonical_args_hash, run_or_request_id, expires_at)` and consumed in the same SQLite transaction as the mutation. A pending confirmation ID is a lookup key only, never standalone proof.
  - **`relaxed` *(opt-in)*:** Preserves agent-vs-operator distinction while skipping extra OOB confirmation popups for operator-terminal commands.
  - **`yolo` *(explicit opt-in via `callyard config set guardrails yolo` or `callyard daemon --dangerously-skip-guardrails`)*:** Mirrors Codex yolo / Claude & `agy` `--dangerously-skip-permissions` by turning off operator-only guardrails and confirmation prompts for local sessions on a trusted personal machine. Enabling `yolo` mode itself always requires the human operator (never agent-callable). Crash-safe delivery, anti-header-forgery framing, non-shell `execve` event commands, zero listening ports in v1, and remote-peer isolation (`M7` peers NEVER inherit local `yolo` rights) remain enforced in all modes. Active non-standard modes display an unmistakable badge (e.g. `[GUARDRAILS: YOLO]`) in `list`, `watch`, and `doctor`.
  - Keystroke injection (`tmux send-keys`, `cmux` terminal send) is probed and documented in `ADR-0007` as a known same-user limitation, not an unachievable hard gate.

### 2. Speaking-Session Authentication & Per-Principal Authorization
- Every session-originated CLI/hook call must present a verified binding to its active attachment (qualified harness channel or broker-issued per-attachment capability isolated from sibling sessions, designed in `M1a-04` → `ADR-0008`). The broker derives sender identity exclusively from that binding; CLI flags and env vars are untrusted claims. Clients verify the daemon endpoint identity/ownership.
- Strict per-principal authorization table:
  - **Unjoined root:** May request its own join/suggestion flow only. Zero access to mail, history, or `watch`.
  - **Joined root:** Directory (`list`/`find`), own `inbox` and `owed`, authorized message bodies (`show` ONLY where it is sender or frozen recipient), `send`/`reply` strictly as its current `(conversation_id, membership_epoch)`.
  - **Hook / adapter:** Lifecycle and delivery RPCs for its bound attachment only. Never grants operator authority.
  - **Operator (verified surface):** Yard controls and full `watch` stream.
  - **Unknown caller, stale attachment, or subagent:** Deny by default.
- A free-standing `callyard send --type 3` **never** closes a Type-2 request obligation; only an authenticated `callyard reply <id>` linked to the original message does.

### 3. Idempotent Mutations, No v1 Batching & Complete Delivery State Machine
- **Client `op_id` idempotency:** Every mutating RPC carries a client-generated `op_id`. In one SQLite transaction, the broker records `(caller_principal, op_id, request_digest, result_ids)` alongside domain writes. Matching retries return the original result without re-resolving `@all` or duplicating writes; mismatched digests fail; one-use approvals authorize at most one mutation even if the response is re-fetched.
- **No pending-message batching in v1:** Each native submission carries **one** envelope (`1:1` envelope-to-submission) so delivery outcomes, retries, and crash recovery stay unambiguous per message ID.
- **Ordered per-recipient delivery:** Deliveries carry a durable per-recipient sequence (`recipient_seq`), claim owner, daemon generation, expected `attachment_gen`, and `attempt_id`, with a `UNIQUE(msg_id, recipient_conv_id, recipient_epoch)` constraint. One ordered submission stream runs per recipient: later peer mail waits behind `failed_retryable` and advances past a recorded `unknown` with an explicit gap marker. Broker submission order is reported separately from native processing order.
- **Complete transitions & honest labels:**
  - `claimed → stored` on worker/daemon crash (zero native I/O occurred).
  - `attempting → unknown` on crash/ambiguous I/O (never auto-retried, never auto-falls back to a second route).
  - `unknown → replied` and `accepted → replied` both allowed; a late delivery callback can never erase a recorded `replied` outcome (both attempt outcome and reply evidence are preserved).
  - `accepted` strictly means the harness accepted submission (may still be approval-pending in Claude); UI and CLI never render it as "seen" or "read".
  - `held_paused` and `held_dnd` are tracked independently (separate hold flags/columns + explicit `held_dnd → expired` and `held_dnd → stored` transitions) so clearing `pause` never releases DND mail and vice versa; `resume --drop-held` drops only mail held due to `pause` unless `--include-dnd` is explicitly passed.
- **Durability disclosure:** Keep SQLite `WAL` + `synchronous=FULL`; document process-crash vs. OS-reboot vs. power-loss durability separately and evaluate macOS `PRAGMA fullfsync = ON` in `M2a`.

### 4. Dispatch Barrier & Ownership Fencing
- Serialize the final dispatch decision against `pause`, `leave`, `/clear --reclaim`, attachment replacement, and `dnd` using a short dispatch barrier extending through initiation of the native handoff (without holding SQLite transactions open across native I/O).
- A successful `pause` guarantees no earlier worker can start a new peer, event, or reminder submission (reporting any already in flight). Alerts and authorized `brb` traffic remain exempt.
- `attachment_gen` increases strictly monotonically per conversation across processes. Uncertain ownership holds rather than guessing. A returning 30-day `gone` member never displaces a reassigned name or inherits history.

### 5. Unified Short-ID Registry & Separate Request Obligations
- One unified `short_id_registry` maps short IDs across `message`, `event`, and `brb_run` kinds to full IDs. Purged entries keep minimal tombstones so a retired code is **never silently reused** while transcripts may still cite it (lookup returns an explicit `purged/unavailable` error; lengthen codes as needed).
- Type-2 request tracking lives in a dedicated `request_obligations` table keyed by `(msg_id, recipient_conv_id, recipient_epoch)`: for `A → B, C`, B's reply closes only B's obligation. At most one reminder is scheduled per eligible recipient via a unique durable key, suppressed for unsubmitted, `unknown`, expired, dropped, or departed recipients, and rechecked for an existing reply immediately before dispatch.

### 6. Safe Non-Shell Event Commands, Hook Budget, Socket Hygiene & Default Retention
- **Event commands:** Execute via direct `execve` (operator-configured executable + fixed args, structured JSON on stdin, minimal env, trusted cwd — **never** shell string interpolation), with bounded timeout, output size, concurrency, and recursion depth.
- **Hook budget & backpressure:** The 150 ms hook timeout bounds the **entire** hook round-trip (including a connected but stalled daemon); on timeout the harness continues and protected ops stay denied. Narrow tool-hook matchers to `callyard` where supported and measure unjoined hook latency in `M2a`. Cap queued bytes, recipient expansion, and frame sizes; emit explicit sequence gaps to slow `watch` clients rather than blocking delivery.
- **Socket directory hygiene:** When using `/tmp` (or any shared temp directory), verify owner UID and `0700` mode, refuse symlinks and pre-existing untrusted folders (`O_NOFOLLOW`), and auto-recover cleanly if macOS `/tmp` cleanup removes the directory.
- **Default retention from `M2`:** Because bodies and resume notes are stored plaintext in SQLite from `M2a`, enforce a configurable default retention period of **30 days** starting in `M2` (leaving minimal short-ID tombstones intact).
- **Network port clarity (`M6`):** Version 1 opens **zero listening network ports**. Optional `M6` OpenTelemetry export (`callyard-telemetry`, off by default) is strictly opt-in outbound traffic using an explicit field allowlist.

### 7. Planned Restart (`brb`) Refinements
- **At-most-once `--then` (supersedes `SPEC.md` L92 "exactly once"):** Because the invoking terminal can vanish between grant and launch or between launch and completion, `--then` guarantees **at-most-once** authorized launch with an explicit `uncertain` outcome and zero automatic retries.
- **`--then` restricted to outside operator terminals:** Disallowed from inside harness sessions where TTY/sudo prompts may be unavailable. Grants bind atomically to `(invoking_client_id, canonical_cmd_hash, run_id, roster_revision)`; refreshes cannot silently change `--then` or transfer a grant.
- **Non-blocking `!callyard brb`:** When invoked inside a harness session, `brb` dispatches type-5 notices and returns promptly so the session is not blocked from answering its own notice; live progress is viewed via `callyard brb --status` or `callyard watch`. Initiating `brb` never implies readiness.
- **Roster & lifecycle edge cases:** A member quitting mid-countdown transitions to `departed_mid_run` (neither stalling `--then` forever nor silently counting as `ready`; prompts operator decision). Explicit transitions cover `wait pls`, timeout, no-`--then` completion, host-only restart, and delayed login after reboot (timer origin tracked cleanly apart from delayed login daemon start).
- **Resume-note attribution & stale type-5 defense:** Returned resume notes are visibly marked as agent-authored data (separate from operator instructions; never supplying command arguments or permissions). Before acting on a queued type-5 notice, the harness hook (or an explicit run-status check where hooks cannot intercept consumption) verifies the `run_id` is still active so cancelled/post-reboot notices trigger no shutdown work.

## Consequences

- `M1` splits into **`M1a`** (go/no-go probes) and **`M1b`** (remaining probes + `pi`/`omp`/`opencode` delivery smoke tests), with machine-readable JSON verdicts verified by `scripts/verify-milestone.sh`.
- `M2` splits into **`M2a`** (minimal Claude↔Codex + fake-adapter failure suite + reversible dev installer) and **`M2b`** (full core, fan-out, join events, pause, reclaim, safe event commands, minimal Swift notifier, and ≥3-root interactive matrix).
- `M3` introduces a minimal reversible `launchd` agent for real reboot testing (graduated to full `callyard install` in `M6`).
- `M1` empirical ADRs occupy `ADR-0005` through `ADR-0011`.
