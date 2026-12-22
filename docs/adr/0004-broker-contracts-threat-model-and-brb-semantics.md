# ADR-0004: Broker Contracts, Hybrid Operator Threat Model, Bounded YOLO & `brb` Semantics

- **Status:** `ACCEPTED`
- **Date:** 2026-12-18 (amended 2026-12-19 in `M0.3` with bounded-YOLO table & M0.2 review fixes)
- **Milestone:** `M0.2` / `M0.3` (integrating Codex's [`IMPLEMENTATION_PLAN_REVIEW.md`](../IMPLEMENTATION_PLAN_REVIEW.md) & [`M0_2_REVIEW.md`](../M0_2_REVIEW.md) and Claude's [`PLAN_REVIEW_CLAUDE.md`](../PLAN_REVIEW_CLAUDE.md) & [`M0_2_REVIEW_CLAUDE.md`](../M0_2_REVIEW_CLAUDE.md))
- **Supersedes / Refines:** `docs/SPEC.md` L92 (`--then` "exactly once" phrasing), L84/L89 (`!callyard brb` foreground blocking), and broker contracts in `docs/ARCHITECTURE.md`

## Context

Independent pre-M1 reviews surfaced security, concurrency, durability, and usability gaps that must be locked before `M1a` probes and `M2a` schema/RPC freezes:
1. A user-owned `0600` token file is readable inside default agent sandboxes and cannot serve as a cryptographic proof against same-user unsandboxed agents. Keystroke injection (`tmux send-keys`, `cmux` terminal send) into a same-user terminal cannot be prevented at the broker alone.
2. Operator-requested local `yolo` mode needs an exact permissions boundary and startup authorization sequence so an agent cannot self-enable `yolo`, escape its sandbox via daemon-executed event commands, or spoof `callyard operator`.
3. Distinguishing top-level roots from subagents does not authenticate *which* joined root sent a `callyard send` or `show` call.
4. Lost CLI acknowledgements, races between worker claim/attempting and `pause`/`leave`/`dnd`, duplicated hold statuses vs. flags, missing `Stored → Replied` / attempt-bound `Unknown → Accepted` transitions, stalled peer queues delaying `brb`, short-ID collisions across kinds, and shell-interpolated event commands each create concrete failure modes.
5. `SPEC.md` L92 specifies both "exactly once" and "an uncertain command is never rerun" — mathematically **at-most-once** — and `!callyard brb` blocking inside a harness can deadlock a session from replying to its own notice.

## Decision

### 1. Hybrid Operator Threat Model & Bounded Guardrail Modes (`standard` | `relaxed` | `yolo`)
- **What Callyard defends against:** Confused, over-eager, or prompt-injected agents invoking Callyard control commands, and peer messages impersonating the operator.
- **What Callyard does NOT defend against:** Hostile unsandboxed code running as the same OS user.
- **No bogus file-secret claims:** Drop the `0600` token file as a cryptographic/secret operator proof.
- **Per-mode isolation audit (`M1a-03` → `ADR-0007`):** Audit each `(harness, permission_mode)` — including unsandboxed modes such as Codex `danger-full-access` — for access to the database/WAL, hook configs, installed binaries, event commands, and approval surfaces. Label modes without OS isolation explicitly as **"no OS isolation boundary (best-effort human-intent gating)"** in status/doctor output while keeping them usable.
- **Keystroke injection:** `tmux send-keys` and `cmux` terminal send are probed in `M1a-03` and recorded in `ADR-0007` as a known same-user limitation (`known_limitation_signed_off`), not an impossible hard gate.

#### Exact Permissions Table Across Modes (Locked in `M0.3`)

| Control / Action | `standard` *(default)* | `relaxed` *(opt-in)* | `yolo` *(bounded local opt-in)* |
|---|---|---|---|
| Own `joinas`, `leave`, `rename`, `describe`, `subscribe`, `unsubscribe`, `dnd`, `mute` | Operator (verified outside terminal or harness human-input signal) | Operator (skip redundant prompts) | **Authenticated local root** (zero prompts) |
| Yard `pause`, `resume`, `quiet-hours`, ordinary `brb` (without `--then`) | Operator | Operator (skip redundant prompts) | **Authenticated local root**; actor recorded & `brb` notice attributed to `@<agent> (yolo brb)` — NEVER `callyard operator` |
| High-impact host controls: `brb --then` *(outside terminal only)*, `purge`, daemon event-command edits, telemetry export edits, `install`/`dev-install`/`uninstall`, urgent-alert ACL edits | **Operator + atomically bound OOB confirmation** | **Operator** (skip redundant terminal prompts) | **Operator ONLY** (skip redundant prompts; NEVER agent-callable so sandboxed agents cannot run unsandboxed daemon commands) |
| Changing `guardrails` mode (`config set guardrails ...` or cold-start `--dangerously-skip-guardrails`) | **Operator + OOB confirmation** | **Operator + OOB confirmation** | **Operator ONLY** (returning to `standard` directly allowed without friction; rechecks/revokes outstanding grants immediately) |
| Subagent joining, reading other members' mail (`show`), impersonation, full `watch`, peer-message privilege escalation, remote `M7` peer controls | **Denied** | **Denied** | **Denied** (unchanged in every mode) |

#### Cold-Start `--dangerously-skip-guardrails` Authorization & Precedence
- `callyard daemon --dangerously-skip-guardrails` is a **process-only** override (never overwrites persisted `meta.guardrails_mode`).
- On cold start, the daemon verifies the starter via the positive operator-terminal check (controlling TTY + interactive terminal/login ancestry, rejecting agent shells and detached `ppid == 1` processes). If operator authorization cannot be proved, the daemon **refuses the flag**, starts in `standard` (or persisted mode if not `yolo`? — strictly starts in `standard` if unverified!), and logs an explicit warning.
- Precedence: the process-only flag applies only for that process lifetime; on service restart (e.g., `launchd`), persisted `meta.guardrails_mode` governs. `callyard config set guardrails standard` immediately transitions the live daemon back to `standard` and rechecks/revokes any outstanding grants that violate `standard`.
- Active non-standard modes always display an unmistakable badge (`[GUARDRAILS: RELAXED]` / `[GUARDRAILS: YOLO]`) in `list`, `watch`, and `doctor`.
- **External file edits (`dev-install`/`install`):** Consume operator approval with a durable intent record **before** modifying external hook/config files, then record completion or interruption separately (since SQLite cannot roll back filesystem edits).

### 2. Speaking-Session Authentication & Per-Principal Authorization
- Every session-originated CLI/hook call presents a verified binding to its active attachment over the **same** selected transport and permission mode qualified in `M1a` (`ADR-0005` + `ADR-0007` + `ADR-0008`). The broker derives sender identity exclusively from that binding; CLI flags and env vars are untrusted claims. Clients verify daemon endpoint identity/ownership.
- Strict per-principal ACLs:
  - **Unjoined top-level root:** May request its own join/suggestion flow only; zero access to mail, history, or `watch`.
  - **Joined root:** Directory (`list`/`find`), own `inbox` and `owed`, `show` ONLY for messages where it is sender or frozen recipient (returning per-recipient delivery status for the sender), `send`/`reply` strictly as its current `(conversation_id, membership_epoch)` (plus bounded local `yolo` actions only when local `yolo` is active).
  - **Hook / adapter:** Lifecycle and delivery RPCs for its bound attachment only; never grants operator authority.
  - **Operator (verified surface):** All yard controls, host-impacting controls, and full `watch` feed; outside terminals target specific unjoined roots via `joinas --session <id>` and joined members via `--for @name`.
  - **Unknown caller, stale attachment, or subagent:** Deny by default.
- A free-standing `callyard send --type 3` **never** closes a Type-2 request obligation; only an authenticated `callyard reply <id>` linked to the original message does.

### 3. Wire Encoding, Idempotency, Ordered Delivery & Orthogonal Holds
- **Numeric `MessageType` on the wire:** `MessageType` serializes/deserializes strictly as integer `1..=6` (shared with TypeScript adapters), never as a string variant name.
- **Client `op_id` idempotency & CLI retry recovery:** Every mutating RPC carries a client-generated `op_id`. In one SQLite transaction, the broker stores `(caller_principal, op_id, request_digest, result_json, expires_at)` alongside domain writes. Matching retries return the cached result without re-resolving `@all`; mismatched digests fail; one-use approvals authorize at most one mutation even when re-fetched. The CLI itself retries transient transport failures with the **same `op_id`**; if outcome remains uncertain, the CLI prints the `op_id` and `callyard op <op_id>` so the caller can inspect the outcome without creating a duplicate.
- **No pending-message batching in v1:** Strictly **one envelope per native submission** (`1:1`), keeping delivery accounting, retries, and crash recovery unambiguous.
- **Separate Type-5 Priority Lane:** Operator/restart `type 5` (`brb`) notices use their own delivery lane and **skip** any stalled or backing-off peer mail queue for the same recipient.
- **Orthogonal `HoldFlags` + Complete `DeliveryStatus` Transitions:**
  - `HoldFlags { paused, dnd }` are stored independently of transport `DeliveryStatus` (`Stored`, `Claimed`, `Attempting`, `Accepted`, `Replied`, `Expired`, `Unknown`, `FailedRetryable`, `Dropped`), eliminating duplicate state machines and guaranteeing that clearing `pause` while `dnd` is set never transiently exposes a delivery as claimable.
  - Display labels derive cleanly from `(status, holds)` (`held (paused+dnd)`, `held (paused)`, `held (dnd)`, `stored`, `accepted`, etc.). `accepted` is NEVER displayed as "seen" or "read".
  - `resume --drop-held` drops only `paused && !dnd` deliveries unless `--include-dnd` is explicitly passed.
  - Legal transitions:
    - `Stored → Claimed | Replied | Expired | Dropped` (`Stored → Replied` covers inbox-only retrieval handoff per `SPEC.md` L48–L50; inbox retrieval marks handoff cleanly and prevents redundant later push; held mail obeys the same visibility policy across `inbox` and `show`).
    - `Claimed → Attempting | Stored | Expired | Dropped` (`Claimed → Stored` on crash before native I/O).
    - `Attempting → Accepted | FailedRetryable | Unknown | Replied | Dropped` (`Attempting → Dropped` is the atomic single-transaction equivalent of `Attempting → FailedRetryable → Dropped` when an attempt explicitly fails pre-queue after the recipient membership has already transitioned to `left`).
    - `Unknown → Accepted | Replied` (`Unknown → Accepted` ONLY on an authenticated, attempt-bound native observation tied to the exact `(attempt_id, recipient_epoch, native_corr_id)` while preserving the original uncertain attempt record — a hook seeing a copied short ID is NEVER sufficient).
    - `Replied`, `Expired`, `Dropped` are terminal (late callbacks never overwrite reply evidence).
- **Ordered per-recipient peer stream & dispatch barrier:** Deliveries carry `(recipient_seq, claim_owner, daemon_gen, expected_attachment_gen, attempt_id)` with `UNIQUE(msg_id, recipient_conv_id, recipient_epoch)`. Later peer mail waits behind `FailedRetryable` and advances past `Unknown` with a visible gap. A short dispatch barrier serializes the final dispatch decision against `pause`, `leave`, `reclaim`, attachment replacement, and `dnd` right through initiation of native handoff (keeping SQLite transactions out of native I/O).
- **Durability disclosure:** Keep SQLite `WAL` + `synchronous=FULL`; evaluate macOS `PRAGMA fullfsync = ON` in `M2a` and document process-crash vs. OS-reboot vs. power-loss durability separately.

### 4. Unified Short-ID Registry, Request Obligations, Safe Event Commands & Retention from `M2a`
- **Unified `short_id_registry`:** Single namespace across `message`, `event`, and `brb_run`, requiring ASCII alphanumeric first char (`[a-z0-9]`). Purged entries keep minimal tombstones so retired codes are never silently reused.
- **Separate `request_obligations` table:** Tracks Type-2 requests per `(msg_id, recipient_conv_id, recipient_epoch)` independently of transport status. For `A → B, C`, B's reply closes only B's obligation. At most one reminder per eligible recipient (unique `reminder_key`), suppressed for unsubmitted, approval-pending, `unknown`, expired, dropped, or departed recipients, and rechecked immediately before dispatch.
- **Strict rendered 2 KiB cap & invisible-text defense:** Rendered inline messages (including header, summarized recipient list `<= 5` inline + `+N more`, `"  | "` continuation markers, and `callyard show <id>` hint) never exceed the 2 KiB budget; join descriptions cap at 256 bytes; Unicode tag chars (`U+E0000..=U+E007F`) and invisible smugglers (`U+200B`, `U+2060..=U+2064`, `U+FEFF`, etc.) are stripped while preserving `U+200D` (ZWJ), `U+200C` (ZWNJ), and emoji variation selectors (`U+FE0F`).
- **Safe non-shell event commands & 150 ms total hook budget:** Direct `execve` (operator-configured executable + fixed args, structured JSON on stdin, minimal env, trusted cwd — never shell string interpolation), bounded timeout/output/concurrency/recursion. The 150 ms hook timeout bounds the entire hook round-trip (including a connected stalled daemon).
- **Socket hygiene & retention sweep starting in `M2a`:** Verify owner UID, mode `0700`, `O_NOFOLLOW`/refuse symlinks, auto-recover on `/tmp` cleanup. Enforce configurable **30-day default retention** with the first periodic sweep + clock-controlled test landing in **`M2a`** (covering bodies, cached `op_id` results, pending approvals, event payloads, resume notes, and logs as each arrives, while keeping minimal short-ID tombstones).
- **Zero listening network ports in v1 (`M0`–`M6`):** Optional `M6` OTel exporter is off by default and strictly opt-in outbound with an explicit field allowlist.

### 5. Planned Restart (`brb`) Refinements
- **At-most-once `--then` (supersedes `SPEC.md` L92 "exactly once"):** Outside operator terminal only; bound atomically to `(invoking_client_id, canonical_cmd_hash, run_id, roster_revision)`; explicit `uncertain` outcome and zero automatic reruns if the terminal vanishes mid-launch.
- **Non-blocking `!callyard brb` / `/callyard brb`:** Dispatches notices and returns immediately (`callyard brb --status [run_id]` or `watch` shows live tally); never infers readiness from initiating `brb`.
- **Exact run-status check before shutdown work:** Embedded type-5 guidance and hooks require verifying the exact `run_id` (`callyard brb --status <id>`) is still active for this membership **before** stopping tasks; if cancelled, superseded by a newer run B, or status is unavailable, do zero shutdown work.
- **Roster & lifecycle edge cases:** Quitting mid-countdown transitions to `departed_mid_run` (neither stalling `--then` forever nor silently counting as `ready`). Returned resume notes are visibly separated as agent-authored data.

## Consequences

- `M1a` qualifies transport + operator authority + speaking-session identity **together** on the same version/mode/transport path, plus probes `!callyard` distinguishability.
- `M2a` pulls in `callyard confirm` (outside terminal), `--session`/`--for` target options, `callyard op`, `show` delivery status, and the first 30-day retention sweep.
- `scripts/verify-milestone.sh` enforces strict probe matrices, executed non-ignored tests, structured live-test verdicts, `SPEC.md` SHA-256, and evidence path redaction.
