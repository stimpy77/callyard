# Callyard Architecture

> Authoritative architecture & invariant reference aligned with [`docs/SPEC.md`](SPEC.md) and [`docs/adr/README.md`](adr/README.md) (`ADR-0001`–`ADR-0004`, plus `ADR-0005`–`ADR-0011` as `M1a`/`M1b` complete).

## 1. Crate & Component Boundaries

One Cargo workspace compiles into a single native binary (`callyard`, symlinked as `cyrd` on install):

| Crate | Layer | Responsibility | Introduced In |
|---|---|---|---|
| `callyard-protocol` | Pure / No OS UI | Wire framing (versioned length-prefixed JSON-RPC, plus optional HTTP-over-UDS if `ADR-0006` selects Claude plugin route), client `op_id` idempotency envelopes, IDs, bare/quoted short-ID parsing (`ADR-0003`), message types `1..6` (`send` restricted to `1..=3`), delivery state-transition validator, anti-header-forgery formatter & sanitizer, name/wildcard rules, embedded `--doc` catalog | `M0`/`M0.1`/`M0.2` (core), `M2a` (wire RPC) |
| `callyard-store` | Storage | Sole SQLite (`WAL`, `synchronous=FULL`, `foreign_keys=ON`; macOS `fullfsync` evaluated in `M2a`), transactional migrations, durable state tables (`idempotency_ops`, `short_id_registry`, `request_obligations`, 30-day default retention) | `M2a` (core), `M2b`/`M3`/`M4`/`M6` |
| `callyard-daemon` | Broker | UDS listener (`0700` hygiene, `O_NOFOLLOW`/symlink refusal, `/tmp` recovery), speaking-session auth & per-principal ACLs, hybrid operator authority gate, dispatch barrier, commit-before-I/O 1-envelope delivery worker, registry/mail/events/`pause`/`brb`/`dnd`/`owed` engines, boot-ID & sleep-aware clock, non-shell `execve` event runner, self-check engine | `M2a` (core + fake-adapter failure suite), `M2b` (full core), `M3` (`brb`/restarts), `M4` (`dnd`/`owed`), `M6` (self-check/housekeeping) |
| `callyard-harnesses` | Adapters | `HarnessAdapter` trait + per-harness delivery, hook handlers (strict 150 ms total round-trip ceiling), root vs subagent verification, `/clear` lineage | `M2a`/`M2b` (`claude`, `codex`), `M5` (`agy`, `pi`, `omp`, `opencode`) |
| `callyard-hosts` | Optional Hosts | `TerminalHost` trait (`locate`, `validate`, `focus`, `notify_normal`, `watch_lifecycle`): `cmux2`, `tmux`, `plain` (`cmux classic` excluded per `ADR-0001`) | `M3` |
| `callyard-notify` | Notifications | Alert routing, mute, quiet hours, per-member urgent ACLs, coalescing, global urgent cap, stale-surface-safe click-to-focus + offline resume fallback | `M2b` (minimal OOB confirm/alert), `M4` (full policy/ACLs) |
| `callyard-watch` | Live TUI | Ratatui live traffic & roster panel (`callyard watch`) gated to verified operator surface, with event sequence gap handling for slow readers | `M4` |
| `callyard-telemetry` | Observability | Optional OpenTelemetry exporter (off by default, opt-in outbound only, strict field allowlist) | `M6` |
| `callyard-bridge` | Federation | LAN encrypted paired bridge (`@name@machine`, pinned Ed25519) + A2A Internet bridge | `M7b`, `M7d` |
| `callyard-cli` | Binary (`callyard`) | Unified CLI, `daemon`, dev installer (`M2a`) → full `install`/`uninstall` (`M6`), fast-path `hook <harness> <event>`, `watch`, `doctor`, `--doc` | `M0` (stub + `--doc`), expanded `M2a`–`M7` |

Out-of-workspace thin adapters under `adapters/`:
- `adapters/swift-notifier/` — tiny macOS Swift app (`CallyardNotifier.app`) using `UNUserNotificationCenter` (probed in `M1b-03`, minimal OOB-confirm/alert build in `M2b`, full urgent/Focus/click-to-focus build in `M4`).
- `adapters/agy-plugin/` — `hooks.json`, `skills/callyard/SKILL.md`, `sidecars/callyard-bridge/sidecar.json` (`M5`).
- `adapters/pi-extension/`, `adapters/omp-extension/`, `adapters/opencode-plugin/` — thin TypeScript extensions (`M5`, smoke-probed in `M1b-04`).

## 2. Four-Layer Identity Model

1. **`machine_id` (`UUIDv4`):** Generated once per installation; enables `@name@machine` federation without schema migration.
2. **`conversation_id` (`UUIDv7`):** Broker-owned canonical ID mapped 1:1 to `(harness, profile_ns, native_conversation_id)`; preserved across resume and compaction.
3. **`membership_epoch` (monotonic `i64`):** One `joinas` → `leave` (or `/clear` reclaim) span. Replies and registry events bind strictly to `(conversation_id, membership_epoch)` so renaming or reusing a name never routes a reply to a different member.
4. **`attachment_gen` (monotonic `i64` per conversation across processes):** One live running session attachment. Live-predecessor checks (including Claude `/clear` where the same process continues under a new conversation ID) judge liveness by active attachment rather than PID alone.

## 3. Core Invariants (`ADR-0004`)

### 3.1 Hybrid Operator Authority & Speaking-Session Auth
- **Operator threat model:** Defends against confused, over-eager, or prompt-injected agents and spoofed peer messages; explicitly does **not** defend against hostile unsandboxed code running as the same OS user. No `0600` file is treated as a secret proof.
- **Per-mode isolation disclosure:** Every `(harness, permission_mode)` is audited in `M1a-03` (`ADR-0007`) and modes without OS isolation (e.g., Codex `danger-full-access`) are labeled transparently as **"no OS isolation boundary (best-effort human-intent gating)"** while remaining usable.
- **Guardrail modes (`standard` [default] | `relaxed` | `yolo`):**
  - `standard` *(default)*: Ordinary controls require verified harness human-input signal (e.g., Claude `origin == composer`) or verified outside operator terminal (rejecting detached `ppid 1` processes). High-impact controls (`purge`, `brb --then`, urgent ACLs, telemetry/event-command/install edits, guardrail changes) additionally require out-of-band confirmation (notification button or independent confirmation) atomically bound to `(action, target_conv_id, target_epoch, canonical_args_hash, run_or_request_id, expires_at)` and consumed in the same SQLite transaction as the mutation.
  - `relaxed`: Keeps agent-vs-operator separation while skipping extra OOB popups for operator-terminal commands.
  - `yolo` (`callyard config set guardrails yolo` or `callyard daemon --dangerously-skip-guardrails`): Explicit operator-enabled low-caution mode turning off local operator guardrails & confirmation prompts (analogous to `--dangerously-skip-permissions`). Always visibly badged in `list`/`watch`/`doctor`; never agent-enableable; never extended to remote `M7` peers; never weakens crash safety, anti-forgery framing, or non-shell `execve`.
- **Speaking-session auth & per-principal ACLs:** Every session call binds to its active attachment via `ADR-0008`; broker derives sender identity from that binding (never from CLI args/env vars). Clients verify daemon endpoint identity.
  - Unjoined root: own join/suggestion request only.
  - Joined root: directory, own `inbox`/`owed`, `show` ONLY for messages where it is sender or frozen recipient, `send`/`reply` strictly as its current `(conversation_id, membership_epoch)`.
  - Hook/adapter: lifecycle/delivery ops for its bound attachment only; zero operator authority.
  - Operator (verified surface): yard controls + full `watch` stream.
  - Unknown/stale attachment/subagent: deny by default.

### 3.2 Idempotency, Ordered Delivery & Dispatch Barrier
- **Idempotent mutations:** Client-generated `op_id` committed atomically with `(caller_principal, op_id, request_digest, result_ids)`; matching retries return cached results without re-resolving `@all`; mismatched digests fail; one-use approvals authorize at most one mutation.
- **1:1 envelope-to-submission (no v1 batching):** Each native submission delivers one envelope so per-ID accounting and crash recovery are unambiguous.
- **Complete delivery state machine:**
  - Statuses: `stored`, `held_paused`, `held_dnd`, `claimed`, `attempting`, `accepted`, `replied`, `expired`, `unknown`, `failed_retryable`, `dropped`.
  - Overlapping holds (`pause` and `dnd`) are tracked independently so clearing one never releases the other; `held_dnd` transitions cleanly to `expired` or `stored`.
  - `claimed → attempting` commits to SQLite (`WAL`, `synchronous=FULL`) **before** any native I/O.
  - Startup recovery: `claimed → stored` (zero I/O occurred); `attempting → unknown` (never auto-retried, never auto-falls back to a second route).
  - Both `accepted → replied` and `unknown → replied` are valid; late worker callbacks never overwrite a recorded `replied` outcome (preserving both attempt outcome and reply evidence).
  - `accepted` strictly means harness accepted submission (may be approval-pending); never displayed as "seen" or "read".
- **Ordered per-recipient stream & dispatch barrier:** Deliveries carry `(recipient_seq, claim_owner, daemon_gen, expected_attachment_gen, attempt_id)` with `UNIQUE(msg_id, recipient_conv_id, recipient_epoch)`. Later peer mail waits behind `failed_retryable` and advances past `unknown` with a visible gap. A short dispatch barrier serializes the final dispatch decision against `pause`, `leave`, `reclaim`, attachment replacement, and `dnd` through initiation of the native handoff (without holding SQLite transactions across native I/O).

### 3.3 Token Economy, Anti-Forgery Framing & Unified Short IDs
- Unjoined sessions pay only a tiny static slash-command stub (zero MCP tools, zero system-prompt mutation).
- Bare short IDs in all commands (`ADR-0003`, accepting quoted `"#id"` too); `#` retained for display.
- **Unified `short_id_registry`:** Single namespace across `message`, `event`, and `brb_run` with minimal tombstones retained after purge so retired codes are never silently reused.
- **Anti-header-forgery:** Normalizes `\r\n`, `\r`, `U+0085`, `U+2028`, `U+2029` → `\n`, strips bidi controls and C0/C1 controls, strips complete CSI/OSC without dropping text after unterminated escapes, flattens `join` events to one line, and prefixes every body continuation line with `"  | "`.
- `callyard send --type` restricted to `1..=3`; a free-standing `send --type 3` never closes a Type-2 request obligation.

### 3.4 Safe Event Commands, Hook Budget, Socket Hygiene & Retention
- **Event commands:** Direct `execve` with operator-configured executable + fixed args, structured JSON on stdin, minimal env, trusted cwd — **never** shell string interpolation; bounded timeout/output/concurrency/recursion.
- **Hook budget:** 150 ms ceiling covers the **entire** hook round-trip (connect + write + read, including a stalled daemon); on timeout the harness continues and protected ops stay denied. Narrow tool-hook matchers to `callyard` where supported.
- **Socket directory hygiene:** Verify owner UID, mode `0700`, `O_NOFOLLOW`/refuse symlinks and pre-existing untrusted folders, and auto-recover if `/tmp` cleanup removes the directory.
- **Default retention:** 30-day default retention for plaintext bodies, event payloads, resume notes, and logs starting in `M2` (configurable via `meta.retention_days`; tombstones retained).
- **Zero listening network ports in v1 (`M0`–`M6`):** Optional `M6` OTel exporter is off by default and strictly opt-in outbound with a field allowlist.

### 3.5 Planned Restart (`brb`) & Cause Analysis
- Boot ID (`kern.bootsessionuuid` on macOS, `/proc/sys/kernel/random/boot_id` on Linux), host instance ID, attachment PID/start-time, and daemon UUID distinguish `machine_reboot`, `host_quit`, `session_replaced`, `service_restart`, and `uncertain`. Upgrades, compaction, and sleep emit zero recovery notices.
- **`--then` is at-most-once (`ADR-0004`, superseding `SPEC.md` L92):** Allowed only from an outside operator terminal; bound atomically to `(invoking_client_id, canonical_cmd_hash, run_id, roster_revision)`; explicit `uncertain` outcome and never rerun if the terminal vanishes mid-launch.
- **Non-blocking `!callyard brb`:** Inside a harness session, dispatches type-5 notices and returns immediately (`callyard brb --status` or `watch` shows live tally); never infers readiness from initiating `brb`.
- Member quitting mid-countdown transitions to `departed_mid_run` (neither stalling `--then` forever nor silently counting as `ready`). Returned resume notes are visibly marked as agent-authored data. Queued type-5 notices verify active `run_id` before acting where hooks allow (or document harness limitation).
- `brb` notices, `brb` replies, and alerts bypass `pause`.

## 4. SQLite Schema Overview (`M2a` Baseline, Extended in `M2b`/`M3`/`M4`/`M6`)

Only `callyard daemon` opens the SQLite database:
- `meta` — node identity, schema version, daemon generation, boot ID, `pause` state, quiet hours, `retention_days` (default 30)
- `idempotency_ops` — `(caller_principal, op_id)` UNIQUE, `request_digest`, `result_json`, `created_at`, `expires_at`
- `short_id_registry` — unified `short_id` PRIMARY KEY across `message|event|brb_run`, `full_id`, `created_at`, `tombstoned_at`
- `conversations` — canonical `conversation_id`, `(harness, profile_ns, native_id)` UNIQUE, cwd, git branch, model, resume command
- `memberships` — `(conversation_id, epoch)`, unique active/offline `name`, description, status (`active|offline|gone|left`), `urgent_allowed`, `dnd_until`
- `attachments` — monotonic `attachment_gen` per conversation, auth capability hash, PID/start-time, harness version, host kind/instance/surface, state (`working|idle|waiting_approval|detached`), endpoint metadata
- `subscriptions` — active event subscriptions bound to `(conversation_id, membership_epoch)`
- `messages` — federation-ready envelope (`msg_id`, `short_id`, `origin_machine_id`, sender IDs, `msg_type`, `reply_to_msg_id`, `causal_depth`, `body`, `body_sha256`, `created_at`, `expires_at`, `brb_run_id`)
- `deliveries` — `(msg_id, recipient_conv_id, recipient_epoch)` UNIQUE, `recipient_seq`, `status`, independent `held_paused`/`held_dnd` flags, `claim_owner`, `daemon_gen`, `expected_attachment_gen`, `attempt_id`, `attempt_count`, attempt & reply timestamps/evidence, `native_corr_id`
- `request_obligations` — Type-2 tracking per `(msg_id, recipient_conv_id, recipient_epoch)` independent of transport status: `state` (`open|replied|closed_unreplied`), `reply_msg_id`, `reminder_key` UNIQUE, `reminder_sent_at`
- `registry_events` — monotonic `event_seq`, `short_id`, `envelope_msg_id`, `event_kind`, subject `(conversation_id, epoch, name)`, payload
- `brb_runs` & `brb_responses` — durable runs, `roster_revision`, `grant_client_id`, `then_cmd_hash`, decisions (`pending|ready|whatever|wait_pls|departed_mid_run`), resume notes, post-boot clock origin
- `operator_passes` & `pending_confirmations` — single-use passes & atomically bound OOB confirmations
- `event_log` — monotonic `seq` append-only local stream for `watch`, correlation, non-shell event commands, and opt-in OTel export
- `harness_versions` — last-verified harness versions & per-mode isolation status for automatic non-disruptive self-checks
