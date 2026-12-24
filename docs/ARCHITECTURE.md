# Callyard Architecture

> Authoritative architecture & invariant reference aligned with [`docs/SPEC.md`](SPEC.md) and [`docs/adr/README.md`](adr/README.md) (`ADR-0001`–`ADR-0004`, plus `ADR-0005`–`ADR-0011` as `M1a`/`M1b` complete).

## 1. Crate & Component Boundaries

One Cargo workspace compiles into a single native binary (`callyard`, symlinked as `cyrd` on install):

| Crate | Layer | Responsibility | Introduced In |
|---|---|---|---|
| `callyard-protocol` | Pure / No OS UI | Wire framing (versioned length-prefixed JSON-RPC, plus optional HTTP-over-UDS if `ADR-0006` selects Claude plugin route), numeric `MessageType` (`1..=6`), client `op_id` idempotency envelopes, IDs, alphanumeric bare/quoted short-ID parsing (`ADR-0003`), `DeliveryStatus` + orthogonal `HoldFlags`, `GuardrailMode`, strict rendered 2 KiB anti-header-forgery formatter & invisible-text sanitizer, wildcard matcher, embedded `--doc` catalog | `M0`–`M0.3` (core), `M2a` (wire RPC) |
| `callyard-store` | Storage | Sole SQLite (`WAL`, `synchronous=FULL`, `foreign_keys=ON`; macOS `fullfsync` evaluated in `M2a`), transactional migrations, durable state tables (`idempotency_ops`, `short_id_registry`, `request_obligations`, 30-day retention sweep starting in `M2a`) | `M2a` (core + sweep), `M2b`/`M3`/`M4`/`M6` |
| `callyard-daemon` | Broker | UDS listener (`0700` hygiene, `O_NOFOLLOW`/symlink refusal, `/tmp` recovery), speaking-session auth & per-principal ACLs, hybrid operator authority gate + bounded `standard`/`relaxed`/`yolo` modes + cold-start `--dangerously-skip-guardrails` verification, dispatch barrier, commit-before-I/O 1-envelope delivery worker with separate type-5 priority lane, registry/mail/events/`pause`/`brb`/`dnd`/`owed` engines, boot-ID & sleep-aware clock, non-shell `execve` event runner, self-check engine | `M2a` (core + fake-adapter failure suite + sweep), `M2b` (full core), `M3` (`brb`/restarts), `M4` (`dnd`/`owed`), `M6` (self-check/housekeeping) |
| `callyard-harnesses` | Adapters | `HarnessAdapter` trait + per-harness delivery, hook handlers (strict 150 ms total round-trip ceiling), root vs subagent verification, `/clear` lineage | `M2a`/`M2b` (`claude`, `codex`), `M5` (`agy`, `pi`, `omp`, `opencode`) |
| `callyard-hosts` | Optional Hosts | `TerminalHost` trait (`locate`, `validate`, `focus`, `notify_normal`, `watch_lifecycle`): `cmux2`, `rex`, `tmux`, `plain` (`cmux classic` excluded per `ADR-0001`) | `M3` |
| `callyard-notify` | Notifications | Alert routing, mute, quiet hours, per-member urgent ACLs, coalescing, global urgent cap, stale-surface-safe click-to-focus + offline resume fallback | `M2b` (minimal OOB confirm/alert), `M4` (full policy/ACLs) |
| `callyard-watch` | Live TUI | Ratatui live traffic & roster panel (`callyard watch`) gated to verified operator surface, with event sequence gap handling for slow readers and guardrail-mode banner | `M4` |
| `callyard-telemetry` | Observability | Optional OpenTelemetry exporter (off by default, opt-in outbound only, strict field allowlist) | `M6` |
| `callyard-bridge` | Federation | LAN encrypted paired bridge (`@name@machine`, pinned Ed25519) + A2A Internet bridge | `M7b`, `M7d` |
| `callyard-cli` | Binary (`callyard`) | Unified CLI (`show` delivery status, CLI `op_id` auto-retry + `callyard op`, target `--session`/`--for`, `confirm`, `dev-install`, `config`, `brb --status [run_id]`), `daemon`, fast-path `hook`, `watch`, `doctor`, `install`/`uninstall`, `--doc` | `M0`–`M0.3` (CLI + `--doc`), expanded `M2a`–`M7` |

Out-of-workspace thin adapters under `adapters/` and optional native GUI apps under `apps/`:
- `adapters/swift-notifier/` — tiny macOS Swift app (`CallyardNotifier.app`, `dev.callyard.notifier`) using `UNUserNotificationCenter` reserved strictly for urgent alerts & OOB confirmations (`ADR-0011`, full build in `M4`).
- `apps/callyard-companion/` — excluded nested Cargo package (`gpui-kit` + `tray-icon`, `CallyardCompanion.app`, `dev.callyard.companion`, `LSUIElement` menu-bar-resident) sharing `callyard-protocol` by path while keeping the headless workspace zero-GUI-dep (`ADR-0012`, `M4.5a`/`M4.5b`).
- `adapters/agy-plugin/` — `hooks.json`, `skills/callyard/SKILL.md`, `sidecars/callyard-bridge/sidecar.json` (`M5`).
- `adapters/pi-extension/`, `adapters/omp-extension/`, `adapters/opencode-plugin/` — thin TypeScript extensions (`M5`, smoke-probed in `M1b-04`).

## 2. Four-Layer Identity Model

1. **`machine_id` (`UUIDv4`):** Generated once per installation; enables `@name@machine` federation without schema migration.
2. **`conversation_id` (`UUIDv7`):** Broker-owned canonical ID mapped 1:1 to `(harness, profile_ns, native_conversation_id)`; preserved across resume and compaction.
3. **`membership_epoch` (monotonic `i64`):** One `joinas` → `leave` (or `/clear` reclaim) span. Replies and registry events bind strictly to `(conversation_id, membership_epoch)` so renaming or reusing a name never routes a reply to a different member.
4. **`attachment_gen` (monotonic `i64` per conversation across processes):** One live running session attachment. Live-predecessor checks (including Claude `/clear` where the same process continues under a new conversation ID) judge liveness by active attachment rather than PID alone.

## 3. Core Invariants (`ADR-0004`)

### 3.1 Hybrid Operator Authority, Bounded YOLO & Speaking-Session Auth
- **Operator threat model:** Defends against confused, over-eager, or prompt-injected agents and spoofed peer messages; explicitly does **not** defend against hostile unsandboxed code running as the same OS user. No `0600` file is treated as a secret proof.
- **Per-mode isolation disclosure:** Every `(harness, permission_mode)` is audited in `M1a-03` (`ADR-0007`) and modes without OS isolation (e.g., Codex `danger-full-access`) are labeled transparently as **"no OS isolation boundary (best-effort human-intent gating)"** while remaining usable.
- **Bounded guardrail modes (`standard` [default] | `relaxed` | `yolo`) — see exact permissions table in `ADR-0004`:**
  - `standard` *(default)*: Ordinary controls require verified harness human-input signal or outside operator terminal (rejecting detached `ppid 1`). High-impact host controls (`brb --then`, `purge`, daemon event commands, telemetry, `install`/`dev-install`/`uninstall`, urgent ACLs, changing `guardrails`) additionally require atomically bound OOB confirmation.
  - `relaxed`: Keeps agent-vs-operator separation while skipping redundant prompts on operator terminals.
  - `yolo` *(bounded local opt-in)*: Allows authenticated local roots to run `joinas`/`leave`/`rename`/`describe`/`subscribe`/`unsubscribe`/`dnd`/`mute`/`pause`/`resume` and ordinary `brb` without `--then` (attributed to `@<agent> (yolo brb)`, NEVER `callyard operator`). Host-impacting controls (`--then`, `purge`, daemon event commands, telemetry, `install`/`uninstall`, changing `guardrails`) ALWAYS require the human operator (skipping redundant prompts in `yolo`). Cold-start `callyard daemon --dangerously-skip-guardrails` is a process-only override that verifies the invoking operator terminal and falls back to `standard` if unverified. Active non-standard modes always display `[GUARDRAILS: RELAXED]` / `[GUARDRAILS: YOLO]`. Remote `M7` peers NEVER inherit local `yolo`.
- **Speaking-session auth & per-principal ACLs:** Qualified jointly with transport in `M1a` (`ADR-0005`/`ADR-0007`/`ADR-0008`). Broker derives sender identity exclusively from the verified caller↔attachment binding. Clients verify daemon endpoint identity. Outside operator terminals target unjoined roots via `joinas --session <id>` and joined members via `--for @name`.

### 3.2 Numeric Wire Types, Idempotency, Ordered Delivery, Priority Type-5 Lane & Orthogonal Holds
- **Numeric `MessageType`:** Serializes strictly as integer `1..=6` on the wire (never variant strings).
- **Idempotent mutations & CLI recovery:** Client-generated `op_id` stored atomically with `(caller_principal, op_id, request_digest, result_json, expires_at)`. CLI automatically retries transient disconnects with the **same `op_id`**; if uncertain, prints `op_id` and `callyard op <op_id>`.
- **1:1 envelope-to-submission (no v1 batching) + separate Type-5 lane:** Each native submission delivers one envelope; `type 5` (`brb`) notices travel on their own priority lane skipping stalled/backing-off peer mail.
- **Orthogonal `HoldFlags` & `DeliveryStatus`:**
  - Transport states: `stored`, `claimed`, `attempting`, `accepted`, `replied`, `expired`, `unknown`, `failed_retryable`, `dropped`.
  - Independent `HoldFlags { paused, dnd }` stored orthogonally (never duplicated as status variants); display state derives cleanly (`held (paused+dnd)`, `held (paused)`, `held (dnd)`, etc.). `resume --drop-held` drops only `paused && !dnd` unless `--include-dnd` is set.
  - `claimed → attempting` commits to SQLite (`WAL`, `synchronous=FULL`) **before** any native I/O. Startup recovery: `claimed → stored`; `attempting → unknown` (never auto-retried or auto-fallen-back).
  - `stored → replied` supports inbox-only handoff (preventing redundant later push); `unknown → accepted` requires an authenticated, attempt-bound native observation preserving the original uncertain attempt record; `replied`, `expired`, `dropped` are terminal.
  - `accepted` is NEVER displayed as "seen" or "read". `callyard show <id>` shows per-recipient delivery status for the sender.
- **Dispatch barrier:** Serializes final dispatch against `pause`, `leave`, `reclaim`, attachment replacement, and `dnd` right through initiation of native handoff (SQLite transactions never held across native I/O).

### 3.3 Token Economy, Strict 2 KiB Anti-Forgery Framing & Unified Short IDs
- Unjoined sessions pay only a tiny static slash-command stub (zero MCP tools, zero system-prompt mutation).
- Bare alphanumeric-start short IDs in commands (`ADR-0003`, accepting quoted `"#id"` too); `#` retained for display.
- **Unified `short_id_registry`:** Single namespace across `message`, `event`, and `brb_run` with minimal tombstones retained after purge.
- **Anti-header-forgery & invisible-text defense:** Normalizes `\r\n`, `\r`, `U+0085`, `U+2028`, `U+2029` → `\n`; strips bidi controls, Unicode tag chars (`U+E0000..=U+E007F`), invisible smugglers (`U+200B`, `U+2060..=U+2064`, `U+FEFF`, etc.), and C0/C1 controls while preserving `U+200C` (ZWNJ), `U+200D` (ZWJ), and emoji variation selectors (`U+FE0F`); strips complete CSI/OSC without dropping text after unterminated escapes; prefixes every continuation line with `"  | "`; bounds the **final rendered** inline message to `<= 2048` bytes (summarizing `> 5` recipients as `+N more`) and join descriptions to `<= 256` bytes.
- `callyard send --type` restricted to `1..=3`; a free-standing `send --type 3` never closes a Type-2 request obligation.

### 3.4 Safe Event Commands, Hook Budget, Socket Hygiene & Retention Starting in `M2a`
- **Event commands:** Operator-only configuration; direct `execve` with fixed args + structured JSON on stdin + minimal env + trusted cwd (never shell interpolation); bounded timeout/output/concurrency/recursion.
- **Hook budget:** 150 ms ceiling covers the **entire** hook round-trip (including a stalled daemon); on timeout the harness continues and protected ops stay denied. Narrow tool-hook matchers to `callyard` where supported.
- **Socket directory hygiene:** Verify owner UID, mode `0700`, `O_NOFOLLOW`/refuse symlinks, auto-recover if `/tmp` cleanup removes the directory.
- **30-day default retention starting in `M2a`:** Configurable `meta.retention_days` (default 30) with periodic sweep + clock-controlled test starting in `M2a` (sweeping bodies, cached `op_id` results, pending approvals, event payloads, resume notes, and logs while keeping minimal short-ID tombstones).
- **Zero listening network ports in v1 (`M0`–`M6`):** Optional `M6` OTel exporter is off by default and strictly opt-in outbound with a field allowlist.

### 3.5 Planned Restart (`brb`) & Cause Analysis
- Boot ID (`kern.bootsessionuuid` / `/proc/sys/kernel/random/boot_id`), host instance ID, attachment PID/start-time, and daemon UUID distinguish `machine_reboot`, `host_quit`, `session_replaced`, `service_restart`, and `uncertain`. Upgrades, compaction, and sleep emit zero recovery notices.
- **At-most-once `--then` (`ADR-0004`):** Outside operator terminal only; bound atomically to `(invoking_client_id, canonical_cmd_hash, run_id, roster_revision)`; explicit `uncertain` outcome and never rerun.
- **Non-blocking `!callyard brb` / `/callyard brb`:** Returns immediately (`callyard brb --status [run_id]` or `watch` shows live tally).
- **Exact pre-action check:** Recipients verify `callyard brb --status <run_id>` matches an active run for their membership **before** stopping tasks; cancelled, superseded, or unavailable status performs zero shutdown work.
- Member quitting mid-countdown transitions to `departed_mid_run`. Returned resume notes are visibly marked as agent-authored data.

## 4. SQLite Schema Overview (`M2a` Baseline, Extended in `M2b`/`M3`/`M4`/`M6`)

Only `callyard daemon` opens the SQLite database:
- `meta` — node identity, schema version, daemon generation, boot ID, `guardrails_mode` (default `standard`), `pause` state, quiet hours, `retention_days` (default 30)
- `idempotency_ops` — `(caller_principal, op_id)` UNIQUE, `request_digest`, `result_json`, `created_at`, `expires_at`
- `short_id_registry` — unified `short_id` PRIMARY KEY across `message|event|brb_run`, `full_id`, `created_at`, `tombstoned_at`
- `conversations` — canonical `conversation_id`, `(harness, profile_ns, native_id)` UNIQUE, cwd, git branch, model, resume command
- `memberships` — `(conversation_id, epoch)`, unique active/offline `name`, description, status (`active|offline|gone|left`), `urgent_allowed`, `dnd_until`
- `attachments` — monotonic `attachment_gen` per conversation, auth capability hash, PID/start-time, harness version, host kind/instance/surface, state (`working|idle|waiting_approval|detached`), endpoint metadata
- `groups` & `group_members` (`V5`, `M4.5a`) — hierarchical acyclic `@group` definitions, display ordering, and member assignments shared between CLI `@group` fan-out and the companion sidebar
- `subscriptions` — active event subscriptions bound to `(conversation_id, membership_epoch)`
- `messages` — federation-ready envelope (`msg_id`, `short_id`, `origin_machine_id`, sender IDs, `msg_type` integer `1..=6`, `reply_to_msg_id`, `causal_depth`, `body`, `body_sha256`, `created_at`, `expires_at`, `brb_run_id`)
- `deliveries` — `(msg_id, recipient_conv_id, recipient_epoch)` UNIQUE, `recipient_seq`, `status` (core transport status), orthogonal `held_paused` & `held_dnd` booleans, `claim_owner`, `daemon_gen`, `expected_attachment_gen`, `attempt_id`, `attempt_count`, attempt/observation/reply timestamps & evidence, `native_corr_id`
- `request_obligations` — Type-2 tracking per `(msg_id, recipient_conv_id, recipient_epoch)` independent of transport status: `state` (`open|replied|closed_unreplied`), `reply_msg_id`, `reminder_key` UNIQUE, `reminder_sent_at`
- `registry_events` — monotonic `event_seq`, `short_id`, `envelope_msg_id`, `event_kind`, subject `(conversation_id, epoch, name)`, payload
- `brb_runs` & `brb_responses` — durable runs, `initiator_kind`/`initiator_name`, `roster_revision`, `grant_client_id`, `then_cmd_hash`, decisions (`pending|ready|whatever|wait_pls|departed_mid_run`), resume notes, post-boot clock origin
- `operator_passes`, `pending_confirmations` & `external_intents` — single-use passes, atomically bound OOB confirmations, and durable intents for external hook/config edits
- `event_log` — monotonic `seq` append-only local stream for `watch`, correlation, non-shell event commands, and opt-in OTel export
- `harness_versions` — last-verified harness versions & per-mode isolation status for automatic non-disruptive self-checks
