# Callyard Architecture

> Living design document aligned with [`docs/SPEC.md`](SPEC.md) and [`docs/adr/`](adr/). Updated as `M1` empirical probes lock adapter ADRs (`ADR-0004`..`ADR-0009`) and `M2`–`M7` implement each subsystem.

## 1. Crate & Component Boundaries

One Cargo workspace compiles into a single native binary (`callyard`, symlinked as `cyrd` on install):

| Crate | Layer | Responsibility | Introduced In |
|---|---|---|---|
| `callyard-protocol` | Pure / No OS UI | Wire framing (versioned length-prefixed JSON-RPC), IDs, bare/quoted short-ID parsing (`ADR-0003`), message types `1..6` (`send` restricted to `1..=3`), anti-header-forgery formatter & sanitizer, name/wildcard rules, embedded `--doc` catalog | `M0` (core types/format/docs in `M0`/`M0.1`, full wire RPC in `M2`) |
| `callyard-store` | Storage | Sole SQLite (`WAL`, `synchronous=FULL`, `foreign_keys=ON`) persistence, transactional migrations, durable state tables | `M2` |
| `callyard-daemon` | Broker | UDS listener + peer-cred auth, positive-proof operator authority gate, registry/mail/event/pause/`brb`/dnd/owed engines, commit-before-I/O delivery worker, boot-ID & sleep-aware clock, self-check engine | `M2` (core), `M3` (`brb`/restarts), `M4` (dnd/owed), `M6` (self-check/housekeeping) |
| `callyard-harnesses` | Adapters | `HarnessAdapter` trait + per-harness delivery, hook handlers, root vs subagent verification, `/clear` lineage | `M2` (`claude`, `codex`), `M5` (`agy`, `pi`, `omp`, `opencode`) |
| `callyard-hosts` | Optional Hosts | `TerminalHost` trait (`locate`, `validate`, `focus`, `notify_normal`, `watch_lifecycle`): `cmux2`, `tmux`, `plain` | `M3` |
| `callyard-notify` | Notifications | Alert routing, mute, quiet hours, per-member urgent ACLs, coalescing, global urgent cap, click-to-focus verification + offline resume fallback | `M4` |
| `callyard-watch` | Live TUI | Ratatui live traffic & roster panel (`callyard watch`) for terminals and `cmux 2` Dock | `M4` |
| `callyard-telemetry` | Observability | Optional OpenTelemetry exporter (off by default, body-redacted by default) | `M6` |
| `callyard-bridge` | Federation | LAN encrypted paired bridge (`@name@machine`, pinned Ed25519) + A2A Internet bridge | `M7` |
| `callyard-cli` | Binary (`callyard`) | Unified CLI, `daemon`, fast-path `hook <harness> <event>`, `watch`, `doctor`, `install`/`uninstall`, `--doc` | `M0` (stub + `--doc`), expanded `M2`–`M7` |

Out-of-workspace thin adapters under `adapters/`:
- `adapters/swift-notifier/` — tiny macOS Swift app (`CallyardNotifier.app`) using `UNUserNotificationCenter` (`M4`, probed in `M1`).
- `adapters/agy-plugin/` — `hooks.json`, `skills/callyard/SKILL.md`, `sidecars/callyard-bridge/sidecar.json` (`M5`).
- `adapters/pi-extension/`, `adapters/omp-extension/`, `adapters/opencode-plugin/` — thin TypeScript extensions (`M5`).

## 2. Four-Layer Identity Model

1. **`machine_id` (UUIDv4):** Generated once per installation; enables `@name@machine` federation without schema migration.
2. **`conversation_id` (UUIDv7):** Broker-owned canonical ID mapped 1:1 to `(harness, profile_ns, native_conversation_id)`; preserved across resume and compaction.
3. **`membership_epoch` (monotonic `i64`):** One `joinas` → `leave` (or `/clear` reclaim) span. Replies and registry events bind strictly to `(conversation_id, membership_epoch)` so renaming or reusing a name never routes a reply to a different member.
4. **`attachment_gen` (monotonic `i64`):** One live running process/session attachment. Enforces the single-live-receiver fence when two windows open the same conversation.

## 3. Core Invariants

### 3.1 Operator Sovereignty (Positive Proof Only)
Every mutating operator action (`joinas`/`iam`, `leave`/`cya`, `rename`, `describe`, `subscribe`/`on`, `unsubscribe`/`off`, `prepare-restart`/`brb`, `brb --cancel`, `pause`, `resume`, `purge`, `mute`, `dnd`, `quiet-hours`, urgent ACLs) is accepted **only** with one of:
1. **Positive proof of an operator terminal** (exact design verified against `setsid`/double-fork `ppid 1`, `launchctl`, `tmux send-keys`, and `cmux` terminal send in `M1-04` → `ADR-0006`; a negative "no agent ancestor" check alone is explicitly rejected because detached processes reparent to PID 1), OR
2. **Short-lived (~15s), single-use pass** minted by a verified human-input hook bound to `(conversation_id, action, canonical_args_hash)`, OR
3. **Out-of-band confirmation** (`CallyardNotifier.app` button or `callyard confirm <id>` from a positively verified operator surface) where a harness cannot prove human authorship inside hooks or where agents can inject into terminals.

### 3.2 Crash-Safe Delivery (Commit-Before-I/O)
Delivery statuses: `stored`, `held_paused`, `held_dnd`, `claimed`, `attempting`, `accepted`, `replied`, `expired`, `unknown`, `failed_retryable`, `dropped`.

- Transition `claimed → attempting` MUST commit to SQLite (`synchronous=FULL`) **before** any socket write or subprocess call to a harness.
- On broker startup, rows left in `attempting` transition to `unknown` (unless native evidence proves non-submission).
- `unknown` is **never** automatically resent. `stored` rows drain in order once the recipient's live attachment is ready.

### 3.3 Token Economy, Anti-Forgery Framing & Prompt-Cache Preservation
- Unjoined sessions pay only a tiny static slash-command stub (zero MCP tools, zero system-prompt injection).
- Compact wire rendering (display retains `#`; CLI commands take bare IDs per `ADR-0003`, accepting quoted `"#id"` too):
  - Peer mail: `callyard @sender #k7q type 2: <body>` (preview + `callyard show k7q` if body exceeds 2 KiB)
  - Event: `callyard event join @spelunker #e4f: <desc>` (always flattened to a single line)
  - Operator notice: `callyard operator #r2m type 5: <body>`
- **Anti-header-forgery:** All bodies normalize `\r\n`, `\r`, `U+0085`, `U+2028`, and `U+2029` to `\n`, strip Unicode bidi controls and C0/C1 controls, strip complete CSI/OSC sequences without dropping text after unterminated escapes, and prefix every continuation line with `"  | "` so no body line can start at column 0 with `callyard `.
- Message types: `1` FYI, `2` request, `3` reply, `4` alert, `5` operator, `6` event. `callyard send --type` is restricted strictly to `1..=3`.
- Standing instruction (`callyard --doc type:<N>`) is appended at conversation tail only, restored by hooks after compaction/reset, never mutating prompt prefix or tools.

### 3.4 Planned Restart (`brb`) & Cause Analysis
- Boot ID (`kern.bootsessionuuid` on macOS, `/proc/sys/kernel/random/boot_id` on Linux), host instance ID, attachment PID/start-time, and daemon instance UUID distinguish: `machine_reboot`, `host_quit`, `session_replaced`, `service_restart`, `uncertain`.
- Service upgrades, compaction, and laptop sleep emit **no** recovery notice.
- `brb` cancellation (`brb --cancel`) and `--then` execution (`active → proceeding`) are mutually exclusive via one atomic SQLite conditional `UPDATE`. `--then` runs once in the invoking terminal only after all live members answer `ready` or `whatever`; timeout or `wait pls` prompts the human instead.
- `brb` notices, `brb` replies, and alerts bypass `pause`.

## 4. SQLite Schema Overview (Implemented in `M2`, Extended in `M3`/`M4`/`M6`)

Only `callyard daemon` opens the SQLite database. Tables:
- `meta` — node identity, schema version, boot/daemon IDs, `pause` state, quiet hours, retention settings
- `conversations` — canonical conversation IDs, harness/profile/native IDs, cwd, git branch, model, resume command
- `memberships` — `(conversation_id, epoch)`, unique active/offline `name`, description, status (`active|offline|gone|left`), `urgent_allowed`, `dnd_until`
- `attachments` — live `attachment_gen`, PID/start-time, harness version, host kind/instance/surface, state (`working|idle|waiting_approval|detached`), endpoint metadata
- `subscriptions` — active event subscriptions bound to `(conversation_id, membership_epoch)`
- `messages` — federation-ready envelope (`msg_id`, `short_id`, `origin_machine_id`, sender IDs, `msg_type`, `reply_to_msg_id`, `causal_depth`, `body`, `body_sha256`, `created_at`, `expires_at`, `brb_run_id`)
- `deliveries` — per-recipient delivery state machine (`status`, `attempt_count`, timestamps, `reminder_sent_at`, `native_corr_id`)
- `registry_events` — monotonic `event_seq`, `short_id`, event kind, subject `(conversation_id, epoch, name)`, payload
- `brb_runs` & `brb_responses` — durable restart runs, roster, decisions (`pending|ready|whatever|wait_pls`), resume notes, post-boot clock
- `operator_passes` & `pending_confirmations` — short-TTL single-use passes & OOB confirmations
- `event_log` — append-only local event stream for `watch`, correlation, custom user hooks, and optional OTel export
- `harness_versions` — last-verified harness versions for automatic non-disruptive self-checks
