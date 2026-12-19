# Milestone M2 — Core Runtime: Broker, Durable Store, Join Events & Claude↔Codex

- **Status:** `NOT_STARTED`
- **Spec Step:** Build Order Step 2
- **Predecessor Tag:** `milestone/m1`
- **Target Tag:** `milestone/m2`

## Scope IN
Build the complete local message broker and first two production harness adapters working in **interactive plain-terminal sessions (outside `cmux 2`)**:
- **`callyard-protocol`:** Complete versioned length-prefixed JSON-RPC wire protocol, federation-ready message envelopes (`origin_machine_id`, `conversation_id`, `membership_epoch`, `msg_id`, `short_id`, `expires_at`, `reply_to_msg_id`, `body_sha256`), bare/quoted short-ID normalization (`ADR-0003`), anti-header-forgery framing, `send --type` restricted to `1..=3`, full embedded `--doc` catalog.
- **`callyard-store`:** SQLite (`WAL`, `synchronous=FULL`, `foreign_keys=ON`), transactional migrations covering all v1 tables (reserving `M3`/`M4`/`M6` columns cleanly).
- **`callyard-daemon`:**
  - Single-instance lock + UDS listener at `ADR-0004` path (`0700` dir, `0600` socket) + peer-cred auth.
  - Positive-proof Operator Authority Gate implementing `ADR-0006` (positive operator-terminal proof resisting `setsid`/double-fork `ppid 1`, `launchctl`, `tmux send-keys`, and `cmux` terminal send / verified human-input pass / OOB confirmation `callyard confirm <id>`).
  - Membership lifecycle: `joinas` (`iam`), `leave` (`cya`), `rename`, `describe`, agent-proposed name/description confirmation flow, `all` reservation, offline name reservation, subagent rejection (`ADR-0007`), atomic `/clear --reclaim` (where supported per `ADR-0008`, refused if predecessor live), two-windows single-receiver `attachment_gen` fence.
  - Directory & Search: `list` (`who`, `ls`) with full metadata fields; `find` (`whois`) wildcard matching (exact name sole match, name-first ranking).
  - Sending & Replies: multi-recipient all-or-nothing validation & deduplication, `@all` (excluding sender & `gone`, FYI default, tighter TTL & rate limits), frozen recipients, `cc` visibility, replies (`callyard reply k7q "..."` and quoted `"#k7q"`) bound to original `(conversation_id, membership_epoch)` through rename/reclaim, long-body preview (> 2 KiB) + `callyard show k7q`, `inbox`, pair budgets & causal depth limits, no auto-acks.
  - Registry `join` events: `subscribe join` (`on join`), `unsubscribe join` (`off join`), `--for @name` from an operator terminal; atomic join + numbered `#e4f` display events + per-subscriber deliveries; reply (`callyard reply e4f "..."`) bound to newcomer's `(conversation_id, membership_epoch)`, refused after leave/reclaim; survives resume, ends on leave, never self-notifies.
  - Emergency stop: `pause` (durable across restarts; blocks peer mail/events/reminders; allows alerts/`brb`), `resume [--drop-held]` (rechecks TTL & membership).
  - Crash-safe commit-before-I/O delivery worker (`stored → claimed → attempting → accepted|failed_retryable|unknown`) + startup recovery never auto-replaying `unknown`.
  - Unified local `event_log` stream + async user-configured local event command runner.
- **`callyard-harnesses` (`claude` & `codex`):** Production adapters & fast-path `callyard hook <harness> <event>` handlers (150ms daemon-down fail-open ceiling), respecting Claude approval rules, Codex queue/app-server delivery per `ADR-0005`, hook correlation by message ID (`ADR-0007`), and tail-appended standing guidance restoration.
- **`callyard-cli`:** Full M2 command suite (`daemon`, `joinas`/`iam`, `leave`/`cya`, `rename`, `describe`, `list`/`who`/`ls`, `find`/`whois`, `send`, `reply`, `show`, `inbox`, `subscribe`/`on`, `unsubscribe`/`off`, `pause`, `resume`, `confirm`, `hook`, `--doc`).

## Scope OUT (Deferred)
- `cmux 2` and `tmux` host adapters, boot-ID reboot recovery & `brb` (`M3`)
- Swift notifier, `alert`, `mute`, `dnd`, `quiet-hours`, `owed`, `callyard watch` (`M4`)
- `agy`, `pi`, `omp`, OpenCode adapters (`M5`)
- `install`/`uninstall`, `launchd` plist, self-check, `doctor`, `purge`, OTel (`M6`)
- Linux, Windows, LAN & A2A bridges (`M7`)

## Task Checklist
- [ ] `M2-01`: Complete `callyard-protocol` wire RPC, envelopes, sanitizer, long-body slicer, and full `--doc` content.
- [ ] `M2-02`: Implement `callyard-store` SQLite WAL engine, migrations, and atomic transaction helpers.
- [ ] `M2-03`: Implement `callyard-daemon` UDS server, peer credentials, and positive-proof Operator Authority Gate (`ADR-0006`).
- [ ] `M2-04`: Implement registry, `/clear --reclaim` (`ADR-0008`), `list`/`find`, `pause`/`resume`, and single-owner `attachment_gen` fence.
- [ ] `M2-05`: Implement mailbox, multi-recipient/`@all`, rate limits/anti-loop, and atomic `join` event subscriptions.
- [ ] `M2-06`: Implement crash-safe commit-before-I/O delivery worker, fault-injection hooks, and local event bus + custom event commands.
- [ ] `M2-07`: Implement `claude` and `codex` adapters and fast-path hook commands in `callyard-harnesses` & `callyard-cli`.
- [ ] `M2-08`: Write unit, property, and crash-injection tests + run live **interactive** Claude↔Codex qualification in plain terminals (outside `cmux 2`): 1:1, 1:many, `@all`, coordinator onboarding on `join`, spoofed-operator rejection (including detached `ppid 1`), subagent rejection, and daemon `kill -9` before & after submission.
- [ ] `M2-09`: Save evidence to `docs/evidence/M2/`, pass `./scripts/verify-milestone.sh m2`, update `docs/STATUS.md`, fill Review Packet, commit, tag `milestone/m2`, pause for review.

## Hard Exit Gate
```sh
./scripts/verify-milestone.sh m2
```
Must pass:
1. All `m1` checks + `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`.
2. Real unit/integration test suites present and passing in `callyard-store`, `callyard-daemon` (including crash-injection tests), and `callyard-harnesses` (`claude` and `codex` modules present).
3. Live **interactive** Claude↔Codex outside-`cmux` evidence recorded in `docs/evidence/M2/` covering 1:1, multi-recipient, `@all`, coordinator onboarding on `join`, subagent refusal, and operator-gate rejection.

## Review Packet
*(Populated upon completion before tagging `milestone/m2`.)*

- **Review Command:** `git diff milestone/m1..milestone/m2`
- **Commit Range:** *(pending)*
- **Verification Evidence:** *(pending)*
- **ADRs Created:** *(none expected unless M2 surfaces a design change)*
- **Deviations / Notes:** *(pending)*
- **Operator Sign-Off:** `PENDING`
