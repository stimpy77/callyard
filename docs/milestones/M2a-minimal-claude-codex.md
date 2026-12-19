# Milestone M2a — Minimal Core, Fake-Adapter Failure Suite, Dev Installer & First Claude↔Codex Conversation

- **Status:** `NOT_STARTED`
- **Spec Step:** Build Order Step 2a (split from M2 per `ADR-0002` & `ADR-0004`)
- **Predecessor Tag:** `milestone/m1b`
- **Target Tag:** `milestone/m2a`

## Purpose
Deliver the **smallest complete, crash-safe, authenticated end-to-end messaging path** — proved first against a deterministic fake adapter for every lost-ack, crash, and dispatch-barrier race, then exercised live between one interactive Claude Code session and one interactive Codex session outside `cmux 2`.

## Scope IN
- **`callyard-protocol`:**
  - Versioned length-prefixed JSON-RPC wire protocol (+ HTTP-over-UDS endpoint if `ADR-0006` selects Claude's in-session plugin route).
  - Client-generated `op_id` idempotency request envelopes; unified `short_id` lookup types; complete `DeliveryStatus` transitions.
- **`callyard-store`:**
  - SQLite (`WAL`, `synchronous=FULL`, `foreign_keys=ON`; evaluate & document macOS `PRAGMA fullfsync = ON` and separate process-crash / reboot / power-loss durability).
  - Core migrations: `meta` (including 30-day default `retention_days` & `guardrails_mode`), `idempotency_ops`, `short_id_registry` (with tombstones), `conversations`, `memberships`, `attachments` (monotonic `attachment_gen` per conversation), `messages`, `deliveries` (with `recipient_seq`, `claim_owner`, `daemon_gen`, `expected_attachment_gen`, `attempt_id`, independent `held_paused`/`held_dnd` flags, `UNIQUE(msg_id, recipient_conv_id, recipient_epoch)`), `event_log`, `operator_passes`, `pending_confirmations`.
- **`callyard-daemon` (Core Slice):**
  - Single-instance lock + UDS listener using `ADR-0005` transport with directory hygiene (`0700`, owner UID, `O_NOFOLLOW`/symlink refusal, `/tmp` cleanup recovery).
  - Speaking-session authentication (`ADR-0008`) & per-principal ACLs (`ADR-0004`: unjoined root, joined root, hook/adapter, operator, unknown/stale/child).
  - Hybrid operator authority gate (`ADR-0007`) + 3-tier guardrail mode (`standard` [default], `relaxed`, `yolo` / `--dangerously-skip-guardrails`; changing mode strictly operator-gated).
  - Core operations: `joinas`/`iam`, `leave`/`cya`, `list`/`who`/`ls`, `send` (1:1, `--type 1..=3`), `reply` (bare & quoted `#id`), `show` (strictly authorized to sender/recipients), `inbox`, `config` (`guardrails`, `retention_days`).
  - Commit-before-I/O **1-envelope-per-submission** delivery worker (no v1 batching): ordered per-recipient stream, short dispatch barrier at native handoff, `claimed → stored` & `attempting → unknown` crash recovery, `unknown → replied` preservation, never auto-replaying `unknown` or falling back silently after ambiguous I/O.
- **Deterministic Fake-Adapter Failure Suite (`Codex #4, #5` — MUST pass before wiring live sessions):**
  1. Commit succeeds, CLI ack lost, retry with same `op_id` returns original result without duplicating; fresh `op_id` creates new message; mismatched digest fails.
  2. Worker dies in `claimed` → reclaims safely, drains in order, zero native writes.
  3. Commit of `attempting` fails → zero native submission.
  4. Worker dies after `attempting` commit before write → recovers as `unknown`, never auto-retried.
  5. Native write succeeds, ack lost → `unknown`, zero retry/fallback.
  6. Authenticated reply arrives before worker finishes or after `unknown` → both attempt outcome and reply preserved; late callback never erases reply.
  7. Race `leave` / attachment replacement at claim & post-commit handoff through dispatch barrier.
  8. Free-standing `send --type 3` never closes a Type-2 request.
- **Reversible Dev Installer (`Claude #5`):**
  - `callyard dev-install claude codex` / `dev-uninstall` (graduated to full `callyard install` in `M6`): backs up existing configs, prints exact diff, installs Claude & Codex hooks/plugins, guides Codex's one-time `/hooks` trust.
- **`callyard-harnesses` (`claude` & `codex`):**
  - Production adapters per `ADR-0006`, fast-path `callyard hook <harness> <event>` enforcing **strict 150 ms total round-trip budget** (including a connected stalled daemon), narrow tool-hook matching where supported, and unjoined hook latency measurement.
- **First Live Interactive Claude↔Codex Conversation:**
  - Two open interactive sessions (1 Claude Code + 1 Codex) outside `cmux 2` using disposable profiles: join, send, reply, `show`, leave, daemon `kill -9` immediately before & after submission (zero duplicate deliveries, accurate `unknown`), and unjoined hook latency recorded.

## Scope OUT (Deferred)
- Multi-recipient fan-out, `@all` broadcasts, `join` events & subscriptions, `find`/`whois`, `rename`/`describe`, `pause`/`resume`, `/clear --reclaim`, rate limits, safe non-shell event commands, minimal Swift notifier, and ≥3-root ACL isolation matrix (`M2b`)
- Terminal hosts & `brb` (`M3`)

## Task Checklist
- [ ] `M2a-01`: Implement `callyard-protocol` wire RPC (+ HTTP-over-UDS if `ADR-0006` requires) and `op_id` idempotency framing.
- [ ] `M2a-02`: Implement `callyard-store` SQLite WAL + `synchronous=FULL` + core schema migrations + 30-day default retention config.
- [ ] `M2a-03`: Implement `callyard-daemon` UDS listener with socket hygiene, speaking-session auth (`ADR-0008`), per-principal ACLs, hybrid operator gate (`ADR-0007`), and `standard`/`relaxed`/`yolo` guardrail modes.
- [ ] `M2a-04`: Implement 1-envelope-per-submission commit-before-I/O delivery worker, ordered per-recipient stream, dispatch barrier, and full crash recovery.
- [ ] `M2a-05`: Write and pass the complete **deterministic fake-adapter failure & race suite** (all 8 failure/race scenarios).
- [ ] `M2a-06`: Implement `claude` & `codex` adapters, strict 150 ms total-round-trip hook handlers, and reversible `dev-install`/`dev-uninstall`.
- [ ] `M2a-07`: Run live interactive Claude↔Codex exchange outside `cmux 2` (join, send, reply, `show`, leave, `kill -9` before & after submission, unjoined hook latency measurement) and rerun relevant `M1a` probes if harness versions bumped.
- [ ] `M2a-08`: Save redacted evidence to `docs/evidence/M2a/`, pass `./scripts/verify-milestone.sh m2a`, update `docs/STATUS.md`, fill Review Packet, commit, tag `milestone/m2a`, and pause for operator review.

## Hard Exit Gate
```sh
./scripts/verify-milestone.sh m2a
```
Must pass:
1. All `m1b` checks green.
2. `callyard-store`, `callyard-daemon`, and `callyard-harnesses` have passing unit/integration tests, including fake-adapter `crash` and `idempotency` tests.
3. `claude` and `codex` adapter modules exist in `crates/callyard-harnesses/src/`.
4. Redacted live interactive Claude↔Codex evidence exists in `docs/evidence/M2a/`.

## Review Packet
*(Populated upon completion before tagging `milestone/m2a`.)*

- **Review Command:** `git diff milestone/m1b..milestone/m2a`
- **Commit Range:** *(pending)*
- **Verification Evidence:** *(pending)*
- **ADRs Created / Updated:** *(pending)*
- **Operator Sign-Off:** `PENDING`
