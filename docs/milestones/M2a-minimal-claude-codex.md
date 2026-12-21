# Milestone M2a — Minimal Core, Fake-Adapter Failure Suite, Retention Sweep, `confirm`, Dev Installer & First Claude↔Codex Conversation

- **Status:** `NOT_STARTED`
- **Spec Step:** Build Order Step 2a (split from M2 per `ADR-0002` & `ADR-0004`)
- **Predecessor Tag:** `milestone/m1b`
- **Target Tag:** `milestone/m2a`

## Purpose
Deliver the **smallest complete, crash-safe, authenticated end-to-end messaging path** — proved first against a deterministic fake adapter for every lost-ack, crash, dispatch-barrier, inbox-only, cold-start-YOLO, and retention-sweep scenario, then exercised live between interactive Claude Code and Codex sessions outside `cmux 2`.

## Scope IN
- **`callyard-protocol`:**
  - Versioned length-prefixed JSON-RPC wire protocol (+ HTTP-over-UDS endpoint if `ADR-0006` selects Claude's in-session plugin route).
  - Numeric `MessageType` (`1..=6`), client-generated `op_id` idempotency envelopes, unified `short_id` lookup types, `DeliveryStatus` + orthogonal `HoldFlags`, `GuardrailMode`.
- **`callyard-store`:**
  - SQLite (`WAL`, `synchronous=FULL`, `foreign_keys=ON`; evaluate & document macOS `PRAGMA fullfsync = ON` and separate process-crash / reboot / power-loss durability).
  - Core migrations: `meta` (including 30-day default `retention_days` & `guardrails_mode`), `idempotency_ops`, `short_id_registry` (with tombstones), `conversations`, `memberships`, `attachments` (monotonic `attachment_gen` per conversation), `messages`, `deliveries` (core transport `status` + orthogonal `held_paused`/`held_dnd` flags, `recipient_seq`, `claim_owner`, `daemon_gen`, `expected_attachment_gen`, `attempt_id`, observation & reply evidence columns, `UNIQUE(msg_id, recipient_conv_id, recipient_epoch)`), `event_log`, `operator_passes`, `pending_confirmations`, `external_intents`.
  - **First 30-day retention sweep (`ADR-0004`):** Implement periodic retention sweeping (bodies, cached `op_id` results, expired pending approvals) + clock-controlled unit test right when storage begins, preserving minimal `short_id_registry` tombstones and defining interaction with offline mail, active runs, and open obligations.
- **`callyard-daemon` (Core Slice):**
  - Single-instance lock + UDS listener using `ADR-0005` transport with directory hygiene (`0700`, owner UID, `O_NOFOLLOW`/symlink refusal, `/tmp` cleanup recovery).
  - Speaking-session authentication (`ADR-0008`), per-principal ACLs (`ADR-0004`), atomic single-use call-ticket consumption (`UPDATE ... WHERE consumed = 0`, checking `rows_affected == 1`), and caller↔attachment authentication on **all** session endpoints (`/poll`, `/hello`, `/ack`, `/guidance-check`, and write endpoints — per `ADR-0009`).
  - Hybrid operator authority gate (`ADR-0007`) + bounded `standard`/`relaxed`/`yolo` modes + cold-start `daemon --dangerously-skip-guardrails` operator verification (falling back to `standard` if unverified; process-only override; returning to `standard` revokes non-standard grants).
  - **Outside-terminal `callyard confirm <id>` & target options (`Claude #8` & `Codex #3/#4`):** Move `confirm` into `M2a` so Codex joins, guardrail mode switches, and `dev-install` have a working independent confirmation path before the `M2b` Swift notifier; outside operator terminals target specific unjoined sessions via `joinas --session <id>` and joined members via `leave --for @name`.
  - Core operations: `joinas`/`iam`, `leave`/`cya`, `list`/`who`/`ls`, `send` (1:1, `--type 1..=3`), `reply` (bare & quoted `#id`), `show` (strictly authorized; shows **per-recipient delivery status** for the sender!), `op <op_id>` (inspect cached operation outcome without resubmitting), `inbox` (inbox-only retrieval handoff `Stored → Replied`, preventing redundant push, unified held-mail visibility with `show`), `config` (`guardrails`, `retention-days`).
  - CLI automatic transient-failure retry reusing the same `op_id` + printing `op_id` & `callyard op <op_id>` when uncertain (`Claude #11` & `Codex M2a`).
  - Commit-before-I/O **1-envelope-per-submission** delivery worker (no v1 batching): ordered per-recipient peer stream, **separate Type-5 priority lane** skipping stalled peer mail, short dispatch barrier at native handoff, `claimed → stored` & `attempting → unknown` crash recovery, attempt-bound `unknown → accepted` (preserving original uncertain attempt), `unknown → replied` preservation, never auto-replaying `unknown` or falling back silently after ambiguous I/O.
- **Deterministic Fake-Adapter Failure Suite (`Codex #4, #5` — MUST pass before wiring live sessions, using executed non-ignored stable test IDs):**
  1. `m2a_idempotency_lost_ack_and_op_lookup`: commit succeeds, CLI ack lost, retry with same `op_id` returns original result (preserving frozen recipients even after a new member joins); fresh `op_id` creates new message; mismatched digest fails; `callyard op <op_id>` recovers result within retry window.
  2. `m2a_crash_claimed_recovers_to_stored`: worker dies in `claimed` → reclaims safely, drains in order, zero native writes.
  3. `m2a_crash_attempting_commit_fails_no_write`: commit of `attempting` fails → zero native submission.
  4. `m2a_crash_after_attempting_becomes_unknown`: worker dies after `attempting` commit before write → recovers as `unknown`, never auto-retried.
  5. `m2a_crash_native_ack_lost_no_retry`: native write succeeds, ack lost → `unknown`, zero retry/fallback; authenticated attempt-bound observation records `accepted` while preserving original uncertain attempt (bare copied short ID rejected!).
  6. `m2a_reply_beats_worker_and_preserves_evidence`: authenticated reply arrives before worker finishes or after `unknown` → both attempt outcome and reply preserved; late callback never erases reply; free-standing `send --type 3` never closes a Type-2 request.
  7. `m2a_inbox_only_handoff_and_reply`: `Stored` mail retrieved via `inbox`, replied to (`Stored → Replied`), reconnect + route recovery prevents redundant push; held mail follows identical visibility policy in `inbox` and `show`.
  8. `m2a_dispatch_barrier_leave_and_reattach`: race `leave` / attachment replacement at claim & post-commit handoff through dispatch barrier.
  9. `m2a_yolo_cold_start_and_mode_auth`: agent shell & detached `ppid 1` refused `--dangerously-skip-guardrails` (falls back to `standard`); operator terminal allowed; returning to `standard` revokes outstanding non-standard grants.
  10. `m2a_retention_sweep_preserves_tombstones`: clock-controlled 30-day sweep purges old bodies/op cache/approvals while preserving `short_id_registry` tombstones.
- **Reversible Dev Installer (`Claude #5` & `Codex #3`):**
  - `callyard dev-install claude codex` / `dev-uninstall`: records durable intent before touching external files, backs up existing configs, prints exact diff, installs Claude & Codex hooks/plugins, guides Codex's one-time `/hooks` trust, reports completion/interruption cleanly, and works on first install when no daemon is running yet.
- **`callyard-harnesses` (`claude` & `codex`):**
  - Compiled Rust `.rs` adapters (`claude.rs`, `codex.rs`) exercised by an integration test, strict 150 ms total round-trip hook handlers, narrow tool-hook matching, and unjoined hook latency measurement.
- **First Live Interactive Claude↔Codex Conversation:**
  - Two open interactive sessions (1 Claude Code + 1 Codex) outside `cmux 2` using disposable profiles: join (including outside-terminal `joinas --session` + `confirm` for Codex if required by `ADR-0007`), send, `show` delivery status, reply, leave, daemon `kill -9` immediately before & after submission, unjoined hook latency measurement, recorded as a structured JSON verdict in `docs/evidence/M2a/live-results.json` + redacted log.

## Scope OUT (Deferred)
- Multi-recipient fan-out, `@all` broadcasts, `join` events & subscriptions, `find`/`whois`, `rename`/`describe`, `pause`/`resume`, `/clear --reclaim`, rate limits, safe non-shell event commands, minimal Swift notifier, and ≥3-root ACL isolation matrix (`M2b`)
- Terminal hosts, minimal `launchd` agent, & `brb` (`M3`)

## Task Checklist
- [ ] `M2a-01`: Implement `callyard-protocol` wire RPC (+ HTTP-over-UDS if `ADR-0006` requires) and `op_id` idempotency framing.
- [ ] `M2a-02`: Implement `callyard-store` SQLite WAL + `synchronous=FULL` + core schema migrations + clock-controlled 30-day retention sweep.
- [ ] `M2a-03`: Implement `callyard-daemon` UDS listener with socket hygiene, speaking-session auth (`ADR-0008`), per-principal ACLs, hybrid operator gate (`ADR-0007`), bounded `standard`/`relaxed`/`yolo` + cold-start `--dangerously-skip-guardrails` auth, `confirm`, and target `--session`/`--for`.
- [ ] `M2a-04`: Implement 1-envelope-per-submission commit-before-I/O delivery worker, orthogonal `HoldFlags`, separate Type-5 lane, inbox-only handoff, CLI `op_id` auto-retry + `callyard op`, `show` delivery status, and dispatch barrier.
- [ ] `M2a-05`: Write and pass all 10 **deterministic fake-adapter failure, inbox-only, YOLO-auth, and retention-sweep tests** (zero ignored tests).
- [ ] `M2a-06`: Implement compiled `claude.rs` & `codex.rs` adapters with integration test, strict 150 ms total-round-trip hook handlers, and durable-intent reversible `dev-install`/`dev-uninstall`.
- [ ] `M2a-07`: Run live interactive Claude↔Codex exchange outside `cmux 2` (join, send, `show` status, reply, leave, `kill -9` before & after submission, unjoined hook latency) and rerun relevant `M1a` probes if harness versions bumped.
- [ ] `M2a-08`: Save redacted evidence + `docs/evidence/M2a/live-results.json`, pass `./scripts/verify-milestone.sh m2a`, update `docs/STATUS.md`, fill Review Packet, commit, tag `milestone/m2a`, and pause for operator review.

## Hard Exit Gate
```sh
./scripts/verify-milestone.sh m2a
```
Must pass:
1. All `m1b` checks green.
2. Compiled `.rs` `claude` and `codex` adapters exist and execute in `callyard-harnesses` integration tests.
3. All required stable test IDs (`m2a_crash_*`, `m2a_idempotency_*`, `m2a_yolo_*`, `m2a_retention_*`, `m2a_inbox_*`) **actually execute and pass** (0 ignored, >= 1 passed per pattern).
4. Valid structured `docs/evidence/M2a/live-results.json` with passing cases and path-redacted evidence files under `docs/evidence/M2a/`.

## Review Packet
*(Populated upon completion before tagging `milestone/m2a`.)*

- **Review Command:** `git diff milestone/m1b..milestone/m2a`
- **Commit Range:** *(pending)*
- **Verification Evidence:** *(pending)*
- **ADRs Created / Updated:** *(pending)*
- **Operator Sign-Off:** `PENDING`
