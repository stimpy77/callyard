# Milestone M2b — Full Core, Fan-Out, Join Events, Pause, Reclaim, Safe Event Commands & Minimal Swift Notifier

- **Status:** `NOT_STARTED`
- **Spec Step:** Build Order Step 2b (split from M2 per `ADR-0002` & `ADR-0004`)
- **Predecessor Tag:** `milestone/m2a`
- **Target Tag:** `milestone/m2b`

## Purpose
Complete the full core broker feature set and bring up the **minimal Swift notifier** early (`Claude #5` & `Codex #1`) so out-of-band operator confirmations work natively in `M2b` and post-reboot summaries work in `M3` (without waiting for full `M4` alert policies).

## Scope IN
- **Minimal Swift Notifier (`adapters/swift-notifier/`, promoted from `M1b-03` probe):**
  - Builds `CallyardNotifier.app` supporting out-of-band confirmation buttons (for high-impact actions `purge`, `brb --then`, urgent ACLs, guardrail changes, and Codex/non-hook confirmations) and basic alerts (`M4` expands this to full Focus/urgent/click-to-focus/quiet-hours).
  - Confirmation binding verified atomically against `(action, target_conv_id, target_epoch, canonical_args_hash, run_or_request_id, expires_at)` and consumed in the same SQLite transaction as the mutation.
- **Full Registry & Directory (`callyard-daemon` + `callyard-cli`):**
  - `rename`, `describe`, `find`/`whois` (wildcards, exact-name sole result, name-first ranking), agent-proposed name/description confirmation flow.
  - Atomic `/clear --reclaim` (per `ADR-0010`: detaches old attachment on `SessionEnd`, judges predecessor live by **active attachment** rather than PID, transfers `(name, description)`, ends old membership + subscriptions, carries over zero mail/replies/notes, fires zero join events).
  - Two-window single-receiver `attachment_gen` fence; returning 30-day `gone` member never displaces a reassigned name or inherits history.
- **Multi-Recipient Fan-Out, `@all` & Rate Limits:**
  - All-or-nothing multi-recipient name validation & deduplication; `@all` excluding sender and `gone` members (FYI default, tighter TTL & rate limit); `cc` (`also to:`) visibility; replies bound to original `(conversation_id, membership_epoch)` through rename/reclaim; long-body preview (> 2 KiB) + authorized `callyard show <id>`; pair budgets & causal depth limits; no auto-acks; client `op_id` idempotency prevents duplicate `@all` broadcasts on lost ack even if a new member joins mid-retry!
- **Registry `join` Events & Unified Short-ID Tombstones (`Codex #6`):**
  - `subscribe join` (`on join`), `unsubscribe join` (`off join`), `--for @name` from operator terminal.
  - Atomic join + numbered `event_seq` + unified `short_id_registry` entry + envelope + per-subscriber deliveries; reply (`callyard reply e4f "..."`) bound to newcomer's `(conversation_id, membership_epoch)`, refused after leave/reclaim; survives resume, ends on leave, never self-notifies.
  - Purged short IDs retain minimal tombstones and return `unavailable/purged` rather than silently colliding or reusing codes.
- **Emergency Stop (`pause` / `resume [--drop-held]`):**
  - Durable across daemon restarts; serialized through the **dispatch barrier** (`Codex #5`) so zero earlier workers can start a new peer/event/reminder submission after `pause` succeeds (reporting any already in flight); alerts and `brb` bypass `pause`.
  - Independent `held_paused` / `held_dnd` flags; `resume` rechecks TTL & membership before releasing at normal rates.
- **Safe Non-Shell Event Commands & Backpressure (`Codex #7`):**
  - Operator-configured event commands run via direct `execve` (fixed args, structured JSON on stdin, minimal env, trusted cwd — never shell interpolation), with bounded timeout, output size, concurrency, and recursion; explicit skip-vs-retry policy.
  - Bounded frame/byte/recipient queues; monotonic `event_log.seq` so slow subscribers see gaps without blocking delivery; strict 150 ms total hook timeout verified against a stalled daemon.
- **Live Interactive Qualification Gate (`Codex #2, #9`):**
  - At least **three interactive joined roots (A, B, C)** across Claude Code and Codex + **one native subagent** outside `cmux 2`:
    - 1:1, true 1:many (`A → B, C`), `@all` (plus repeat trial with one recipient offline).
    - Coordinator onboarding newcomer via `join` event.
    - **Authorization gate:** Send `A → B`; verify peer `C` CANNOT `show` body, CANNOT attach to `watch`, CANNOT reply as `B`, CANNOT mark `B` ready; repeat with `B`'s stale attachment after reconnect and a new owner of `B`'s name.
    - **Approval integrity gate:** Mutate target membership between request and OOB confirm, replay an approval, submit queued peer text resembling an operator command — all leave state unchanged.
    - **Safe event command & stall gate:** Literal shell punctuation in message body stays literal; stalled event command + stalled `watch` reader + stalled daemon cannot block hooks past 150 ms or wedge other sessions.
    - Subagent rejection and daemon `kill -9` before/after submission.

## Scope OUT (Deferred)
- `cmux 2` and `tmux` host adapters, minimal `launchd` agent, reboot recovery & `brb` (`M3`)
- Full Focus/urgent/click-to-focus notification policies, `callyard watch` TUI, `dnd`, `quiet-hours`, and `owed` (`M4`)
- `agy`, `pi`, `omp`, OpenCode full adapters (`M5`)
- Full installer, `doctor`, self-check, upgrades, `purge`, OTel (`M6`)

## Task Checklist
- [ ] `M2b-01`: Promote `M1b-03` Swift probe into minimal `adapters/swift-notifier` (`CallyardNotifier.app`) supporting OOB confirmation buttons and basic alerts + wire minimal `callyard-notify`.
- [ ] `M2b-02`: Implement `rename`, `describe`, `find`/`whois`, agent-proposed join confirmation, atomic `/clear --reclaim` (attachment-based liveness), and two-window fence.
- [ ] `M2b-03`: Implement multi-recipient/`@all`, rate limits/causal caps, atomic `join` events & subscriptions, and unified `short_id_registry` tombstones.
- [ ] `M2b-04`: Implement `pause`/`resume [--drop-held]` serialized through the dispatch barrier + automated race tests (worker stopped post-claim and post-`attempting` commit raced against `pause`, `leave`, and window replacement).
- [ ] `M2b-05`: Implement safe non-shell `execve` event command runner + bounded queues + stalled-daemon 150 ms hook timeout & literal-shell-punctuation tests.
- [ ] `M2b-06`: Run live interactive **≥3-root + 1-subagent** Claude↔Codex qualification outside `cmux 2` (covering ACL isolation A/B/C, OOB approval mutation/replay, fan-out/`@all`/offline, join onboarding, subagent refusal, and crash-injection).
- [ ] `M2b-07`: Save redacted evidence to `docs/evidence/M2b/`, pass `./scripts/verify-milestone.sh m2b`, update `docs/STATUS.md`, fill Review Packet, commit, tag `milestone/m2b`, and pause for operator review.

## Hard Exit Gate
```sh
./scripts/verify-milestone.sh m2b
```
Must pass:
1. All `m2a` checks green.
2. `adapters/swift-notifier/Package.swift` exists and `swift build` passes; `callyard-notify` has passing unit tests.
3. `callyard-daemon` has passing tests for `join_event`, `pause` dispatch barrier, `acl` / 3-root isolation, `short_id` tombstone non-reuse, and `execve` event command safety.
4. Redacted ≥3-root interactive evidence exists in `docs/evidence/M2b/`.

## Review Packet
*(Populated upon completion before tagging `milestone/m2b`.)*

- **Review Command:** `git diff milestone/m2a..milestone/m2b`
- **Commit Range:** *(pending)*
- **Verification Evidence:** *(pending)*
- **ADRs Created / Updated:** *(pending)*
- **Operator Sign-Off:** `PENDING`
