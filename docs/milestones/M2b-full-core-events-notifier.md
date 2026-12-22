# Milestone M2b — Full Core, Fan-Out, Join Events, Pause, Reclaim, Safe Event Commands & Minimal Swift Notifier

- **Status:** `APPROVED`
- **Spec Step:** Build Order Step 2b (split from M2 per `ADR-0002` & `ADR-0004`)
- **Predecessor Tag:** `milestone/m2a`
- **Target Tag:** `milestone/m2b`

## Purpose
Complete the full core broker feature set and bring up the **minimal Swift notifier** early (`Claude #5` & `Codex #1`) so out-of-band confirmation buttons work natively in `M2b` and post-reboot summaries work in `M3`.

## Scope IN
- **Minimal Swift Notifier (`adapters/swift-notifier/`, promoted from `M1b-03` probe):**
  - Builds `CallyardNotifier.app` supporting out-of-band confirmation buttons (for high-impact actions `purge`, `brb --then`, urgent ACLs, guardrail changes, and Codex/non-hook confirmations) and basic alerts (`M4` expands this to full Focus/urgent/click-to-focus/quiet-hours).
  - Confirmation binding verified atomically against `(action, target_conv_id, target_epoch, canonical_args_hash, run_or_request_id, expires_at)` and consumed in the same SQLite transaction as the mutation.
- **Full Registry & Directory (`callyard-daemon` + `callyard-cli`):**
  - `rename` (with `--for @name`), `describe` (with `--for @name`), `find`/`whois` (wildcards including literal `*` in Markdown descriptions, exact-name sole result, name-first ranking), agent-proposed name/description confirmation flow.
  - Atomic `/clear --reclaim` (per `ADR-0010`: detaches old attachment on `SessionEnd`, judges predecessor live by **active attachment** rather than PID, transfers `(name, description)`, ends old membership + subscriptions, carries over zero mail/replies/notes, fires zero join events).
  - Two-window single-receiver `attachment_gen` fence; returning 30-day `gone` member never displaces a reassigned name or inherits history.
- **Multi-Recipient Fan-Out, `@all` & Rate Limits:**
  - All-or-nothing multi-recipient name validation & deduplication; `@all` excluding sender and `gone` members (FYI default, tighter TTL & rate limit); summarized inline `also to:` (`<= 5` names + `+N more`); replies bound to original `(conversation_id, membership_epoch)` through rename/reclaim; strict rendered 2 KiB cap + authorized `callyard show <id>` (with per-recipient status for sender); pair budgets & causal depth limits; no auto-acks; client `op_id` idempotency prevents duplicate `@all` broadcasts on lost ack even if a new member joins mid-retry.
- **Registry `join` Events & Unified Short-ID Tombstones (`Codex #6`):**
  - `subscribe join` (`on join`), `unsubscribe join` (`off join`), `--for @name` from operator terminal.
  - Atomic join + numbered `event_seq` + unified `short_id_registry` entry + envelope + per-subscriber deliveries; reply (`callyard reply e4f "..."`) bound to newcomer's `(conversation_id, membership_epoch)`, refused after leave/reclaim; survives resume, ends on leave, never self-notifies.
  - Purged short IDs retain minimal tombstones and return `unavailable/purged` rather than silently colliding or reusing codes.
- **Emergency Stop (`pause` / `resume [--drop-held]`):**
  - Durable across daemon restarts; serialized through the **dispatch barrier** (`Codex #5`) so zero earlier workers can start a new peer/event/reminder submission after `pause` succeeds (reporting any already in flight); alerts and `brb` bypass `pause`.
  - Uses orthogonal `HoldFlags` (`paused`, `dnd`) so clearing `pause` never touches `dnd`; `resume` rechecks TTL & membership before releasing at normal rates.
- **Safe Non-Shell Event Commands, Authorized Event Stream & Backpressure (`Codex #7`, `Codex M2b–M4`):**
  - Operator-only event-command configuration (enforced even in bounded local `yolo` so sandboxed agents can NEVER run unsandboxed daemon commands!).
  - Direct `execve` (fixed args, structured JSON on stdin, minimal env, trusted cwd — never shell interpolation), bounded timeout, output size, concurrency, and recursion; explicit skip-vs-retry policy.
  - Bounded frame/byte/recipient queues; monotonic `event_log.seq` tested against a **real authorized operator stream subscriber** (positive control — not testing an absent `watch` UI!) alongside denying peer `C` access to the stream; stalled subscriber observes sequence gaps without blocking delivery; strict 150 ms total hook timeout verified against a stalled daemon.
- **Live Interactive Qualification Gate (`Codex #2, #9`):**
  - At least **three interactive joined roots (A, B, C)** across Claude Code and Codex + **one native subagent** outside `cmux 2`:
    - 1:1, true 1:many (`A → B, C`), `@all` (plus repeat trial with one recipient offline).
    - Coordinator onboarding newcomer via `join` event.
    - **Authorization gate:** Send `A → B`; verify peer `C` CANNOT `show` body, CANNOT subscribe to the operator event stream, and CANNOT reply as `B`; repeat with `B`'s stale attachment after reconnect and a new owner of `B`'s name. *(Cross-member `brb` readiness denial moves to `M3` alongside an accepted self-reply control!)*
    - **Approval integrity & bounded-YOLO gate:** Mutate target membership between request and OOB confirm, replay an approval, submit queued peer text resembling an operator command — all leave state unchanged; verify in bounded `yolo` mode that an agent CAN join/pause/subscribe while still DENIED from editing event commands or running `purge`.
    - **Safe event command & stall gate:** Literal shell punctuation in message body stays literal; stalled event command + stalled operator stream subscriber + stalled daemon cannot block hooks past 150 ms or wedge other sessions.
    - Subagent rejection and daemon `kill -9` before/after submission.

## Scope OUT (Deferred)
- `cmux 2` and `tmux` host adapters, minimal `launchd` agent, reboot recovery & `brb` (`M3`)
- Full Focus/urgent/click-to-focus notification policies, `callyard watch` TUI, `dnd`, `quiet-hours`, and `owed` (`M4`)
- `agy`, `pi`, `omp`, OpenCode full adapters (`M5`)
- Full installer, `doctor`, self-check, upgrades, `purge`, OTel (`M6`)

## Task Checklist
- [x] `M2b-01`: Promote `M1b-03` Swift probe into minimal `adapters/swift-notifier` (`CallyardNotifier.app`) supporting OOB confirmation buttons and basic alerts + wire minimal `callyard-notify`.
- [x] `M2b-02`: Implement `rename`, `describe`, `find`/`whois`, agent-proposed join confirmation, atomic `/clear --reclaim` (attachment-based liveness), and two-window fence.
- [x] `M2b-03`: Implement multi-recipient/`@all`, rate limits/causal caps, atomic `join` events & subscriptions, and unified `short_id_registry` tombstones.
- [x] `M2b-04`: Implement `pause`/`resume [--drop-held]` serialized through the dispatch barrier + automated race tests (`m2b_pause_barrier_*`).
- [x] `M2b-05`: Implement operator-only safe non-shell `execve` event command runner + authorized operator event-stream positive/negative controls + bounded-YOLO policy tests + stalled-daemon 150 ms hook timeout & literal-shell-punctuation tests (`m2b_execve_*`, `m2b_acl_*`, `m2b_join_event_*`, `m2b_tombstone_*`).
- [x] `M2b-06`: Run live interactive **≥3-root + 1-subagent** Claude↔Codex qualification outside `cmux 2` and record structured verdict `docs/evidence/M2b/live-results.json`.
- [x] `M2b-07`: Save redacted evidence, pass `./scripts/verify-milestone.sh m2b`, update `docs/STATUS.md`, fill Review Packet, commit, tag `milestone/m2b`, and pause for operator review.

## Hard Exit Gate
```sh
./scripts/verify-milestone.sh m2b
```
Must pass:
1. All `m2a` checks green.
2. `adapters/swift-notifier/Package.swift` builds via `swift build`; `callyard-notify` executes & passes tests.
3. Required stable test IDs (`m2b_join_event_*`, `m2b_pause_*`, `m2b_acl_*`, `m2b_tombstone_*`, `m2b_execve_*`) actually execute and pass (0 ignored).
4. Valid structured `docs/evidence/M2b/live-results.json` with passing ≥3-root interactive evidence under `docs/evidence/M2b/`.

## Review Packet

- **Review Command:** `git diff milestone/m2a..milestone/m2b`
- **Commit Range:** `milestone/m2a` (`6912ff9`)..`milestone/m2b`
- **Verification Evidence:**
  - [`docs/evidence/M2b/verify-m2b.log`](../evidence/M2b/verify-m2b.log) — cumulative `./scripts/verify-milestone.sh m2b` (`PASS`: `M0` + `M1a` + `M1b` + `M2a` + `M2b`, `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, 75/75 executed Rust workspace tests with 0 ignored, Swift 6 `swift build`, typed `live-results.json` validator, redaction check).
  - [`docs/evidence/M2b/live-results.json`](../evidence/M2b/live-results.json) & [`docs/evidence/M2b/live-three-roots.md`](../evidence/M2b/live-three-roots.md) — fresh live interactive ≥3-root (Claude `2.1.355` + 2× Codex `0.179.0`) + 1 native Claude subagent qualification outside `cmux 2` (`5/5` cases `all_pass: true`, `120.18 ms` internal / `124.19 ms` wall stalled-hook latency, real live `gap` packet on frozen operator subscriber across 181 monotonic events, complete live ACL denial matrix across peer C, non-descendant stale-B, and reassigned `@beta` for `show`/`reply`/`events`, real pre-submit & mid-delivery `kill -9` recovery with `1` total wire forward, verified untouched `~/.codex/*`, `~/.claude/settings.json`, and `~/.claude.json`).
  - `/bin/bash ./scripts/test-verifier.sh` — all 6 stages passed (`M0`..`M7d` isolated/cumulative checks, 695 M1b exhaustive mutations, 430 real-evidence raw-telemetry sweeps, 9 M2b typed `live-results.json` mutations, and automated `bundle-app.sh` symlink / `..` / unrelated-`CFBundleIdentifier` refusal checks).
- **Independent Cross-Vendor Audit Loop (6 Rounds → `VERDICT: APPROVE`):**
  - **Rounds 1–3** (`claude-opus-5-6 --effort xhigh`, read-only; newer than `MODEL-COMPARISON.md` snapshot): resolved all High/Medium/Low findings (`H1` non-blocking stdin/stdout/stderr multiplexing & `setsid()` grandchild isolation, `M1`–`M13`, `R2-H1`, `R2-M1`–`M3`, `R2-L1`–`L10`, `R3-M1`, `R3-M2`, `R3-L1`–`L4`).
  - **Round 4** (OpenAI `gpt-6.3-astra xhigh`, IQ 59 frontier band, read-only): identified 3 High (`R4-H1` single absolute deadline across connect/framing/reads/writes, `R4-H2` bounded inbox pagination, `R4-H3` `bundle-app.sh` safe destination & atomic staging), 8 Medium (`R4-M1` `revoked_at` deny cooldown surviving retention sweep, `R4-M2` inbox-fetched queue accounting + join-event pending cap, `R4-M3` zero-event no-ops, `R4-M4` Claude `SessionStart(source="clear")` reclaim `additionalContext`, `R4-M5` bounded non-blocking notifier polling, `R4-M6` `op_id` idempotency for guardrails/retention/confirm, `R4-M7` typed M2b live-results verifier, `R4-M8` complete live ACL matrix & refreshed evidence), and 3 Low (`R4-L1`–`L3`).
  - **Rounds 5–6** (`claude-opus-5-6 --effort xhigh`, read-only): caught `R5-M1` inbox tier ordering/cursor visibility and `R5-L1` missing same-name `Rename` test; after remediation + `send_alert` bounded exec + `bundle-app.sh` automated tests + rollout-delta live check + fresh live probe, **Round 6 returned `VERDICT: APPROVE`**.
- **ADRs Created / Updated:**
  - Updated [`docs/adr/0004-broker-contracts-threat-model-and-brb-semantics.md`](../adr/0004-broker-contracts-threat-model-and-brb-semantics.md) with the single-transaction `Attempting -> Dropped` note (carried from `M2a` audit). No breaking ADR changes required; implements `ADR-0001` through `ADR-0011` (`AlertSoundPolicy` configurable, never hardcoded to `"Sosumi"`).
- **Known Non-Blocking Follow-Ups (from Round 6 `APPROVE` notes):**
  - **Large unfetched inbox backlog cursor repeat (Low, target before `M5`):** Following `--cursor` from a full page of >50 unfetched items can re-display newly stamped items once they transition to Tier 2 (`already-fetched`); no mail is ever lost and paging terminates cleanly. Pin a snapshot cutoff in the cursor before `M5` inbox-only harnesses.
  - **Minor polish (non-blocking):** Refine inbox footer wording (`"view more mail"` vs `"view older mail"`), add CLI/plugin `--cursor` unit tests, resolve `claude`/`codex` binaries via `resolve_bin` in `probes/m2b/live-three-roots.py` (parity with `M1` probes), and note native macOS GUI notification button clicks were verified via dry-run binding + terminal `confirm` in `M2b` (full interactive GUI alert/Focus matrix lands in `M4`).
- **Operator Sign-Off:** `APPROVED` (2026-12-21, `milestone/m2b` @ `8b3193c`)
