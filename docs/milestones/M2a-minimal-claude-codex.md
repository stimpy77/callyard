# Milestone M2a — Minimal Core, Fake-Adapter Failure Suite, Retention Sweep, `confirm`, Dev Installer & First Claude↔Codex Conversation

- **Status:** `APPROVED`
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
- [x] `M2a-01`: Implement `callyard-protocol` wire RPC (+ HTTP-over-UDS if `ADR-0006` requires) and `op_id` idempotency framing.
- [x] `M2a-02`: Implement `callyard-store` SQLite WAL + `synchronous=FULL` + core schema migrations + clock-controlled 30-day retention sweep.
- [x] `M2a-03`: Implement `callyard-daemon` UDS listener with socket hygiene, speaking-session auth (`ADR-0008`), per-principal ACLs, hybrid operator gate (`ADR-0007`), bounded `standard`/`relaxed`/`yolo` + cold-start `--dangerously-skip-guardrails` auth, `confirm`, and target `--session`/`--for`.
- [x] `M2a-04`: Implement 1-envelope-per-submission commit-before-I/O delivery worker, orthogonal `HoldFlags`, separate Type-5 lane, inbox-only handoff, CLI `op_id` auto-retry + `callyard op`, `show` delivery status, and dispatch barrier.
- [x] `M2a-05`: Write and pass all 10 **deterministic fake-adapter failure, inbox-only, YOLO-auth, and retention-sweep tests** (zero ignored tests) + 6 additional channel-isolation, ticket-retry, fast-fail, plugin-HTTP, and Codex-resume-barrier tests (16 total in `m2a_failures.rs`; 60 workspace tests total).
- [x] `M2a-06`: Implement compiled `claude.rs` & `codex.rs` adapters with integration test, strict 150 ms total-round-trip hook handlers, and durable-intent reversible `dev-install`/`dev-uninstall`.
- [x] `M2a-07`: Run live interactive Claude↔Codex exchange outside `cmux 2` (sandboxed Claude without `--allowedTools Bash` + sandboxed Codex, join, send, `show` status, reply, leave, real pre-submission & mid-delivery `kill -9` via `CodexUdsProxy`, unjoined & joined hook latency) and record verified profile-integrity evidence.
- [x] `M2a-08`: Save redacted evidence + `docs/evidence/M2a/live-results.json`, pass `./scripts/verify-milestone.sh m2a` & `/bin/bash ./scripts/test-verifier.sh`, pass independent cross-vendor audit (`claude-opus-5-6 --effort xhigh`, Rounds 1–5 → `VERDICT: APPROVE`), update `docs/STATUS.md`, fill Review Packet, commit, tag `milestone/m2a`, and pause for operator review.

## Hard Exit Gate
```sh
./scripts/verify-milestone.sh m2a
```
Must pass:
1. All `m1b` checks green.
2. Compiled `.rs` `claude` and `codex` adapters exist and execute in `callyard-harnesses` integration tests (`>= 3` each).
3. All required stable test IDs (`m2a_crash_*`, `m2a_idempotency_*`, `m2a_yolo_*`, `m2a_retention_*`, `m2a_inbox_*`, `m2a_dispatch_barrier_*`, `m2a_reply_*`, `m2a_call_ticket_*`, `m2a_plugin_*`, `m2a_security_*`, `m2a_disconnected_*`, plus `callyard-store` and `callyard-cli`) **actually execute and pass** (0 ignored).
4. Valid structured `docs/evidence/M2a/live-results.json` with all 4 passing live cases and path-redacted evidence files under `docs/evidence/M2a/`.

## Review Packet

- **Review Command:** `git diff milestone/m1b..milestone/m2a`
- **Commit Range:** `milestone/m1b..milestone/m2a`
- **Verification Evidence:**
  - `docs/evidence/M2a/live-results.json` — 4/4 live cases passed against compiled `callyard 0.1.0-dev`, `claude 2.1.354`, `codex-cli 0.179.0`:
    1. `m2a-live-dev-install-and-hook-latency`: cold `dev-install`, `sandbox.enabled=true`, `allowUnixSockets=[broker.sock]` only, pre-existing Claude user hook preserved, unjoined hook latency `<= 7.83 ms` (ceiling 150 ms).
    2. `m2a-live-daemon-zero-tcp-and-confirm`: 0 listening TCP ports, `daemon.lock` in persistent `state_dir`, 3-socket separation (`broker.sock`, `hook.sock`, `plugin.sock`), live detached `script` PTY negative control rejected (`NotOperatorTerminal`), outside `tmux` terminal OOB `callyard confirm` end-to-end.
    3. `m2a-live-claude-codex-roundtrip`: sandboxed Claude Code (`--permission-mode default`, NO `--allowedTools Bash`, real `PreToolUse` single-use ticket auto-approval, SPEC flag order `send @codex --type 2`) ↔ sandboxed Codex (`workspace-write`, `0` idle stdin bytes, `hook.sock` relay), `sandbox_mode` derived strictly from live process args & layered config files without env overrides, both OS-isolated in `callyard list`, `0` disk `hook-state/` token files, real joined hook latencies `27.06 ms` (Claude ticket mint) & `22.52–25.33 ms` (Codex relay, ceiling 150 ms), Type-2 request → Type-3 reply closing obligation → `show` framed with `"  | "` and per-recipient delivery status.
    4. `m2a-live-kill9-recovery-and-dev-uninstall`: real pre-submission `kill -9` (`0` forwards before kill → `1` forward & `accepted` after restart), real mid-delivery `kill -9` while SQLite `status='attempting'` after `thread/queue/add` hit wire (`attempting -> unknown`, `uncertain_attempt_id` preserved, strictly `1` proxy forward = zero duplicate resend), surgical `dev-uninstall` preserving pre-existing user hooks, `0600` modes, symlinks, and pre-existing sockets while removing only Callyard's exact recorded entries.
  - `docs/evidence/M2a/live-claude-codex.md` — redacted full live execution log with computed pre/post SHA-256 profile-integrity audit (`~/.codex` unchanged, `~/.claude/settings.json` unchanged, `~/.claude.json` guard verified clean).
  - `docs/evidence/M2a/verify-m2a.log` — full `./scripts/verify-milestone.sh m2a` verification output + per-crate `cargo test --workspace` summary (`60` Rust workspace tests passed, `0` ignored, `clippy -D warnings` clean, `cargo fmt --check` clean; `/bin/bash ./scripts/test-verifier.sh` passed).
- **Security & Architecture Highlights (including Round 1–4 Cross-Vendor Review Remediation):**
  - 3-socket OS-enforced isolation: `broker.sock` (ONLY socket in Claude `allowUnixSockets`; accepts verified outside operators or single-use `PreToolUse` call tickets only — zero reusable `hook_token`, zero `origin_kind: "composer"`), `hook.sock` (never allowlisted in either sandbox; requires genuine `callyard` binary via kernel `proc_pidpath` + verified harness executable + single-use `tool_use_id` for Codex relay; zero disk token files), `plugin.sock` (never allowlisted; `plugin_cap_hash` strictly separated from `auth_cap_hash`, `peer.pid == att.root_pid`, verified `claude` binary, live-PID takeover refused, exclusive `OperatorSurface::ClaudeComposer` elevation).
  - Fail-closed positive operator-terminal ancestry & env verification (`ADR-0004`, `ADR-0007`): requires verified interactive terminal host (`tmux`, `rex`, `cmux`, `login`, `sshd`, `sshd-session`, `Terminal`, `iTerm2`, `Ghostty`, etc.) in complete chain to PID 1 (live-verified blocking detached `script` PTY bypass), separates OS env from argv via paired `ps ww`/`ps eww` (failing closed on empty/redacted env and checking `AI_AGENT` + all harness prefixes), and fails closed on unreadable `node`/`bun`/`deno` runtime args or wrapped `pi`/`omp`/`claude`/`codex`/`agy`/`opencode` invocations.
  - Single shared CLI/hook parser (`parse_agent_cli_to_rpc`) guaranteeing identical `RpcMethod` + `canonical_request_digest` across all SPEC flag orders (`send @codex --type 2`, `reply k7q ready --note ...`) and rejecting operator-only flags (`--session`, `--reclaim`, `--for`, `--confirmation-id`) from agent hooks.
  - Real layered `sandbox_mode` derivation (zero env shortcuts): honors Codex `-s`/`--sandbox` (including attached short flags `-s<val>`/`-c<kv>`/`-p<val>`), `-c`/`--config sandbox_mode=...`, `-p`/`--profile`, user & project `.codex/config.toml` profiles, plus Claude user/project/local/`--settings`/`--setting-sources` layers, falling back to `unknown` conservatively on unreadable `ps` cmdline or parse errors.
  - Atomic symlink-safe, mode-preserving (`0600`), `fsync`-before-`rename` config writes in `dev-install`/`dev-uninstall`, recording `broker.sock` in `added_unix_sockets` only when Callyard inserted it.
  - Dedicated 3-thread delivery architecture: `operator_priority` worker, `peer` worker, and separate Codex `Unknown` reconciliation thread with exponential backoff (`5s..120s`), attempt cap (`8`), store-error backoff preservation, and one WS connection per session; `barrier -> guardrails -> store` lock ordering with cumulative 3 s pre-write barrier deadline and full 10 s post-write ack timeout; Codex `"not loaded"` `thread/resume` always returns `RetryableError` (dropping cleanly if recipient left) so retries re-acquire the dispatch barrier; pre-attempting dead-PID check; synchronized `PluginHub` `record_ack` + `EVENT_SENT` 250 ms settle state machine; `register.js` pre-enqueue proof gating.
- **Independent Cross-Vendor Audit:** **`VERDICT: APPROVE`** — Anthropic `claude-opus-5-6 --effort xhigh` across 5 rounds (implementer: Google Gemini; reviewer: Anthropic; note: `claude-opus-5-6` is newer than the current `~/dev/MODEL-COMPARISON.md` catalog). Reviewer independently executed `cargo test --workspace` (`60` passed, `0` failed, `0` ignored), `./scripts/verify-milestone.sh m2a`, and `/bin/bash ./scripts/test-verifier.sh`, verified fresh live evidence timestamps postdate the last source edit, and noted 4 non-blocking Low follow-ups queued for `M2b`/`M3`:
  1. Document the single-transaction `attempting -> dropped` shortcut (equivalent to `attempting -> failed_retryable -> dropped` when recipient membership already left) in `ADR-0004` & `DeliveryStatus::can_transition_to`.
  2. Probe Codex `thread/resume` persistence across separate WS connections by `M3`.
  3. Account for project trust & parent-directory `.codex/config.toml` precedence (taking the weaker isolation label when untrusted) in `hook.rs`.
  4. Add dedicated unit tests for `PluginHub` `record_ack`/timeout & `EVENT_SENT` races, attached `-p<val>`, and unreadable project `.codex/config.toml`.
- **ADRs Created / Updated:** No new ADRs required; implements `ADR-0001` through `ADR-0011` (with the `attempting -> dropped` single-tx shortcut noted above for `M2b` doc/state-table sync).
- **Operator Sign-Off:** `APPROVED` (2026-12-21, `milestone/m2a` @ `6912ff9`)
