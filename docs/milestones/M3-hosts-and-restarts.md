# Milestone M3 — Terminal Hosts (`cmux 2`, `rex`, `tmux`, Plain), Minimal `launchd` & Restarts / `brb`

- **Status:** `APPROVED`
- **Spec Step:** Build Order Step 3 (updated per `ADR-0004`)
- **Predecessor Tag:** `milestone/m2b`
- **Target Tag:** `milestone/m3`

## Scope IN
- **`callyard-hosts`:** Optional `TerminalHost` trait (`locate`, `validate`, `focus`, `notify_normal`, `watch_lifecycle`, plus basic OS window metadata — window ID / bundle ID / PID — to support future companion docking) with explicit fallback behavior when a host has no focus capability (`plain`):
  - `cmux2` (`cmux 2.0.0` workspaces, `CMUX_SURFACE_ID`, focus, surface validation, normal notify).
  - `rex` (`rex 1.0.1`, API rev `31` — session/tab/pane location via `rex` CLI, surface validation, focus/raise, lifecycle detection, and explicit notification fallback if no native notify flag exists; added per operator scope addition after `M1b` sign-off).
  - `tmux` (server/session/window/pane mapping, validation, focus).
  - `plain` (zero-capability host ensuring core works identically in plain terminals outside `cmux 2`, `rex`, and `tmux`; focus requests return structured resume/location info cleanly).
  - *(`cmux classic` explicitly excluded per `ADR-0001`.)*
- **Minimal Reversible `launchd` LaunchAgent (`Claude #5` & `Codex #9`):**
  - Isolated temporary LaunchAgent plist & teardown script/subcommand so the `M3` real reboot test can start the daemon automatically at login (graduated to full manifest-driven `callyard install` in `M6`).
- **Restart Cause Analyzer & Sleep-Aware Clocks (`callyard-daemon`):**
  - Track OS boot ID (`kern.bootsessionuuid` on macOS), host instance ID/PID, attachment PID/start-time, and daemon UUID.
  - Accurately classify `machine_reboot`, `host_quit`, `session_replaced`, `service_restart`, and `uncertain`; notify **only** affected conversations; emit **zero** notices on daemon upgrades, compaction, or laptop sleep.
  - Sleep/wake delta clock pausing `brb` welcome-back timers and adjusting message expiry across sleep.
  - Distinguish post-reboot timer origin from daemon start after a delayed login (`Codex #8`).
  - Bidirectional reconnection in either startup order (service-first or session-first).
- **Planned Restarts (`callyard prepare-restart` / `brb`, per `ADR-0004`):**
  - Durable `brb_runs` & `brb_responses` with unified `short_id_registry` run ID (displayed `#r2m`, bare `r2m` in commands per `ADR-0003`); re-running `brb` refreshes the active run without silently altering `--then` or transferring another terminal's grant; mid-countdown joins notified immediately.
  - **Non-blocking `!callyard brb` / `/callyard brb` (`ADR-0004`):** When invoked inside a harness session, dispatches type-5 notices and returns control immediately so the calling session can reply to its own notice; live progress is checked via `callyard brb --status [run_id]` or `callyard watch`. Initiating `brb` never implies readiness.
  - **At-most-once `--then` (`ADR-0004`, superseding `SPEC.md` L92):** Allowed **only** from an outside operator terminal (and requires OOB confirmation in `standard` guardrail mode). Grant binds atomically to `(invoking_client_id, canonical_cmd_hash, run_id, roster_revision)` via one conditional SQLite `UPDATE` mutually exclusive with `brb --cancel`. Late cancel reports "too late". If the invoking terminal disappears mid-launch, outcome is `uncertain` and never rerun.
  - **Explicit roster & lifecycle transitions:** `pending`, `ready` (with `--note`), `whatever`, `wait_pls`, and **`departed_mid_run`** (when a member quits partway through `brb` — neither stalls `--then` forever nor silently counts as `ready`; prompts operator). Explicit handling for timeout, no-`--then` completion, host-only restart, and reboot before everyone replies.
  - **Exact run-status check before shutdown work (`Codex #5` & `ADR-0004`):** Recipients MUST verify their exact `run_id` (`callyard brb --status <run_id>`) matches an active run for their current membership **before** stopping tasks. If the run is cancelled, superseded (e.g., run A cancelled while run B is active, and A's queued notice arrives late), or status is unavailable, do zero shutdown work!
  - **Type-5 priority lane (`Claude #12` & `Codex cross-check`):** `brb` notices skip stalled or backing-off peer mail queued for the same recipient.
  - **Bounded `yolo` attribution (`ADR-0004`):** If an authenticated local root starts ordinary `brb` (without `--then`) in bounded `yolo` mode, render `callyard @<agent> #r2m type 5 (yolo brb): ...` (NEVER `callyard operator`). `--then` remains strictly operator-only outside any harness.
  - **Resume-note attribution:** Returned resume notes are visibly separated as agent-authored data (never operator instructions, never supplying command args or permissions).
  - Post-boot 10-minute missing-member monitor starting at post-restart boot (pausing across sleep), delivering one welcome-back notice with saved resume note per restored `ready` member (none for `whatever`, one check for unanswered) and one operator summary notification via `M2b`'s minimal Swift notifier (with resume commands for still-missing members). Bypasses `pause`.

## Scope OUT (Deferred)
- Full `CallyardNotifier.app` urgent/Focus/ACLs/quiet-hours/click-to-focus, `callyard watch`, `dnd`, and `owed` (`M4`)
- `agy`, `pi`, `omp`, OpenCode full adapters (`M5`)
- Full `install`/`uninstall`, self-check, `doctor`, `purge`, OTel (`M6`)
- Cross-platform & federation (`M7a..d`)

## Task Checklist
- [x] `M3-01`: Implement `TerminalHost` trait + compiled `.rs` `cmux2`, `rex`, `tmux`, and `plain` (explicit no-focus fallback) in `callyard-hosts`.
- [x] `M3-02`: Implement minimal reversible `launchd` LaunchAgent helper + boot-ID/host-instance restart cause analyzer and sleep-aware clock (distinguishing delayed login) in `callyard-daemon`.
- [x] `M3-03`: Implement full `callyard brb` (`prepare-restart`, `--status [run_id]`, `--cancel`, `--then` outside-terminal-only at-most-once grant, `--wait`, `departed_mid_run`, exact pre-action status check, type-5 priority lane, bounded `yolo` attribution, resume-note attribution separation, post-boot 10m welcome-back monitor via `M2b` minimal notifier) + `callyard brb --help`.
- [x] `M3-04`: Write executed non-ignored race & ACL tests (`m3_brb_*`): race mid-countdown join with last `ready` reply, refresh from a second terminal, interrupt invoking client on both sides of a harmless test command (launch count ≤ 1), cancel run A while B is active and A arrives late (zero shutdown work), timely type-5 delivery while older peer mail is held/backing off, accepted self-reply vs. denied cross-member readiness reply, host-only restart, delayed login, and second daemon restart during the 10-minute window (zero duplicate welcome/summary).
- [x] `M3-05`: Run live interactive qualification across `cmux 2`, `rex`, `tmux`, and `plain` (reusing the same two planned/unplanned reboot trials across all four host fixtures where practical; real Mac reboot **agreed with and initiated by Jon**, never unattended!) and record structured verdict `docs/evidence/M3/live-results.json`.
- [x] `M3-06`: Save redacted evidence, pass `./scripts/verify-milestone.sh m3`, update `docs/STATUS.md`, fill Review Packet, commit, tag `milestone/m3`, pause for review.

## Hard Exit Gate
```sh
./scripts/verify-milestone.sh m3
```
Must pass:
1. All `m2b` checks green.
2. Compiled `.rs` `cmux2`, `rex`, `tmux`, and `plain` modules exist and execute tests in `callyard-hosts`; `m3_brb_*` tests execute and pass in `callyard-daemon` (0 ignored).
3. Valid structured `docs/evidence/M3/live-results.json` with redacted live evidence under `docs/evidence/M3/` proving cross-workspace `cmux 2`, `rex`, `tmux`, and plain-terminal recovery across host quit, daemon kill before/after delivery, service-only restart (no false notice), and an actual operator-triggered Mac reboot with & without `brb`.

## Review Packet

- **Review Command:** `git diff milestone/m2b..milestone/m3`
- **Commit Range:** `milestone/m2b` (`8b3193c`)..`milestone/m3`
- **Verification Evidence:**
  - [`docs/evidence/M3/live-results.json`](../evidence/M3/live-results.json) — 4/4 structured live cases passing (`profiles_clean: true`, final binary SHA-256 `de6393ab32d98d1fc03ee7297d19020daecfc6ac6c20138c7db4a10138237545`).
  - [`docs/evidence/M3/live-hosts-and-restarts.md`](../evidence/M3/live-hosts-and-restarts.md) — redacted Phase A (all 4 hosts `cmux 2.0.0`, `rex 1.0.1`, `tmux 3.8a`, `plain` PTY; live Claude `2.1.352` + live Codex `0.179.0` `brb` self-replies; isolated `tmux` & isolated `rex` host quits; post-service-restart re-registration with `0` false notices; `kill -9` pre-submit & mid-delivery recovery; OOB-confirmed isolated `launchd` install/status/uninstall + non-operator refusal) and Phase B real Mac reboot evidence.
  - [`docs/evidence/M3/verify-m3.log`](../evidence/M3/verify-m3.log) — redacted output of `./scripts/verify-milestone.sh m3` confirming all `M0`..`M3` checks green (`cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, executed workspace test gates with 0 ignored, 18/18 M1b Python guard/broker tests, Swift notifier build, M3 typed JSON verdict validation, redaction scan, and visible `M3 live binary SHA-256 verified:` match against `target/debug/callyard`).
  - Separately verified on the final binary: `cargo test --workspace` (**107/107 passed, 0 ignored**, including 20 `m3_brb_*` tests, 7 `callyard-hosts` tests, 2 `launchd::tests::*`, and 13 `callyard-cli` tests) and `/bin/bash ./scripts/test-verifier.sh` (**7/7 stages passed**, including M3 binary SHA-256 mismatch rejection, `CALLYARD_SKIP_BIN_SHA_MATCH` env-bypass rejection, and post-M3 historical mode).
- **ADRs Created:** None (`M3` implements locked `ADR-0001`, `ADR-0003`, `ADR-0004`, `ADR-0005`..`0011`).
- **Deviations / Notes:**
  1. **Pre-audit corroborated Mac reboot trials (`R2-M8` / `R3-L7` / `R7-#2` / `R8-#4`):** Phase B Trials 1 (`672121C3... -> AEC647F3...`, with `brb`) and 2 (`AEC647F3... -> 5B7ED3D3...`, without `brb`) were performed on an earlier pre-audit `M3` binary on `tardis.local` (Trial 1 used SQLite seeding for the adversarial `resume_note` / `whatever` pair after live Claude `brb` replies and originally checked only `Back online` for the `whatever` member; Trial 2 ran before `R7-#2`/`R8-#4`'s shutdown-anchored pre-reboot host-quit & plain `SessionEnd` upgrade fixes). `probes/m3/reboot-trial.py` has since been updated to avoid direct SQLite mutations, verify both `prepared_bin_sha256` and `callyard_bin_sha256` provenance, and reject both `"Back online"` and `"Session reconnected"` for `whatever` members on future runs; `R7-#2`, `R8-#4`, and `R9-#1..3` (host-quit-before-reboot for both `brb` `whatever` and unplanned reboots, 8-hour overnight power-off anchored to `last_daemon_alive_at`, plain `SessionEnd(other)` vs deliberate exits, and `tick()` retry after startup `SQLITE_BUSY`) are verified on the final binary by `m3_brb_round7_*`, `m3_brb_round8_*`, and `m3_brb_round9_*`. Jon accepted retaining these two corroborated real Mac reboots paired with the final-binary Phase A live 4-host run (`de6393ab...`), the 20 deterministic `m3_brb_*` end-to-end reboot/welcome-back tests, and the binary-SHA-enforced `verify-milestone.sh m3` gate rather than performing a 3rd manual Mac reboot (final M3 sign-off remains `PENDING` below so Jon can confirm explicitly on review).
  2. **Non-reboot live `cmux 2` app quit (`R3-L8`):** Non-reboot live host-quit testing was run against isolated `tmux` and isolated `rex server run` servers; quitting the operator's live `cmux 2` desktop app outside a reboot was intentionally omitted to honor `AGENTS.md` Rule 3 (never disrupting Jon's live sessions). `cmux 2` quit detection is verified by `callyard-hosts` unit tests against `cmux 2.0.0`'s real `"nothing is listening at ..."` stderr, daemon `m3_brb_*` `record_host_quit("cmux2", ...)` tests, and the two real Mac reboots.
  3. **Independent cross-vendor audit & non-blocking `M4` follow-ups:** Audited across 10 rounds using `claude-opus-5-6 --effort xhigh` *(model newer than `~/dev/MODEL-COMPARISON.md`)*, reaching **`VERDICT: APPROVE`** on Round 10 with 4 non-blocking follow-ups queued for `M4`: (`R10-#1`) block or defer `RegisterSession` until startup boot-transition retry succeeds if a persistent 15s DB lock ever occurs at startup; (`R10-#2`) tighten the two `m3_brb_round9_*` sub-assertions (direct `record_boot_transition` under lock and 1h-gap backward clock-step anchor test); (`R10-#3`) convert remaining read-then-write transactions in `store.rs` (e.g., `record_session_end`) to `TransactionBehavior::Immediate`; (`R10-#4`) avoid advancing the `ClockSample` before `apply_sleep_offset` succeeds.
- **Operator Sign-Off:** `APPROVED` (2026-12-22 — Jon approved `milestone/m3`, including disclosed pre-audit Mac reboot trial and live `cmux 2` non-reboot app-quit deviations)
