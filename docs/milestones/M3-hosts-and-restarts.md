# Milestone M3 — Terminal Hosts (`cmux 2`, `rex`, `tmux`, Plain), Minimal `launchd` & Restarts / `brb`

- **Status:** `NOT_STARTED`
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
- [ ] `M3-01`: Implement `TerminalHost` trait + compiled `.rs` `cmux2`, `rex`, `tmux`, and `plain` (explicit no-focus fallback) in `callyard-hosts`.
- [ ] `M3-02`: Implement minimal reversible `launchd` LaunchAgent helper + boot-ID/host-instance restart cause analyzer and sleep-aware clock (distinguishing delayed login) in `callyard-daemon`.
- [ ] `M3-03`: Implement full `callyard brb` (`prepare-restart`, `--status [run_id]`, `--cancel`, `--then` outside-terminal-only at-most-once grant, `--wait`, `departed_mid_run`, exact pre-action status check, type-5 priority lane, bounded `yolo` attribution, resume-note attribution separation, post-boot 10m welcome-back monitor via `M2b` minimal notifier) + `callyard brb --help`.
- [ ] `M3-04`: Write executed non-ignored race & ACL tests (`m3_brb_*`): race mid-countdown join with last `ready` reply, refresh from a second terminal, interrupt invoking client on both sides of a harmless test command (launch count ≤ 1), cancel run A while B is active and A arrives late (zero shutdown work), timely type-5 delivery while older peer mail is held/backing off, accepted self-reply vs. denied cross-member readiness reply, host-only restart, delayed login, and second daemon restart during the 10-minute window (zero duplicate welcome/summary).
- [ ] `M3-05`: Run live interactive qualification across `cmux 2`, `rex`, `tmux`, and `plain` (reusing the same two planned/unplanned reboot trials across all four host fixtures where practical; real Mac reboot **agreed with and initiated by Jon**, never unattended!) and record structured verdict `docs/evidence/M3/live-results.json`.
- [ ] `M3-06`: Save redacted evidence, pass `./scripts/verify-milestone.sh m3`, update `docs/STATUS.md`, fill Review Packet, commit, tag `milestone/m3`, pause for review.

## Hard Exit Gate
```sh
./scripts/verify-milestone.sh m3
```
Must pass:
1. All `m2b` checks green.
2. Compiled `.rs` `cmux2`, `rex`, `tmux`, and `plain` modules exist and execute tests in `callyard-hosts`; `m3_brb_*` tests execute and pass in `callyard-daemon` (0 ignored).
3. Valid structured `docs/evidence/M3/live-results.json` with redacted live evidence under `docs/evidence/M3/` proving cross-workspace `cmux 2`, `rex`, `tmux`, and plain-terminal recovery across host quit, daemon kill before/after delivery, service-only restart (no false notice), and an actual operator-triggered Mac reboot with & without `brb`.

## Review Packet
*(Populated upon completion before tagging `milestone/m3`.)*

- **Review Command:** `git diff milestone/m2b..milestone/m3`
- **Commit Range:** *(pending)*
- **Verification Evidence:** *(pending)*
- **ADRs Created:** *(pending)*
- **Deviations / Notes:** *(pending)*
- **Operator Sign-Off:** `PENDING`
