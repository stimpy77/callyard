# Milestone M3 — Terminal Hosts (`cmux 2`, `tmux`, Plain), Minimal `launchd` & Restarts / `brb`

- **Status:** `NOT_STARTED`
- **Spec Step:** Build Order Step 3 (updated per `ADR-0004`)
- **Predecessor Tag:** `milestone/m2b`
- **Target Tag:** `milestone/m3`

## Scope IN
- **`callyard-hosts`:** Optional `TerminalHost` trait (`locate`, `validate`, `focus`, `notify_normal`, `watch_lifecycle`) with explicit fallback behavior when a host has no focus capability (`plain`):
  - `cmux2` (`cmux 2.0.0` workspaces, `CMUX_SURFACE_ID`, focus, surface validation, normal notify).
  - `tmux` (server/session/window/pane mapping, validation, focus).
  - `plain` (zero-capability host ensuring core works identically in plain terminals outside `cmux 2` and `tmux`; focus requests return structured resume/location info cleanly).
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
  - **Non-blocking `!callyard brb` (`ADR-0004`):** When invoked inside a harness session, dispatches type-5 notices and returns control immediately so the calling session can reply to its own notice; live progress is checked via `callyard brb --status` or `callyard watch`. Initiating `brb` never implies readiness.
  - **At-most-once `--then` (`ADR-0004`, superseding `SPEC.md` L92):** Allowed **only** from an outside operator terminal (and requires OOB confirmation in `standard` guardrail mode). Grant binds atomically to `(invoking_client_id, canonical_cmd_hash, run_id, roster_revision)` via one conditional SQLite `UPDATE` mutually exclusive with `brb --cancel`. Late cancel reports "too late". If the invoking terminal disappears mid-launch, outcome is `uncertain` and never rerun.
  - **Explicit roster & lifecycle transitions:** `pending`, `ready` (with `--note`), `whatever`, `wait_pls`, and **`departed_mid_run`** (when a member quits partway through `brb` — neither stalls `--then` forever nor silently counts as `ready`; prompts operator). Explicit handling for timeout, no-`--then` completion, host-only restart, and reboot before everyone replies.
  - **Resume-note attribution & stale type-5 notice defense (`Codex #8`):** Returned resume notes are visibly separated as agent-authored data (never operator instructions, never supplying command args or permissions). Harness hooks verify active `run_id` before acting on queued type-5 notices (documenting any harness limitation if consumption interception is unavailable).
  - Post-boot 10-minute missing-member monitor starting at post-restart boot (pausing across sleep), delivering one welcome-back notice with saved resume note per restored `ready` member (none for `whatever`, one check for unanswered) and one operator summary notification via `M2b`'s minimal Swift notifier (with resume commands for still-missing members). Bypasses `pause`.

## Scope OUT (Deferred)
- Full `CallyardNotifier.app` urgent/Focus/ACLs/quiet-hours/click-to-focus, `callyard watch`, `dnd`, and `owed` (`M4`)
- `agy`, `pi`, `omp`, OpenCode full adapters (`M5`)
- Full `install`/`uninstall`, self-check, `doctor`, `purge`, OTel (`M6`)
- Cross-platform & federation (`M7a..d`)

## Task Checklist
- [ ] `M3-01`: Implement `TerminalHost` trait + `cmux2`, `tmux`, and `plain` (explicit no-focus fallback) in `callyard-hosts`.
- [ ] `M3-02`: Implement minimal reversible `launchd` LaunchAgent helper + boot-ID/host-instance restart cause analyzer and sleep-aware clock (distinguishing delayed login) in `callyard-daemon`.
- [ ] `M3-03`: Implement full `callyard brb` (`prepare-restart`, `--status`, `--cancel`, `--then` outside-terminal-only at-most-once grant, `--wait`, `departed_mid_run`, resume-note attribution separation, stale type-5 check, post-boot 10m welcome-back monitor via `M2b` minimal notifier) + `callyard brb --help`.
- [ ] `M3-04`: Write automated race tests (`Codex #8`): race mid-countdown join with last `ready` reply, refresh from a second terminal, interrupt invoking client on both sides of a harmless test command (independent launch count ≤ 1), cancel while receiving session is busy then drain (zero shutdown work), host-only restart, delayed login, and second daemon restart during the 10-minute window (zero duplicate welcome/summary).
- [ ] `M3-05`: Run live interactive qualification across `cmux 2`, `tmux`, and `plain` (reusing the same two planned/unplanned reboot trials across all three host fixtures where practical; real Mac reboot **agreed with and initiated by Jon**, never unattended!).
- [ ] `M3-06`: Save redacted evidence to `docs/evidence/M3/`, pass `./scripts/verify-milestone.sh m3`, update `docs/STATUS.md`, fill Review Packet, commit, tag `milestone/m3`, pause for review.

## Hard Exit Gate
```sh
./scripts/verify-milestone.sh m3
```
Must pass:
1. All `m2b` checks + automated host, restart, sleep-clock, and `brb` race tests green.
2. `cmux2`, `tmux`, and `plain` modules & tests exist in `callyard-hosts`; `brb` race/state tests exist in `callyard-daemon`.
3. Redacted live evidence in `docs/evidence/M3/` proving cross-workspace `cmux 2`, `tmux`, and plain-terminal recovery across host quit, daemon kill before/after delivery, service-only restart (no false notice), and an actual operator-triggered Mac reboot with & without `brb`.

## Review Packet
*(Populated upon completion before tagging `milestone/m3`.)*

- **Review Command:** `git diff milestone/m2b..milestone/m3`
- **Commit Range:** *(pending)*
- **Verification Evidence:** *(pending)*
- **ADRs Created:** *(pending)*
- **Deviations / Notes:** *(pending)*
- **Operator Sign-Off:** `PENDING`
