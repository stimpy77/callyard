# Milestone M3 — Terminal Hosts (`cmux 2`, `tmux`, Plain) & Restarts / `brb`

- **Status:** `NOT_STARTED`
- **Spec Step:** Build Order Step 3
- **Predecessor Tag:** `milestone/m2`
- **Target Tag:** `milestone/m3`

## Scope IN
- **`callyard-hosts`:** Optional `TerminalHost` trait (`locate`, `validate`, `focus`, `notify_normal`, `watch_lifecycle`) with implementations:
  - `cmux2` (`cmux 2.0.0` workspaces, `CMUX_SURFACE_ID`, focus, surface validation, normal notify).
  - `tmux` (server/session/window/pane mapping, validation, focus).
  - `plain` (zero-capability host ensuring core works identically in plain terminals outside `cmux 2` and `tmux`).
  - *(`cmux classic` explicitly excluded per `ADR-0001`.)*
- **Restart Cause Analyzer & Sleep-Aware Clocks (`callyard-daemon`):**
  - Track OS boot ID (`kern.bootsessionuuid` on macOS), host instance ID/PID, attachment PID/start-time, and daemon instance UUID.
  - Accurately classify `machine_reboot`, `host_quit`, `session_replaced`, `service_restart`, and `uncertain`; notify **only** affected conversations; emit **zero** notices on daemon upgrades, compaction, or laptop sleep.
  - Sleep/wake delta clock pausing `brb` welcome-back timers and adjusting message expiry across sleep.
  - Bidirectional reconnection in either startup order (service-first or session-first).
- **Planned Restarts (`callyard prepare-restart` / `brb`):**
  - Durable `brb_runs` & `brb_responses` with short run ID (displayed `#r2m`, bare `r2m` in commands per `ADR-0003`); re-running `brb` refreshes the active run; mid-countdown joins notified immediately; `!callyard brb` inside a session notifies that session too.
  - Exact type-5 operator message wording from `docs/SPEC.md`; `callyard reply r2m ready [--note "..."] | whatever | wait pls ["..."]` (quoted `"#r2m"` also accepted); `callyard brb --help`.
  - Live tally in invoking terminal, 2-minute default wait.
  - Mutually exclusive SQLite transition for `brb --cancel` vs `proceeding` (`--then "<cmd>"`); late cancel explicitly reported; `--then` runs once in invoking terminal only after all live members answer `ready` or `whatever` (asks operator on timeout or `wait pls`; never reruns uncertain command).
  - Post-boot 10-minute missing-member monitor starting on post-restart boot (pausing across sleep), delivering one welcome-back notice with saved resume note per restored `ready` member (none for `whatever`, one check for unanswered) and one operator summary notification (with resume commands for any still-missing members).
  - Bypasses `pause`.

## Scope OUT (Deferred)
- `CallyardNotifier.app` urgent alerts, `callyard watch`, DND, open Type-2 tracker (`M4`)
- `agy`, `pi`, `omp`, OpenCode adapters (`M5`)
- Installer, `launchd`, self-check, `doctor`, OTel (`M6`)
- Cross-platform & federation (`M7`)

## Task Checklist
- [ ] `M3-01`: Implement `TerminalHost` trait + `cmux2`, `tmux`, and `plain` adapters in `callyard-hosts`.
- [ ] `M3-02`: Implement boot-ID & host-instance restart cause analyzer and sleep-aware clock in `callyard-daemon`.
- [ ] `M3-03`: Implement full `callyard brb` (`prepare-restart`, `--cancel`, `--then`, `--wait`, live tally, resume notes, welcome-back dispatcher, post-boot 10m missing-member clock) + `callyard brb --help`.
- [ ] `M3-04`: Write automated race tests (`brb --cancel` vs `--then` go-ahead, stale post-reboot queued notices, sleep-adjusted timers, service-only restart suppressing crash notices, two-window fence).
- [ ] `M3-05`: Run live interactive qualification matrix across `cmux 2`, `tmux`, and plain terminal: cross-workspace mail, host quit, daemon crash immediately before/after delivery, and **real Mac reboot** both with and without `brb`.
- [ ] `M3-06`: Save evidence to `docs/evidence/M3/`, pass `./scripts/verify-milestone.sh m3`, update `docs/STATUS.md`, fill Review Packet, commit, tag `milestone/m3`, pause for review.

## Hard Exit Gate
```sh
./scripts/verify-milestone.sh m3
```
Must pass:
1. All `m2` checks + automated host, restart, sleep-clock, and `brb` race tests green.
2. `cmux2`, `tmux`, and `plain` modules & tests exist in `callyard-hosts`; `brb` tests exist in `callyard-daemon`.
3. Live evidence in `docs/evidence/M3/` proving cross-workspace `cmux 2`, `tmux`, and plain-terminal recovery across host quit, daemon kill before/after delivery, service-only restart (no false notice), and an actual Mac reboot with & without `brb`.

## Review Packet
*(Populated upon completion before tagging `milestone/m3`.)*

- **Review Command:** `git diff milestone/m2..milestone/m3`
- **Commit Range:** *(pending)*
- **Verification Evidence:** *(pending)*
- **ADRs Created:** *(pending)*
- **Deviations / Notes:** *(pending)*
- **Operator Sign-Off:** `PENDING`
