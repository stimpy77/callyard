# Milestone M4 — Alerts, Swift Notifier, `callyard watch`, DND & Open Requests

- **Status:** `NOT_STARTED`
- **Spec Step:** Build Order Step 4 (+ locked `ADR-0001` additions)
- **Predecessor Tag:** `milestone/m3`
- **Target Tag:** `milestone/m4`

## Scope IN
- **`adapters/swift-notifier/` (`CallyardNotifier.app`):** Minimal Swift macOS helper using `UNUserNotificationCenter` (applying `ADR-0008` findings from `M1`):
  - Normal (`active`) and urgent (`timeSensitive`) notifications with distinct sound (`Sosumi` default).
  - Action buttons supporting out-of-band operator confirmations (`callyard confirm`).
  - Click handler calling back into `callyard` to focus the alerting session (or show its resume command if offline/gone).
- **`callyard-notify`:**
  - `callyard alert [--urgent] "<message>"` (no `@human` member; alerts are notifications, never agent messages).
  - Routing policy: normal alerts use capable host (`cmux 2`) → Swift notifier → plain OS fallback; urgent alerts use Swift notifier (or paired audio + banner per `ADR-0008`).
  - Click verification: re-check live attachment via active `TerminalHost` before focusing; if unavailable, show/copy exact resume command.
  - Controls: `callyard mute`, per-member urgent allowlist, 10s per-conversation coalescing, global urgent rate cap (3/min), **human quiet hours** (`callyard quiet-hours`), alerts bypass `pause`.
- **Per-Member Do Not Disturb (`ADR-0001`):**
  - `callyard dnd [--for @name] [duration|off]` holds non-operator mail in `held_dnd` during focused work and releases cleanly when cleared/expired (rechecking TTL & membership).
- **Open Type-2 Request Tracker (`ADR-0001`):**
  - Tracks every Type-2 request until a correlated reply arrives (`replied`).
  - `callyard owed` lists open incoming/outgoing Type-2 requests.
  - Fires at most **one** sleep-aware reminder per unacknowledged Type-2 request (respecting `pause` and `dnd`).
- **`callyard-watch`:**
  - Live Ratatui TUI (`callyard watch`) streaming the daemon's event bus over UDS.
  - Works in standalone terminals, `tmux`, and the `cmux 2` right Dock (narrow-column responsive layout): roster & live states, `pause`/`brb` banner, live message/event/alert/owed feed, delivery badges, interactive filtering.

## Scope OUT (Deferred)
- `agy`, `pi`, `omp`, OpenCode adapters (`M5`)
- Installer, `launchd` plist, self-check, `doctor`, housekeeping/`purge`, OTel (`M6`)
- Linux/Windows/LAN/A2A (`M7`)

## Task Checklist
- [ ] `M4-01`: Build `adapters/swift-notifier` (`CallyardNotifier.app`) supporting normal, `timeSensitive` + `Sosumi`, click callback, and OOB confirmation actions.
- [ ] `M4-02`: Implement `callyard-notify` router, mute, urgent member ACLs, quiet hours, coalescing, rate cap, and verified click-to-focus / offline resume fallback.
- [ ] `M4-03`: Implement per-member Do Not Disturb (`dnd` + `held_dnd` release logic) in `callyard-daemon` & `callyard-cli`.
- [ ] `M4-04`: Implement Open Type-2 Request tracker (`owed` CLI + single sleep-aware reminder) in `callyard-daemon` & `callyard-cli`.
- [ ] `M4-05`: Implement `callyard-watch` Ratatui live panel (`callyard watch`) with narrow-column Dock mode.
- [ ] `M4-06`: Run unit/integration tests + live verification (macOS Focus ON allowed/denied, Focus OFF, click live vs offline session, `pause` bypass, DND hold/release, single Type-2 reminder, `callyard watch` in `cmux 2` Dock & plain terminal).
- [ ] `M4-07`: Save evidence to `docs/evidence/M4/`, pass `./scripts/verify-milestone.sh m4`, update `docs/STATUS.md`, fill Review Packet, commit, tag `milestone/m4`, pause for review.

## Hard Exit Gate
```sh
./scripts/verify-milestone.sh m4
```
Must pass:
1. Rust workspace fmt, clippy, and tests green.
2. `swift build` & Swift unit checks pass in `adapters/swift-notifier`.
3. Live evidence in `docs/evidence/M4/` confirming urgent Focus delivery, click-to-focus + offline resume fallback, DND, single Type-2 reminder, and `callyard watch` in `cmux 2` Dock.

## Review Packet
*(Populated upon completion before tagging `milestone/m4`.)*

- **Review Command:** `git diff milestone/m3..milestone/m4`
- **Commit Range:** *(pending)*
- **Verification Evidence:** *(pending)*
- **ADRs Created:** *(pending)*
- **Deviations / Notes:** *(pending)*
- **Operator Sign-Off:** `PENDING`
