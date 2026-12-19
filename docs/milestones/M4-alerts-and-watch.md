# Milestone M4 — Full Alerts, Swift Notifier, `callyard watch`, DND & Open Requests (`owed`)

- **Status:** `NOT_STARTED`
- **Spec Step:** Build Order Step 4 (+ locked `ADR-0001` & `ADR-0004` refinements)
- **Predecessor Tag:** `milestone/m3`
- **Target Tag:** `milestone/m4`

## Scope IN
- **Full `adapters/swift-notifier/` (`CallyardNotifier.app`, expanded from `M2b`'s minimal notifier, applying `ADR-0011`):**
  - Normal (`active`) and urgent (`timeSensitive`) notifications with distinct sound (`Sosumi` default).
  - Full OOB operator confirmation actions and click-to-focus callbacks.
  - Qualification separates signing, entitlement, notification permission, Focus allowed/denied policy, and audio observations (`Codex #9`).
- **Full `callyard-notify`:**
  - `callyard alert [--urgent] "<message>"` (no `@human` member; alerts are notifications, never agent mail).
  - Routing policy: normal alerts try capable host (`cmux 2`) → Swift notifier → plain OS fallback; urgent alerts use Swift notifier (or paired audio + banner per `ADR-0011`).
  - **Stale-surface-safe click-to-focus (`Codex #9`):** Re-verify live attachment identity & current surface ownership via `TerminalHost` before focusing; if surface was reused by a different session or session is offline/gone, **never focus the wrong session** — show/copy exact resume command instead.
  - Controls: `callyard mute`, per-member urgent allowlist (OOB-confirmed in `standard` guardrail mode), 10s per-conversation coalescing, global urgent rate cap (3/min), **human quiet hours** (`callyard quiet-hours`), alerts bypass `pause`.
- **Per-Member Do Not Disturb (`ADR-0001` & `ADR-0004`):**
  - `callyard dnd [--for @name] [duration|off]` holds non-operator mail in `held_dnd` independently from `held_paused`, serialized through the dispatch barrier.
  - Explicit transitions: `stored → held_dnd`, `held_dnd → expired`, `held_dnd → stored` (on clear/expiry with TTL & membership recheck).
  - Overlapping `pause` + `dnd` tested in both orders: clearing one hold NEVER releases the other, and `resume --drop-held` preserves `held_dnd` unless explicitly requested (`Codex #5`).
- **Open Type-2 Request Tracker (`ADR-0001` & `ADR-0004`, separate `request_obligations` table):**
  - Tracks obligations per `(msg_id, recipient_conv_id, recipient_epoch)` independently from transport `deliveries` status (`Codex #6`): for `A → B, C`, B's reply closes ONLY B's obligation; free-standing `send --type 3` never closes an obligation.
  - `callyard owed` lists open incoming/outgoing Type-2 obligations (scoped per caller principal ACL) and retains historical outcome for requests closed without a reply.
  - Fires at most **one** sleep-aware reminder per eligible recipient (enforced by unique durable `reminder_key`), suppressed for unsubmitted, `unknown`, expired, dropped, or departed recipients, and rechecked for an existing reply immediately before dispatch (crash-tested between scheduling and submission!).
- **`callyard-watch`:**
  - Live Ratatui TUI (`callyard watch`) streaming the daemon's event bus over UDS; **gated to verified operator surface** (`ADR-0004` ACL — joined peers denied!).
  - Handles slow readers cleanly via `event_log.seq` gap detection without blocking broker delivery (`Codex #7`).
  - Displays unmistakable `[GUARDRAILS: RELAXED]` / `[GUARDRAILS: YOLO]` banner whenever non-standard mode is active (`ADR-0004`).
  - Works in standalone terminals, `tmux`, and the `cmux 2` right Dock (narrow-column responsive layout).

## Scope OUT (Deferred)
- `agy`, `pi`, `omp`, OpenCode full adapters (`M5`)
- Full `install`/`uninstall`, self-check, `doctor`, upgrades, `purge`, OTel (`M6`)
- Linux/Windows/LAN/A2A (`M7a..d`)

## Task Checklist
- [ ] `M4-01`: Expand `adapters/swift-notifier` (`CallyardNotifier.app`) to full `active`/`timeSensitive` + `Sosumi` + stale-safe click-to-focus + OOB confirmation actions per `ADR-0011`.
- [ ] `M4-02`: Implement full `callyard-notify` router, mute, urgent ACLs, quiet hours, coalescing, rate cap, and stale-click-after-surface-reuse protection.
- [ ] `M4-03`: Implement per-member `dnd` with independent `held_paused`/`held_dnd` bitflags & expiry transitions + overlap race tests in both orders.
- [ ] `M4-04`: Implement `request_obligations` table, `callyard owed`, and single sleep-aware reminder with unique durable key + race/crash tests (A → B & C; race C's reply vs. reminder; crash between schedule & submit).
- [ ] `M4-05`: Implement operator-gated `callyard-watch` Ratatui live panel with narrow-column `cmux 2` Dock layout, slow-reader sequence gap display, and guardrail-mode banner.
- [ ] `M4-06`: Run unit/integration tests + live verification (Focus OFF / Focus ON allowed & denied, `Sosumi` audio, live click vs. offline click vs. reused-surface stale click, `pause` bypass, DND+pause overlap, single Type-2 reminder, `callyard watch` in `cmux 2` Dock & plain terminal).
- [ ] `M4-07`: Save redacted evidence to `docs/evidence/M4/`, pass `./scripts/verify-milestone.sh m4`, update `docs/STATUS.md`, fill Review Packet, commit, tag `milestone/m4`, pause for review.

## Hard Exit Gate
```sh
./scripts/verify-milestone.sh m4
```
Must pass:
1. All `m3` checks green.
2. `swift build` passes in `adapters/swift-notifier`; `callyard-notify` and `callyard-watch` have passing unit tests.
3. `callyard-daemon` has passing `dnd` (including overlap) and `owed` (including single-reminder race) tests.
4. Redacted live evidence in `docs/evidence/M4/` confirming Focus allowed/denied, stale surface-reuse click safety, DND, single Type-2 reminder, and `callyard watch` in `cmux 2` Dock.

## Review Packet
*(Populated upon completion before tagging `milestone/m4`.)*

- **Review Command:** `git diff milestone/m3..milestone/m4`
- **Commit Range:** *(pending)*
- **Verification Evidence:** *(pending)*
- **ADRs Created:** *(pending)*
- **Deviations / Notes:** *(pending)*
- **Operator Sign-Off:** `PENDING`
