# Milestone M4 — Full Alerts, Swift Notifier, `callyard watch`, DND & Open Requests (`owed`)

- **Status:** `NOT_STARTED`
- **Spec Step:** Build Order Step 4 (+ locked `ADR-0001` & `ADR-0004` refinements)
- **Predecessor Tag:** `milestone/m3`
- **Target Tag:** `milestone/m4`

## Scope IN
- **Full `adapters/swift-notifier/` (`CallyardNotifier.app`, expanded from `M2b`'s minimal notifier, applying `ADR-0011`):**
  - Normal (`active`) and urgent (`timeSensitive`) notifications with a **configurable alert sound** (`alerts.urgent_sound`: any system sound name, custom path, or `none`; `Sosumi` is only an optional default, never hardcoded into code, CLI flags, or symbol/notice names).
  - Full OOB operator confirmation actions and click-to-focus callbacks.
  - Qualification separates signing, entitlement, notification permission, Focus allowed/denied policy, and audio observations (`Codex #9`).
- **Full `callyard-notify`:**
  - `callyard alert [--urgent] "<message>"` (no `@human` member; alerts are notifications, never agent mail).
  - Routing policy: normal alerts try capable host (`cmux 2`) → Swift notifier → plain OS fallback; urgent alerts use Swift notifier (or paired audio + banner per `ADR-0011`).
  - **Stale-surface-safe click-to-focus (`Codex #9`):** Re-verify live attachment identity & current surface ownership via `TerminalHost` before focusing; if surface was reused by a different session or session is offline/gone, **never focus the wrong session** — show/copy exact resume command instead.
  - Controls: `callyard mute`, per-member urgent allowlist (OOB-confirmed in `standard` guardrail mode), 10s per-conversation coalescing, global urgent rate cap (3/min), **human quiet hours** (`callyard quiet-hours`), alerts bypass `pause`.
- **Per-Member Do Not Disturb (`ADR-0001` & `ADR-0004`):**
  - `callyard dnd [--for @name] [duration|off]` sets the orthogonal `HoldFlags::dnd` bit independently of `HoldFlags::paused`, serialized through the dispatch barrier (so clearing `pause` while `dnd` is active never transiently exposes the delivery as claimable).
  - Test the complete **4-way `(paused, dnd)` hold matrix** (`Codex M2b–M4`) across normal `callyard resume`, `callyard resume --drop-held` (drops `paused && !dnd` only), `callyard resume --drop-held --include-dnd` (drops both), and TTL expiry under every combination.
- **Open Type-2 Request Tracker (`ADR-0001` & `ADR-0004`, separate `request_obligations` table):**
  - Tracks obligations per `(msg_id, recipient_conv_id, recipient_epoch)` independently from transport `deliveries` status (`Codex #6`): for `A → B, C`, B's reply closes ONLY B's obligation; free-standing `send --type 3` never closes an obligation.
  - `callyard owed` lists open incoming/outgoing Type-2 obligations (scoped per caller principal ACL) and retains historical outcome for requests closed without a reply.
  - **Reminder eligibility & approval-pending safety (`Codex M2b–M4`):** Reminder clock starts only after non-approval-pending delivery (never creating a second delivery route for a submission still awaiting harness approval!). Fires at most **one** sleep-aware reminder per eligible recipient (enforced by unique durable `reminder_key`), suppressed for unsubmitted, approval-pending, `unknown`, expired, dropped, or departed recipients, and rechecked for an existing reply immediately before dispatch (crash-tested between scheduling and submission!).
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
- [ ] `M4-01`: Expand `adapters/swift-notifier` (`CallyardNotifier.app`) to full `active`/`timeSensitive` + configurable alert sound + stale-safe click-to-focus + OOB confirmation actions per `ADR-0011`.
- [ ] `M4-02`: Implement full `callyard-notify` router, mute, urgent ACLs, quiet hours, coalescing, rate cap, and stale-click-after-surface-reuse protection.
- [ ] `M4-03`: Implement per-member `dnd` using orthogonal `HoldFlags` (`paused`, `dnd`) + `resume --drop-held --include-dnd` + complete 4-way overlap/expiry tests (`m4_dnd_*`).
- [ ] `M4-04`: Implement `request_obligations` table, `callyard owed`, and single sleep-aware reminder (suppressing approval-pending/unknown/expired/departed targets) + race/crash tests (`m4_owed_*`: A → B & C; race C's reply vs. reminder; crash between schedule & submit).
- [ ] `M4-05`: Implement operator-gated `callyard-watch` Ratatui live panel with narrow-column `cmux 2` Dock layout, slow-reader sequence gap display, and guardrail-mode banner.
- [ ] `M4-06`: Run unit/integration tests + live verification (Focus OFF / Focus ON allowed & denied, configurable alert sound, live click vs. offline click vs. reused-surface stale click, `pause` bypass, 4-way DND+pause overlap, single Type-2 reminder, `callyard watch` in `cmux 2` Dock & plain terminal) and record structured verdict `docs/evidence/M4/live-results.json`.
- [ ] `M4-07`: Save redacted evidence, pass `./scripts/verify-milestone.sh m4`, update `docs/STATUS.md`, fill Review Packet, commit, tag `milestone/m4`, pause for review.

## Hard Exit Gate
```sh
./scripts/verify-milestone.sh m4
```
Must pass:
1. All `m3` checks green.
2. `swift build` passes in `adapters/swift-notifier`; `callyard-notify` and `callyard-watch` execute and pass unit tests (0 ignored).
3. `m4_dnd_*` and `m4_owed_*` tests execute and pass in `callyard-daemon` (0 ignored).
4. Valid structured `docs/evidence/M4/live-results.json` with redacted live evidence under `docs/evidence/M4/` confirming Focus allowed/denied, stale surface-reuse click safety, DND, single Type-2 reminder, and `callyard watch` in `cmux 2` Dock.

## Review Packet
*(Populated upon completion before tagging `milestone/m4`.)*

- **Review Command:** `git diff milestone/m3..milestone/m4`
- **Commit Range:** *(pending)*
- **Verification Evidence:** *(pending)*
- **ADRs Created:** *(pending)*
- **Deviations / Notes:** *(pending)*
- **Operator Sign-Off:** `PENDING`

---

> [!IMPORTANT]
> **Post-`M4` Midpoint Design Checkpoint (Before Starting `M5`):**
> Right after `milestone/m4` sign-off — once the core broker (`M2a`/`M2b`), terminal hosts (`M3`), and live `callyard watch` UDS event stream (`M4`) are working in Rust — **pause and formally re-evaluate before proceeding to `M5`:**
> - Review [`docs/BRAINSTORM_SIDEBAR_APP.md`](../BRAINSTORM_SIDEBAR_APP.md) (native `gpui` + `gpui-kit` magnetic companion sidebar, Vorssaint-plus agent window organizing, hierarchical group vs. nested-agent messaging, and kinetic telemetry visualization) and **any other new ideas or brainstorms** accumulated during `M2a`–`M4`.
> - Re-evaluate [`README.md`](../../README.md): once Callyard is working well end-to-end, redo `README.md` into a well-branded, enticing adoption-ready README (quickstart, architecture diagram, demos, supported harnesses/hosts).
> - Decide with the operator whether to formalize any new ADRs, refine the `watch` event schema / group routing / host window metadata before `M5`–`M6`, or fold a companion prototype in alongside `M5`.
