# Milestone M4 — Full Alerts, Swift Notifier, `callyard watch`, DND & Open Requests (`owed`)

- **Status:** `APPROVED`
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
- [x] `M4-01`: Expand `adapters/swift-notifier` (`CallyardNotifier.app`) to full `active`/`timeSensitive` + configurable alert sound + stale-safe click-to-focus + OOB confirmation actions per `ADR-0011`.
- [x] `M4-02`: Implement full `callyard-notify` router, mute, urgent ACLs, quiet hours, coalescing, rate cap, and stale-click-after-surface-reuse protection.
- [x] `M4-03`: Implement per-member `dnd` using orthogonal `HoldFlags` (`paused`, `dnd`) + `resume --drop-held --include-dnd` + complete 4-way overlap/expiry tests (`m4_dnd_*`).
- [x] `M4-04`: Implement `request_obligations` table, `callyard owed`, and single sleep-aware reminder (suppressing approval-pending/unknown/expired/departed targets) + race/crash tests (`m4_owed_*`: A → B & C; race C's reply vs. reminder; crash between schedule & submit).
- [x] `M4-05`: Implement operator-gated `callyard-watch` Ratatui live panel with narrow-column `cmux 2` Dock layout, slow-reader sequence gap display, and guardrail-mode banner.
- [x] `M4-06`: Run unit/integration tests + live verification (Focus OFF / Focus ON allowed & denied, configurable alert sound, live click vs. offline click vs. reused-surface stale click, `pause` bypass, 4-way DND+pause overlap, single Type-2 reminder, `callyard watch` in `cmux 2` Dock & plain terminal) and record structured verdict `docs/evidence/M4/live-results.json`.
- [x] `M4-07`: Save redacted evidence, pass `./scripts/verify-milestone.sh m4`, update `docs/STATUS.md`, fill Review Packet, commit, tag `milestone/m4`, pause for review.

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

- **Review Command:** `git diff milestone/m3..milestone/m4`
- **Commit Range:** `milestone/m3..milestone/m4` (`b1da439..HEAD`)
- **Verification Evidence:**
  - [`docs/evidence/M4/verify-m4.log`](../evidence/M4/verify-m4.log) — full `./scripts/verify-milestone.sh m4` pass log (`0` warnings, `0` ignored tests across all crates including `18/18` `m4_dnd_owed`, `20/20` `m3_brb`, `10/10` `m2b_core`, `16/16` `m2a_failures`, `5/5` `callyard-notify`, `4/4` `callyard-watch`, `13/13` `callyard-cli`, `21/21` `callyard-protocol`, `4/4` `callyard-store`, `8/8` `callyard-daemon`; plus `8/8` stages of `scripts/test-verifier.sh` including M4 adversarial mutations).
  - [`docs/evidence/M4/live-results.json`](../evidence/M4/live-results.json) — all 4 live cases `"status": "pass"`, bound to triple provenance (`callyard=167d9d349b4a..`, signed `CallyardNotifier=5d55b3dabcfd..` via `CallyardNotifier.app.manifest.json` linking `raw=5d149fc40b9f..`, `probe=814f8bed48d4..`).
  - [`docs/evidence/M4/automated-phase.json`](../evidence/M4/automated-phase.json) — live automated phase covering Case 1 signing/entitlements/non-Sosumi configurable sound, Case 2 routing/controls/OOB urgent ACL/coalescing/mute/quiet-hours/live+offline+reused-surface click safety + LaunchServices `exec-focus-callback`, Case 3 4-way `(paused, dnd)` hold matrix + single delivered Type-2 owed reminder, and Case 4 narrow `44`-col `cmux 2` Dock + plain wide `callyard watch` + joined-peer denial + clean `ClaudeConfigGuard` audit.
  - [`docs/evidence/M4/focus-phase.json`](../evidence/M4/focus-phase.json) — live operator-confirmed 3-state macOS Focus verification on production `CallyardNotifier.app` (`dev.callyard.notifier`, `v0.2.0`): Focus OFF banner delivered, Focus ON (Allowed Apps) banner breakthrough, Focus ON (Denied) visual banner suppressed + opt-in paired `Glass.aiff` audio heard (`pairedFallbackStarted: true`, `pairedFallbackClean: true`).
  - [`docs/evidence/M4/live-alerts-watch-dnd-owed.md`](../evidence/M4/live-alerts-watch-dnd-owed.md) — full redacted live verification report with embedded JSON provenance and trace.
- **ADRs Created:** None (implemented `ADR-0001`, `ADR-0004`, and `ADR-0011`, plus `M3` Round 10 carry-overs `R10-#1`..`R10-#4`).
- **Deviations / Notes:**
  1. **Configurable alert sound default:** `alerts.urgent_sound` defaults to `"default"` (macOS system default sound), accepts any system sound name, custom audio file path, or `"none"`, and has zero hardcoded coupling to `Sosumi` across code, CLI flags, docs, or tests. Live probes verified non-default `Glass.aiff`.
  2. **Signed Swift bundle provenance manifest (`H8`):** Because `adapters/swift-notifier/scripts/bundle-app.sh` ad-hoc signs the copied binary inside `~/.local/share/callyard/CallyardNotifier.app` (outside `/tmp`, 0-byte entitlements), the raw `.build/release/CallyardNotifier` digest differs from the signed installed binary digest. `bundle-app.sh` writes `~/.local/share/callyard/CallyardNotifier.app.manifest.json` beside the bundle (keeping `codesign --verify --deep --strict` sealed), and `scripts/verify-milestone.sh m4` verifies both digests through the manifest.
  3. **Independent cross-vendor audit (5 rounds):** Audited across Rounds 1, 4, and 5 with Anthropic `claude-opus-5-6` (`xhigh` / `high`) and Rounds 2–3 with OpenAI `gpt-6.3-astra` (`xhigh`, until ChatGPT Plus usage cap mid-Round 3), reaching **`VERDICT: APPROVE`** on Round 5 with all blocking/medium findings resolved (including duration-aware `NSSound` paired-audio settle window, durable SQLite alert recovery & live pre-dispatch recheck, `surface_lock -> DispatchBarrier` `focus_validated` serialization, pure read-only `watch` snapshot & obsolete-event discard, `AttachmentStateUpdate` no-op event suppression, and strict phase-equality verifier gates). Non-blocking low notes for `M5`/`M6`: add a fault-injection unit test and growing backoff delay for permanent DB errors in the alert dispatcher; optionally track `last_hook_seen_at` separately if future liveness needs unchanged-state heartbeats.
- **Operator Sign-Off:** `APPROVED` (2026-12-24 — Jon signed off on `milestone/m4` and authorized the Post-`M4` Companion Sidebar + Menu Bar MVP (`M4.5a` / `M4.5b`) prior to `M5`)

---

> [!IMPORTANT]
> **Post-`M4` Midpoint Design Checkpoint (Before Starting `M5`):**
> Right after `milestone/m4` sign-off — once the core broker (`M2a`/`M2b`), terminal hosts (`M3`), and live `callyard watch` UDS event stream (`M4`) are working in Rust — **pause and formally re-evaluate before proceeding to `M5`:**
> - Review [`docs/BRAINSTORM_SIDEBAR_APP.md`](../BRAINSTORM_SIDEBAR_APP.md) (native `gpui` + `gpui-kit` magnetic companion sidebar, Vorssaint-plus agent window organizing, hierarchical group vs. nested-agent messaging, and kinetic telemetry visualization) and **any other new ideas or brainstorms** accumulated during `M2a`–`M4`.
> - Re-evaluate [`README.md`](../../README.md): once Callyard is working well end-to-end, redo `README.md` into a well-branded, enticing adoption-ready README (quickstart, architecture diagram, demos, supported harnesses/hosts).
> - Decide with the operator whether to formalize any new ADRs, refine the `watch` event schema / group routing / host window metadata before `M5`–`M6`, or fold a companion prototype in alongside `M5`.
