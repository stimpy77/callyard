# Milestone M6 — Installer, Self-Check, `doctor`, Clean Uninstall, Upgrades & OTel

- **Status:** `NOT_STARTED`
- **Spec Step:** Build Order Step 6 (+ `ADR-0001` prerequisites)
- **Predecessor Tag:** `milestone/m5`
- **Target Tag:** `milestone/m6`

## Scope IN
- **Installer & Clean Uninstall (`callyard install` / `callyard uninstall`):**
  - Installs single `callyard` binary, creates short-form symlink **`cyrd` → `callyard`** (`ADR-0001`), installs `CallyardNotifier.app`, writes macOS `launchd` LaunchAgent plist, and installs versioned hooks/plugins/extensions for detected harnesses with a content-hashed installation manifest.
  - `callyard uninstall` cleanly reverses every change recorded in the manifest (removes `cyrd` symlink, unloads & removes `launchd` plist, removes Callyard hook entries/extensions without disturbing unrelated user hooks).
- **Automatic Non-Disruptive Self-Check & Live `callyard doctor`:**
  - Automatically runs on harness version change and on first session start after restart: verifies binary, socket, permissions, hooks, plugins, and extensions locally with **zero model turns** and **zero messages to real members**; distinguishes `not_yet_tested` from `broken`; alerts operator if broken.
  - `callyard doctor` runs the full live end-to-end diagnostic suite (using disposable test sessions, never touching live user memberships).
- **Upgrade Compatibility & Housekeeping:**
  - Zero-loss daemon upgrades (preserves SQLite queue & state across schema migrations; wire protocol tolerates `N-1` hooks/extensions until updated).
  - Automatic 30-day offline → `gone` transition (excluded from `@all`, never auto-deleted).
  - Configurable history retention (`meta.retention_days`) + operator-gated `callyard purge`.
- **Optional Cloud Telemetry (`callyard-telemetry`):**
  - Separate OpenTelemetry OTLP exporter, **off by default**.
  - Strictly excludes message bodies, descriptions, and resume notes unless operator explicitly enables body export.

## Scope OUT (Deferred)
- Linux (`systemd`), LAN bridge, Windows, A2A Internet bridge (`M7`)
- Post-v1 future additions from `docs/SPEC.md` L111 (groups `@reviewers`, file attachments by reference, multiple Claude profiles)

## Task Checklist
- [ ] `M6-01`: Implement manifest-driven `callyard install` (including `cyrd` symlink, `launchd` plist, `CallyardNotifier.app`, and harness hooks/extensions) and reversible `callyard uninstall`.
- [ ] `M6-02`: Implement automatic non-disruptive self-check engine (harness version watcher + first-start check, `not_yet_tested` vs `broken`, alert on failure) and full live `callyard doctor`.
- [ ] `M6-03`: Implement `N-1` protocol/hook compatibility tests, zero-loss upgrade migration tests, 30-day `gone` sweeper, history retention, and operator-gated `callyard purge`.
- [ ] `M6-04`: Implement `callyard-telemetry` optional OpenTelemetry exporter (off by default; redaction verified by unit tests).
- [ ] `M6-05`: Run full lifecycle verification: clean install → `cyrd --doc` → `callyard doctor` → simulated harness bump self-check → upgrade preserving queued mail → OTel redaction audit → `callyard uninstall` leaving zero stray artifacts.
- [ ] `M6-06`: Save evidence to `docs/evidence/M6/`, pass `./scripts/verify-milestone.sh m6`, update `docs/STATUS.md`, fill Review Packet, commit, tag `milestone/m6`, pause for review.

## Hard Exit Gate
```sh
./scripts/verify-milestone.sh m6
```
Must pass:
1. All Rust, Swift, and TypeScript checks/tests green (including `--features telemetry`).
2. Clean install → `doctor` → uninstall audit leaves zero leftover hooks, plists, or `cyrd` symlink.
3. Simulated `N-1` client/hook test and OTel body-redaction test pass.
4. Verification evidence confirms zero open network ports across v1 (`lsof -i`).

## Review Packet
*(Populated upon completion before tagging `milestone/m6`.)*

- **Review Command:** `git diff milestone/m5..milestone/m6`
- **Commit Range:** *(pending)*
- **Verification Evidence:** *(pending)*
- **ADRs Created:** *(pending)*
- **Deviations / Notes:** *(pending)*
- **Operator Sign-Off:** `PENDING`
