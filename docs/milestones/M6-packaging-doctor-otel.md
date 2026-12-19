# Milestone M6 — Installer, Self-Check, `doctor`, Clean Uninstall, Upgrades, Retention & OTel

- **Status:** `NOT_STARTED`
- **Spec Step:** Build Order Step 6 (+ `ADR-0001` & `ADR-0004` prerequisites)
- **Predecessor Tag:** `milestone/m5`
- **Target Tag:** `milestone/m6`

## Scope IN
- **Manifest-Driven Installer & Clean Uninstall (`callyard install` / `callyard uninstall` — graduating `M2a` dev-installer & `M3` minimal `launchd`):**
  - Installs single `callyard` binary, creates short-form symlink **`cyrd` → `callyard`** (`ADR-0001`), installs `CallyardNotifier.app`, writes macOS `launchd` LaunchAgent plist, and installs versioned hooks/plugins/extensions for detected harnesses with a content-hashed manifest (OOB-confirmed in `standard` guardrail mode).
  - `callyard uninstall` cleanly reverses Callyard-owned changes recorded in the manifest (removes `cyrd` symlink, unloads & removes `launchd` plist, removes Callyard hook entries/extensions) while **preserving user-edited hook files** (refusing blind overwrite/deletion when hashes diverge; clearly reporting preserved edits — `Codex #9`).
  - Explicitly documents and prints **which user data survives `uninstall`** (e.g., SQLite history DB) versus **explicit `callyard purge`**.
- **Automatic Non-Disruptive Self-Check & Live `callyard doctor`:**
  - Automatically runs on harness version change and first session start after restart: verifies binary, socket hygiene, permissions, hooks, plugins, extensions, and per-mode isolation status locally with **zero model turns** and **zero messages to real members**; distinguishes `not_yet_tested` from `broken`; alerts operator if broken.
  - `callyard doctor` runs the full live end-to-end diagnostic suite (using disposable test sessions, never touching live user memberships) and displays active guardrail mode (`standard`/`relaxed`/`yolo`) and per-harness isolation labels.
- **Upgrade Compatibility, Interrupted Migrations & Housekeeping (`Codex #9`):**
  - Zero-loss daemon upgrades tested against an **interrupted migration** containing `stored`, `claimed`, `attempting`, and `unknown` mail, plus compatibility verified against an **actual previous `N-1` client/hook binary**.
  - Automatic 30-day offline → `gone` transition (excluded from `@all`, never auto-deleted; returning `gone` member never displaces reassigned name).
  - Configurable retention sweep (`meta.retention_days`, default 30 days from `M2a`) verified across **message bodies, event payloads, resume notes, and logs** while preserving minimal `short_id_registry` tombstones so retired codes are never silently reused, plus operator-gated `callyard purge`.
- **Optional Cloud Telemetry (`callyard-telemetry`, `Codex #9`):**
  - Separate OpenTelemetry OTLP exporter, **off by default** (enabling/editing telemetry requires OOB confirmation in `standard` guardrail mode).
  - Explicitly distinguishes **zero listening network sockets in v1** from **opt-in outbound OTLP traffic** (`ADR-0004`).
  - Enforces a strict **field allowlist** (bodies, descriptions, resume notes, and free-text error strings excluded by default unless explicitly opted in; tested with synthetic secrets placed inside error fields to prove zero leakage!).

## Scope OUT (Deferred)
- Linux (`systemd`), LAN bridge, Windows, A2A Internet bridge (`M7a..d`)
- Post-v1 backlog from `docs/SPEC.md` L111 (groups `@reviewers`, file attachments by reference, multiple Claude config profiles)

## Task Checklist
- [ ] `M6-01`: Graduate `M2a` dev-installer and `M3` `launchd` helper into manifest-driven `callyard install` / `uninstall` (creating/removing `cyrd` symlink, preserving user-edited hooks, clearly separating data surviving uninstall vs. `purge`).
- [ ] `M6-02`: Implement automatic non-disruptive self-check engine (harness version watcher + first-start check, `not_yet_tested` vs. `broken`, alert on failure) and full live `callyard doctor`.
- [ ] `M6-03`: Test interrupted schema migration (`stored`, `claimed`, `attempting`, `unknown` mail) + actual `N-1` client/hook compatibility + 30-day `gone` sweeper + retention sweep across bodies/events/notes/logs (keeping tombstones) + operator-gated `callyard purge`.
- [ ] `M6-04`: Implement `callyard-telemetry` optional OTLP exporter with strict field allowlist + synthetic-secret-in-error-field redaction test.
- [ ] `M6-05`: Run full lifecycle verification: clean install → `cyrd --doc` → `callyard doctor` → simulated harness bump self-check → interrupted upgrade & `N-1` test → OTel allowlist/redaction audit → `lsof -i` confirming zero listening network sockets (even with outbound OTel enabled) → `callyard uninstall` preserving user-edited hooks and retained user DB while leaving zero stray Callyard artifacts, and record structured verdict `docs/evidence/M6/live-results.json`.
- [ ] `M6-06`: Save redacted evidence, pass `./scripts/verify-milestone.sh m6`, update `docs/STATUS.md`, fill Review Packet, commit, tag `milestone/m6`, pause for review.

## Hard Exit Gate
```sh
./scripts/verify-milestone.sh m6
```
Must pass:
1. All `m5` checks green (including telemetry tests, 0 ignored).
2. Independent executed tests pass for: `m6_telemetry_redact_*` (field allowlist & synthetic secrets in error fields), `m6_install_*`, `m6_uninstall_*` (preserving edited hooks & retained DB), `m6_doctor_*`, `m6_migration_*` (interrupted migration), and `m6_retention_*` (all 4 data classes + tombstones).
3. Valid structured `docs/evidence/M6/live-results.json` with redacted evidence under `docs/evidence/M6/` confirming zero listening sockets (`lsof -i`) and clean uninstall.

## Review Packet
*(Populated upon completion before tagging `milestone/m6`.)*

- **Review Command:** `git diff milestone/m5..milestone/m6`
- **Commit Range:** *(pending)*
- **Verification Evidence:** *(pending)*
- **ADRs Created:** *(pending)*
- **Deviations / Notes:** *(pending)*
- **Operator Sign-Off:** `PENDING`
