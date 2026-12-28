# Milestone M6 — Installer, Self-Check, `doctor`, Clean Uninstall, Upgrades, Retention & OTel

- **Status:** `PENDING_REVIEW`
- **Spec Step:** Build Order Step 6 (+ `ADR-0001` & `ADR-0004` prerequisites)
- **Predecessor Tag:** `milestone/m5.5`
- **Target Tag:** `milestone/m6`

## Scope IN
- **Manifest-Driven Installer & Clean Uninstall (`callyard install` / `callyard uninstall` — graduating `M2a` dev-installer & `M3` minimal `launchd`):**
  - Installs single `callyard` binary, creates short-form symlink **`cyrd` → `callyard`** (`ADR-0001`), installs optional `CallyardNotifier.app` (preserving symlinks & directory digest), writes macOS `launchd` LaunchAgent plist, and installs versioned hooks/plugins/extensions across **all 7 qualified harnesses** (`claude`, `codex`, `devin`, `agy`, `pi`, `omp`, `opencode`) with a `0600` content-hashed manifest (`install-manifest.json`), OOB-confirmed in `standard` guardrail mode (failing closed on non-connect RPC errors, binding `--force`/binary SHA-256/paths).
  - Preserves `0600` file permissions and dotfile symlinks via shared `atomic_write_string`; preserves user-edited tracked files & plists on BOTH reinstall and uninstall unless `--force` is explicitly set (backing up user edits first even on `--force`, and retaining a slim manifest of preserved entries on partial uninstall so a follow-up `--force` can finish cleanly).
  - `callyard uninstall` cleanly reverses Callyard-owned artifacts (removing `cyrd` symlink, always unloading `launchd` service, restoring backups of pre-existing standalone files, surgically stripping shared JSON hook entries without misclassifying clean configs as user-edited) while explicitly separating **user data preserved across uninstall** (`callyard.db`) from **explicit `callyard purge`**.
- **Automatic Non-Disruptive Self-Check & Live `callyard doctor`:**
  - Automatically runs off the 150 ms hook path on first session start after restart and harness version change (with daemon-side executable-cached version resolution when hooks report `"unknown"`, plus `agy` bridge registration): verifies binary, `cyrd` symlink, plist, manifest-tracked harness configs, runtime socket hygiene, live SQLite health (`PRAGMA quick_check` + live pragmas), and **actual weakest-active per-harness isolation labels** (`"unknown (no active session)"` when inactive) with **zero model turns** and **zero real-member mail**; distinguishes `ok` / `not_yet_tested` / `broken`; raises an operator alert when broken.
  - `callyard doctor` fails closed on non-connect RPC errors, opens SQLite strictly **read-only** when offline, displays active guardrail mode (`standard`/`relaxed`/`yolo`), telemetry posture, and per-harness actual isolation labels; `--live` executes a genuine isolated disposable on-disk end-to-end smoke test (register two disposable sessions → join `@doc-a`/`@doc-b` → mint Claude call ticket → Type-2 send → claim/attempting/accept → Codex hook-relay reply → verify obligation closed → teardown).
- **Upgrade Compatibility, Interrupted Migrations & Housekeeping (`Codex #9`):**
  - Zero-loss daemon upgrades verified against a **genuine V5 database** (`attachments` without `location_rev`, legacy `caller_principal = 'operator'` idempotency rows, plus `stored`, `claimed`, `attempting`, and `unknown` mail) with a real mid-migration fault abort proving atomic rollback to V5 followed by clean V5→V6 upgrade and crash recovery (`claimed → stored`, `attempting → unknown`, zero auto-replay), plus compatibility verified against an **actual compiled `N-1` (`milestone/m5.5`) binary** executing live reads and writes against the `M6` daemon.
  - Automatic 30-day offline → `gone` transition (excluded from `@all`, never auto-deleted; returning `gone` member never displaces reassigned name).
  - Configurable retention sweep (`meta.retention_days`, default 30 days) verified across all 4 data classes (**message bodies, event payloads, resume notes & completed `brb` reasons, and logs** — truncating live `launchd-stdout.log`/`launchd-stderr.log` in place while unlinking old rotated logs) while preserving `short_id_registry` tombstones and persistent monotonic `max_epoch` watermarks, plus operator-gated transactional/idempotent `callyard purge` (`--older-than-days <N>` or `--all`, `PRAGMA secure_delete = ON` + `wal_checkpoint(TRUNCATE)`, preserving undelivered mail, open requests, and active `brb` notes).
- **Optional Cloud Telemetry (`callyard-telemetry`, `Codex #9`):**
  - Separate outbound-only OpenTelemetry OTLP/HTTP JSON exporter, **off by default** (enabling/editing requires outside operator terminal + transactional OOB confirmation in `standard` mode; all 4 content opt-ins disclosed and review-only enforced whenever any is enabled; strictly denied to agents even in `yolo`).
  - Explicitly distinguishes **zero listening network sockets in v1** from **opt-in outbound OTLP traffic** (`ADR-0004`), verified live with `lsof -Pan -p <daemon_pid> -iTCP -sTCP:LISTEN` showing zero LISTEN sockets while outbound OTLP actively exports real daemon activity spans (`callyard.telemetry.configured`, `callyard.member.describe`, `callyard.message.send`, `callyard.rpc.error`).
  - Enforces a strict **field allowlist** + defense-in-depth `O(n)` redactor stripping API keys (`sk-`, `sk_live_`, `ghp_`, `AIza`, `xox*`, `AKIA`, `ASIA`, `eyJ`), hyphenated/escaped JSON/quoted secrets (`aws_secret_access_key`, `x-api-key`, quoted passwords with spaces), `scheme://user:pass@host`, `Bearer`/`Basic`, private keys, and personal home paths, with immediate `stop()` cancellation on disable and hardened `/usr/bin/curl -q --globoff --proto =https` for HTTPS endpoints.

## Scope OUT (Deferred)
- Linux (`systemd`), LAN bridge, Windows, A2A Internet bridge (`M7a..d`)
- Post-`M6` open-source launch branding/website polish (tracked in `docs/STATUS.md`)

## Task Checklist
- [x] `M6-01`: Graduate `M2a` dev-installer and `M3` `launchd` helper into manifest-driven `callyard install` / `uninstall` (all 7 harnesses, 8 Claude hook events, `cyrd` symlink, `0600`/dotfile symlink preservation, user-edited hook preservation on reinstall & uninstall, slim manifest for `--force` finish, clear separation of retained user DB vs. `purge`).
- [x] `M6-02`: Implement automatic non-disruptive self-check engine (background executable-cached version resolution, manifest verification, live SQLite health, actual weakest-active isolation labels, `ok`/`not_yet_tested`/`broken`, alert on failure) and full live `callyard doctor` (read-only offline fallback, fail-closed RPC errors, genuine disposable on-disk E2E `--live` smoke).
- [x] `M6-03`: Test genuine V5 interrupted schema migration (`stored`, `claimed`, `attempting`, `unknown` mail + real mid-migration abort rollback) + actual `N-1` (`milestone/m5.5`) live read/write compatibility + 30-day `gone` sweeper + 4-class retention sweep (bodies/events/resume notes/logs, keeping tombstones & monotonic epochs) + transactional/idempotent operator-gated `callyard purge` (`H5`-safe, `secure_delete` + `wal_checkpoint(TRUNCATE)`).
- [x] `M6-04`: Implement `callyard-telemetry` optional outbound-only OTLP/HTTP exporter with real broker activity spans, strict field allowlist, extended secret redaction, URL normalization, IPv6/multi-addr HTTP, `-q --globoff` HTTPS curl, and `stop()` cancellation.
- [x] `M6-05`: Run full isolated live lifecycle qualification (`probes/m6/live-packaging-doctor-otel.py`): clean 7-harness install → `cyrd --doc` → `callyard doctor --live` → background Codex `0.180.0` version resolution + actual `danger-full-access` isolation label + simulated bump broken self-check alert → true V5 interrupted migration & actual `milestone/m5.5` N-1 live read/write test → 5 real OTLP spans with synthetic secrets stripped + raw `lsof -i` confirming zero listening TCP sockets → `H5`-safe purge → OOB-confirmed `callyard uninstall` preserving user-edited hook & retained user DB with zero stray artifacts and zero leaked processes; record redacted `docs/evidence/M6/live-results.json` & `docs/evidence/M6/live-m6-lifecycle.md`.
- [x] `M6-06`: Harden `validate_m6_live_results_json` & `check_m6` in `scripts/verify-milestone.sh` + `[M6]` adversarial mutations in `scripts/test-verifier.sh`, complete independent cross-vendor Opus audit & fix all 9 High / 17 Medium / 11 Low findings, pass cumulative `./scripts/verify-milestone.sh m6` (`docs/evidence/M6/verify-m6.log`) and `/bin/bash ./scripts/test-verifier.sh`, update `docs/STATUS.md` & `README.md`, commit cleanly, tag `milestone/m6`, push, and pause for review.

## Hard Exit Gate
```sh
./scripts/verify-milestone.sh m6
```
Verified passing (cumulative `m0` → `m6`):
1. All `m0`..`m5.5` checks green (including `callyard-companion`, `agy` plugin validation, TS `tsc` + zero-skip `bun test`, and full Rust workspace clippy + tests, 0 ignored).
2. Executed M6 tests pass (0 ignored): `callyard-telemetry::m6_telemetry_redact_*` (3/3), `callyard-cli::m6_install_*` (2/2), `callyard-cli::m6_uninstall_*` (1/1), `callyard-cli::m6_doctor_*` (2/2), `callyard-daemon::m6_migration_*` (1/1), `callyard-daemon::m6_retention_*` (1/1).
3. Valid 6-way provenance-bound `docs/evidence/M6/live-results.json` + redacted `docs/evidence/M6/live-m6-lifecycle.md` (`m6-1798456543-7577`, `20/20` observations `True`) confirming zero listening sockets (`lsof -i`), true V5 interrupted migration, actual `milestone/m5.5` N-1 compatibility, real OTLP secret stripping, and clean uninstall.

## Review Packet

- **Review Command:** `git diff milestone/m5.5..milestone/m6`
- **Commit Range:** `milestone/m5.5`..`milestone/m6`
- **Verification Evidence:**
  - Live lifecycle verdict JSON: [`docs/evidence/M6/live-results.json`](../evidence/M6/live-results.json) (run `m6-1798456543-7577`, `2/2` cases `PASS`, `20/20` observations `True`)
  - Live lifecycle redacted report (incl. raw `lsof` output): [`docs/evidence/M6/live-m6-lifecycle.md`](../evidence/M6/live-m6-lifecycle.md)
  - Cumulative gate verification log (`m0`..`m6`): [`docs/evidence/M6/verify-m6.log`](../evidence/M6/verify-m6.log)
  - Reproducible live qualification probe: [`probes/m6/live-packaging-doctor-otel.py`](../../probes/m6/live-packaging-doctor-otel.py)
  - Hardened verifier & regression suite: [`scripts/verify-milestone.sh`](../../scripts/verify-milestone.sh) (`validate_m6_live_results_json`, `check_m6`) & [`scripts/test-verifier.sh`](../../scripts/test-verifier.sh) (`[M6]` mutation suite)
- **Cross-Vendor Review:** Independent read-only audit completed by Claude Opus (`claude -p --model opus --permission-mode plan`) covering all M6 crates, CLI commands, live probe, and verifier. All 9 High (`H1`–`H9`), 17 Medium (`M1`–`M17`), and 11 Low (`L1`–`L11`) findings were fixed, rebuilt, and re-verified via both the live probe and cumulative `verify-milestone.sh m6`.
- **ADRs Created:** None (all M6 behavior implements locked `ADR-0001` & `ADR-0004` contracts).
- **Deviations / Notes:**
  - Predecessor tag updated from `milestone/m5` to `milestone/m5.5` following insertion of Devin CLI qualification (`M5.5`, `ADR-0013`).
  - `callyard purge` requires explicit `--older-than-days <N>` or `--all` (never silently defaults to purging all history), and strictly preserves undelivered/in-flight mail, open requests, active `brb` notes, and `short_id_registry` tombstones.
  - `callyard install` defaults Codex skill installation to user-level `<codex_home>/skills/callyard/SKILL.md` (optional `--workspace` override) so running `callyard install` inside a repository never dirties its working tree.
- **Operator Sign-Off:** `PENDING`
