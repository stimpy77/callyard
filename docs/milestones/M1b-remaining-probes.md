# Milestone M1b — Remaining Empirical Probes & `pi`/`omp`/`opencode` Smoke Tests

- **Status:** `APPROVED`
- **Spec Step:** Build Order Step 1b (split from M1 per `ADR-0002` & `ADR-0004`)
- **Predecessor Tag:** `milestone/m1a`
- **Target Tag:** `milestone/m1b`

## Purpose & Contract
Complete the remaining empirical probes across all 6 installed harnesses (`claude`, `codex`, `agy`, `pi`, `omp`, `opencode`) and macOS Focus notifications so zero critical assumptions remain entering `M2a`.

- Follows the exact same disposable-profile safety rules, executable rerunnable scripts (`probes/m1b/`), path redaction, and strict `.result.json` coverage contract established in `M1a` (zero orphan `.result.json` files; `evidence_file` must resolve under `docs/evidence/M1b/`).

## Scope IN (4 Probe Groups)

### 1. Subagent Discrimination, Hook Correlation & Post-Compaction Guidance (`M1b-01` → `ADR-0009`)
- **Required matrix (`01-subagents-hooks-guidance.result.json`):** Cover all 6 harnesses (`claude`, `codex`, `agy`, `pi`, `omp`, `opencode`).
- Launch one disposable top-level root and one native subagent in each harness; verify positive root identification and reliable subagent rejection.
- Verify hook payloads for sends, replies, and incoming mail (including `toolCall.id` / `ANTIGRAVITY_SOURCE_METADATA` in `agy`), and test narrow `callyard` tool-hook matching where supported.
- Measure unjoined static slash-command cost separately from model turns and prompt-prefix changes.
- **Post-compaction guidance ordering (`SPEC.md` L55 & `Codex #5`):** Assert that restored standing guidance is available **with or before** the first post-compaction message reaches the model (NOT after!) — including an idle queued delivery and a service restart (especially in `agy`, which lacks `PostCompact`).

### 2. `/clear` Predecessor Lineage & Attachment-Based Liveness (`M1b-02` → `ADR-0010`)
- **Required matrix (`02-clear-lineage.result.json`):** Cover all 6 harnesses (`claude`, `codex`, `agy`, `pi`, `omp`, `opencode`).
  - **Claude Code (`Claude #8`):** Explicitly test pairing `SessionEnd` (reason=`clear`, ending session ID) with `SessionStart` in the same process, and confirm the old attachment detaches on `SessionEnd` so `--reclaim` judges live predecessor by **active attachment**, not PID.
  - **`pi` (`1.10.0`):** Confirm `previousSessionFile` distinguishes clear/switch vs. new/resume/fork.
  - **`codex`, `omp`, `opencode`:** Record exact predecessor visibility.
  - **`agy`:** Confirm no predecessor lineage (no reclaim offer).

### 3. macOS Focus, `timeSensitive` & `Sosumi` Audio Probe (`M1b-03` → `ADR-0011`)
- **Required matrix (`03-focus-alerts.result.json`):** Separate and record five independent observations (`Codex #9`):
  1. Code signing status (ad-hoc vs. Developer ID)
  2. Entitlements / `Info.plist` configuration
  3. macOS Notification permission state
  4. Focus mode behavior (Focus OFF, Focus ON with Time Sensitive allowed, Focus ON with Time Sensitive denied — denied Focus produces the expected limited result)
  5. Distinct `Sosumi` sound playback behavior (including paired audio fallback if Focus denies Time Sensitive)
- Compile a minimal ad-hoc signed Swift `UNUserNotificationCenter` probe designed for promotion into `M2b`'s minimal OOB-confirm/alert `CallyardNotifier.app`. Empirically determine whether a paid Apple Developer membership is required.

### 4. Early Live Delivery Smoke Probes for `pi`, `omp`, and `opencode` (`M1b-04`)
- **Required matrix (`04-ts-harness-smoke.result.json`):** Cover all three TypeScript-adapted harnesses (`pi`, `omp`, `opencode`).
- Prove **one visible message lands in an open, idle session** in each of `pi 1.10.0`, `omp 19.8.6` *(upgraded from `19.8.1` project-start baseline)*, and `opencode 2.6.3`, recording version, permission mode, acknowledgement meaning, visible attribution, idle wake, and verified fallback if blocked.

## Scope OUT (Deferred)
- Production Rust daemon, store, CLI, and dev installer (`M2a`/`M2b`)
- Full `agy`/`pi`/`omp`/`opencode` production plugins/extensions (`M5`)

## Task Checklist
- [x] `M1b-01`: Run 6-harness root vs. subagent, hook correlation, unjoined overhead, and post-compaction guidance-before-mail probes → `docs/evidence/M1b/01-subagents-hooks-guidance.{md,result.json}` & `ACCEPTED` `ADR-0009`.
- [x] `M1b-02`: Run 6-harness `/clear` lineage probes (including Claude `SessionEnd`+`SessionStart` process pairing) → `docs/evidence/M1b/02-clear-lineage.{md,result.json}` & `ACCEPTED` `ADR-0010`.
- [x] `M1b-03`: Run Swift macOS Focus/`timeSensitive`/`Sosumi` probe separating signing/entitlement/permission/Focus/audio → `docs/evidence/M1b/03-focus-alerts.{md,result.json}` & `ACCEPTED` `ADR-0011`.
- [x] `M1b-04`: Run idle-session visible delivery smoke probes for `pi`, `omp`, and `opencode` → `docs/evidence/M1b/04-ts-harness-smoke.{md,result.json}`.
- [x] `M1b-05`: Redact evidence (zero raw `/Users/<user>/` paths), update `docs/RESEARCH_NOTES.md`, `docs/adr/README.md`, and `docs/STATUS.md`, pass `./scripts/verify-milestone.sh m1b`, complete cross-vendor review, commit, tag `milestone/m1b`, and pause for review.

## Hard Exit Gate
```sh
./scripts/verify-milestone.sh m1b
```
Must pass `m1a` + executable scripts in `probes/m1b/` (`01-subagents-hooks-guidance.py`, `02-clear-lineage.py`, `03-focus-alerts.py`, `04-ts-harness-smoke.py`) + `ACCEPTED` `ADR-0009`..`ADR-0011` + complete required case coverage across all 6 harnesses + Focus (all 5 axes) + 3 TS smoke harnesses in `docs/evidence/M1b/*.result.json` (zero `fail`/`blocked`, zero orphan verdict files, valid `M1b`-scoped evidence).

## Review Packet

- **Review Command:** `git diff milestone/m1a..milestone/m1b`
- **Commit Range:** `milestone/m1a..milestone/m1b`
- **Cross-Vendor Review:** `VERDICT: APPROVE` — Independent cross-vendor audit across OpenAI `gpt-6.3-astra` (`xhigh`, Rounds 1–3), Anthropic `claude-opus-5-5` (`max`, Round 4), and Anthropic `claude-opus-5-6` (`xhigh`, Rounds 5–6; `high` targeted check, Round 7 → `VERDICT: APPROVE`; *tier disclosure: `claude-opus-5-6` is newly released and not yet tabulated in `~/dev/MODEL-COMPARISON.md`*).
- **Verification Evidence:**
  - `docs/evidence/M1b/01-subagents-hooks-guidance.{md,result.json}` (`probes/m1b/01-subagents-hooks-guidance.py`, 18/18 `pass`)
  - `docs/evidence/M1b/02-clear-lineage.{md,result.json}` (`probes/m1b/02-clear-lineage.py`, 6/6 `pass`)
  - `docs/evidence/M1b/03-focus-alerts.{md,result.json}` (`probes/m1b/03-focus-alerts.py`, 5 `pass` + 1 `known_limitation_signed_off`, run `m1b03-1797883760-88f265f9`)
  - `docs/evidence/M1b/04-ts-harness-smoke.{md,result.json}` (`probes/m1b/04-ts-harness-smoke.py`, 3/3 `pass`)
  - `probes/m1b/_common.py` + `probes/m1b/test_common.py` (18/18 fault-injection, isolation, auth & predicate unit tests)
  - `docs/evidence/M1b/verify-m1b.log` (`./scripts/verify-milestone.sh m1b` + `/bin/bash ./scripts/test-verifier.sh` — full raw-telemetry verdict recomputation + raw-part-to-summary invariant reconstruction + exact per-case mode/version bindings; `122/122` targeted + `695/695` observation/mode + `430/430` real-evidence gating/raw-part boolean inversions [`348` verdict-contradictory + `82` raw-part/summary invariants; `220/650` explicitly non-gating diagnostic trace/flag booleans (`218` `sanitized_event_trace` + `2` `claude_config_guard.external_edit_detected`) excluded] + `17/17` real-evidence N1/L5 targeted edits = `1,264/1,264` adversarial mutations rejected with `0` bypasses)
- **ADRs Created:**
  - `docs/adr/0009-subagents-hooks-and-compaction-guidance.md` (`ACCEPTED`)
  - `docs/adr/0010-clear-lineage-and-attachment-liveness.md` (`ACCEPTED`)
  - `docs/adr/0011-macos-focus-notifications-and-signing.md` (`ACCEPTED`)
- **Apple Dev Membership Recommendation:** **NOT REQUIRED (`$0/yr`, `ADR-0011`)** — Ad-hoc `.app` with restricted `com.apple.developer.usernotifications.time-sensitive` is killed (`SIGKILL -9`) with observed kernel AMFI/ASP `Unsatisfied Entitlements` logs; controlled same-bundle literal `/tmp` A/B confirms non-`/tmp` install requirement; plain ad-hoc `CallyardNotifier.app` outside `/tmp` works natively with user approval + live `NSSound` `didFinishPlaying` + Focus **Allowed Apps** breakthrough (`focus_allowed_is_muted=null`, strictly post-delivery operator-attested `operator_audible_confirmed_post_delivery=true` bound to `cy-m1b03-focus-allowed-1797884135` with UTC chronology capped at `Generated (UTC)` <= current UTC and distinct Focus request IDs across all three phases) for urgent-only alerts, plus live paired `NSSound` fallback during denied Focus (`cmux notify` handles normal alerts; optional untested `$99/yr` `.timeSensitive` upgrade path preserved in code).
- **Qualification Notes & Known Probe Cleanup Caveat (`R4-L5`, `R4-L8`, `R5-M1`):**
  - **`agy` `.db` cleanup caveat (`R5-M1`/`R6-M1`):** `safe_clean_agy_conversations()` in `probes/m1b/_common.py` matched `<cid>.pb` only, whereas `agy 1.6.1` stores conversations as `<cid>.db` in `~/.gemini/antigravity-cli/conversations/`. Consequently, `M1b` probe cleanup removed disposable `brain/<cid>/` directories cleanly (and left all pre-existing user conversations untouched), but did NOT invoke `agy delete` on `<cid>.db` files (`cleanup_rcs=[]` in the frozen telemetry). With explicit operator approval, `52` confirmed probe-owned `.db` files were deleted (`263` → `211` `.db` files, removing the final `M1b` evidence-run leftovers); `6` additional development/debug-run `.db` conversations (`07c78bfc`, `544e3de2`, `10d090df`, `1c4190ac`, `37c89088`, `77b6a665` from earlier `cy-diag*`/`cy-dbg*`/`cy1sub`/`cy-agy-cmp` dev runs — 4 without `brain/` dirs and 2 with `brain/` dirs) plus some earlier development-run `brain/` folders remain untouched and are recorded as known leftovers pending any further operator cleanup decision. Updating `safe_clean_agy_conversations()` for `<cid>.db` + adding a `.db` unit test in `probes/m1b/test_common.py` is recorded as a mandatory pre-run requirement in `docs/PROBE_PLAYBOOK.md` and `docs/milestones/M5-agy-pi-omp-opencode.md` before any future `agy` probe run (deferred from modifying `_common.py` now to avoid invalidating all 4 live `M1b` evidence sets including Focus; zero ADR design conclusions are affected).
  - `operator_audible_confirmation` (`--phase confirm-audible`) is operator-attested self-report bound to `run_id`, `request_id`, and UTC chronology; macOS's `Reducing interruption level` `usernoted` log line is bundle-bound (whereas `DNDClientEventBehavior`, `Delivering`, and `Not playing sound` are all `request_id`-bound).
  - `m1b-03-macos-focus-denied` uses the closed manifest schema status `known_limitation_signed_off` (matching `M1a` conventions) subject to final operator milestone sign-off below (`Operator Sign-Off: PENDING`).
  - `claude`, `codex`, and `agy` versions are cross-bound by `major.minor` against `milestone/m1a` (as well as exact equality across `M1b` groups and `ADR-0009`/`0010`); `pi`, `omp`, and `opencode` establish their initial qualified version baseline in `M1b`.
- **Operator Sign-Off:** `APPROVED` (`2026-12-21`)
