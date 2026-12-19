# Milestone M1b — Remaining Empirical Probes & `pi`/`omp`/`opencode` Smoke Tests

- **Status:** `NOT_STARTED`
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
- Prove **one visible message lands in an open, idle session** in each of `pi 1.10.0`, `omp 19.8.1`, and `opencode 2.6.3`, recording version, permission mode, acknowledgement meaning, visible attribution, idle wake, and verified fallback if blocked.

## Scope OUT (Deferred)
- Production Rust daemon, store, CLI, and dev installer (`M2a`/`M2b`)
- Full `agy`/`pi`/`omp`/`opencode` production plugins/extensions (`M5`)

## Task Checklist
- [ ] `M1b-01`: Run 6-harness root vs. subagent, hook correlation, unjoined overhead, and post-compaction guidance-before-mail probes → `docs/evidence/M1b/01-subagents-hooks-guidance.{md,result.json}` & `ACCEPTED` `ADR-0009`.
- [ ] `M1b-02`: Run 6-harness `/clear` lineage probes (including Claude `SessionEnd`+`SessionStart` process pairing) → `docs/evidence/M1b/02-clear-lineage.{md,result.json}` & `ACCEPTED` `ADR-0010`.
- [ ] `M1b-03`: Run Swift macOS Focus/`timeSensitive`/`Sosumi` probe separating signing/entitlement/permission/Focus/audio → `docs/evidence/M1b/03-focus-alerts.{md,result.json}` & `ACCEPTED` `ADR-0011`.
- [ ] `M1b-04`: Run idle-session visible delivery smoke probes for `pi`, `omp`, and `opencode` → `docs/evidence/M1b/04-ts-harness-smoke.{md,result.json}`.
- [ ] `M1b-05`: Redact evidence (zero raw `/Users/<user>/` paths), update `docs/RESEARCH_NOTES.md`, `docs/adr/README.md`, and `docs/STATUS.md`, pass `./scripts/verify-milestone.sh m1b`, commit, tag `milestone/m1b`, and pause for review.

## Hard Exit Gate
```sh
./scripts/verify-milestone.sh m1b
```
Must pass `m1a` + executable scripts in `probes/m1b/` + `ACCEPTED` `ADR-0009`..`ADR-0011` + complete required case coverage across all 6 harnesses + Focus + 3 TS smoke harnesses in `docs/evidence/M1b/*.result.json` (zero `fail`/`blocked`, zero orphan verdict files, valid `M1b`-scoped evidence).

## Review Packet
*(Populated upon completion before tagging `milestone/m1b`.)*

- **Review Command:** `git diff milestone/m1a..milestone/m1b`
- **Commit Range:** *(pending)*
- **Verification Evidence:** *(pending)*
- **ADRs Created:** `ADR-0009`..`ADR-0011`
- **Apple Dev Membership Recommendation:** *(pending)*
- **Operator Sign-Off:** `PENDING`
