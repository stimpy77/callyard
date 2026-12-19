# Milestone M1b — Remaining Empirical Probes & `pi`/`omp`/`opencode` Smoke Tests

- **Status:** `NOT_STARTED`
- **Spec Step:** Build Order Step 1b (split from M1 per `ADR-0002` & `ADR-0004`)
- **Predecessor Tag:** `milestone/m1a`
- **Target Tag:** `milestone/m1b`

## Purpose & Contract
Complete the remaining empirical probes across all 6 installed harnesses (`claude`, `codex`, `agy`, `pi`, `omp`, `opencode`) and macOS Focus notifications so zero critical assumptions remain entering `M2a`.

- Follows the exact same disposable-profile safety rules, rerunnability requirement, and `.result.json` verdict contract established in `M1a`.
- `scripts/verify-milestone.sh m1b` parses `docs/evidence/M1b/*.result.json` and fails on any `"fail"` or unresolved `"blocked"` status.

## Scope IN (4 Probe Groups)

### 1. Subagent Discrimination, Hook Correlation & Post-Compaction Guidance (`M1b-01` → `ADR-0009`)
- Launch one disposable top-level root and one native subagent in each of the 6 harnesses (`claude`, `codex`, `agy`, `pi`, `omp`, `opencode`); verify positive root identification and reliable subagent rejection.
- Verify hook payloads for sends, replies, and incoming mail in each harness (including `toolCall.id` / `ANTIGRAVITY_SOURCE_METADATA` in `agy`), and test narrow `callyard` tool-hook matching where supported.
- Measure unjoined static slash-command cost separately from model turns and prompt-prefix changes.
- Verify standing-guidance restoration after compaction/reset (especially `agy`, which lacks `PostCompact`), proving the first post-compaction mail arrives **with or before** restored guidance.

### 2. `/clear` Predecessor Lineage & Attachment-Based Liveness (`M1b-02` → `ADR-0010`)
- Live-test `/clear` (or equivalent session reset) in `claude`, `codex`, `pi`, `omp`, `opencode`, and `agy`:
  - **Claude Code (`Claude #8`):** Explicitly test pairing `SessionEnd` (reason=`clear`, ending session ID) with `SessionStart` in the same process to verify whether Claude predecessor lineage IS recoverable after all — and confirm the old attachment must be detached on `SessionEnd` so `--reclaim` checks live **attachment**, not live PID!
  - **`pi` (`1.10.0`):** Confirm `previousSessionFile` distinguishes clear/switch vs. new/resume/fork.
  - **`codex`, `omp`, `opencode`:** Record exact predecessor visibility.
  - **`agy`:** Confirm no predecessor lineage (no reclaim offer).

### 3. macOS Focus, `timeSensitive` & `Sosumi` Audio Probe (`M1b-03` → `ADR-0011`)
- Compile a minimal ad-hoc signed Swift `UNUserNotificationCenter` probe (designed so `M2b` can promote it directly into the minimal OOB-confirm/alert `CallyardNotifier.app`).
- Separate and record five independent observations (`Codex #9`):
  1. Code signing status (ad-hoc vs. Developer ID)
  2. Entitlements / `Info.plist` configuration
  3. macOS Notification permission state
  4. Focus mode behavior (Focus OFF, Focus ON with Time Sensitive allowed, Focus ON with Time Sensitive denied)
  5. Distinct `Sosumi` sound playback behavior (including paired audio fallback if Focus denies Time Sensitive)
- Empirically determine whether a paid Apple Developer membership is actually required (never assume payment solves a failed ad-hoc trial without isolating signing from permission/Focus policy).

### 4. Early Live Delivery Smoke Probes for `pi`, `omp`, and `opencode` (`M1b-04` → `ADR-0006` addendum)
- Per `Claude #10`, don't wait until `M5` to discover delivery blockers in the three TypeScript-adapted harnesses: prove **one visible message lands in an open, idle session** in each of `pi 1.10.0`, `omp 19.8.1`, and `opencode 2.6.3`, recording the same qualification fields (version, permission mode, acknowledgement meaning, visible attribution, idle wake, and fallback if blocked).

## Scope OUT (Deferred)
- Production Rust daemon, store, CLI, and dev installer (`M2a`/`M2b`)
- Full `agy`/`pi`/`omp`/`opencode` production plugins/extensions (`M5`)

## Task Checklist
- [ ] `M1b-01`: Run 6-harness root vs. subagent, hook correlation, unjoined overhead, and post-compaction guidance probes → `docs/evidence/M1b/01-subagents-hooks-guidance.{md,result.json}` & `ADR-0009`.
- [ ] `M1b-02`: Run 6-harness `/clear` lineage probes (including Claude `SessionEnd`+`SessionStart` process pairing) → `docs/evidence/M1b/02-clear-lineage.{md,result.json}` & `ADR-0010`.
- [ ] `M1b-03`: Run Swift macOS Focus/`timeSensitive`/`Sosumi` probe separating signing/entitlement/permission/Focus/audio → `docs/evidence/M1b/03-focus-alerts.{md,result.json}` & `ADR-0011`.
- [ ] `M1b-04`: Run idle-session visible delivery smoke probes for `pi`, `omp`, and `opencode` → `docs/evidence/M1b/04-ts-harness-smoke.{md,result.json}`.
- [ ] `M1b-05`: Redact evidence, update `docs/RESEARCH_NOTES.md`, `docs/adr/README.md`, and `docs/STATUS.md`, pass `./scripts/verify-milestone.sh m1b`, commit, tag `milestone/m1b`, and pause for review.

## Hard Exit Gate
```sh
./scripts/verify-milestone.sh m1b
```
Must pass:
1. All `m1a` checks green.
2. Reproducible probe scripts exist under `probes/m1b/`.
3. Evidence markdown AND valid `.result.json` files exist for all 4 `M1b` probe groups with **zero** `"fail"` or unresolved `"blocked"` verdicts.
4. `ADR-0009` through `ADR-0011` exist and lock all remaining empirical decisions.

## Review Packet
*(Populated upon completion before tagging `milestone/m1b`.)*

- **Review Command:** `git diff milestone/m1a..milestone/m1b`
- **Commit Range:** *(pending)*
- **Verification Evidence:** *(pending)*
- **ADRs Created:** `ADR-0009`..`ADR-0011`
- **Apple Dev Membership Recommendation:** *(pending)*
- **Operator Sign-Off:** `PENDING`
