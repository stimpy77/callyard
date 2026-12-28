# Milestone M5 — Remaining Harness Adapters: `agy`, `pi`, `omp`, and `OpenCode`

- **Status:** `PENDING_REVIEW`
- **Spec Step:** Build Order Step 5 (updated per `ADR-0004`, `Codex #3/#9`, `Claude #10`)
- **Predecessor Tag:** `milestone/m4.5b`
- **Target Tag:** `milestone/m5`

> [!NOTE]
> **Pre-`M5` Prerequisites (Completed):**
> 1. **Post-`M4` Companion Track (`M4.5a` & `M4.5b`):** Completed & approved (`milestone/m4.5a`, `milestone/m4.5b`) per [`ADR-0012`](../adr/0012-companion-sidebar-menubar-and-groups.md).
> 2. **`agy` `.db` Cleanup Pre-Run Fix (`M1b` Round 5):** Implemented in [`probes/m5/_common.py`](../../probes/m5/_common.py) + [`probes/m5/test_common.py`](../../probes/m5/test_common.py) (`10/10` unit tests) rather than mutating frozen historical `probes/m1b/_common.py`, preserving `probes/m1b/` immutability against `milestone/m4.5b` (see Deviations below).

## Scope IN
Extend `callyard-harnesses` and build thin harness-native plugins/extensions for the remaining four harnesses (guided by `M1a`/`M1b` ADRs `0005`–`0010` and reusing the exact `M1` capability/qualification table):
- **`adapters/agy-plugin/` (`agy 1.6.x`):**
  - `hooks.json` (`SessionStart`, `PreInvocation`, `PreToolUse`, `PostToolUse`, `Stop`), enforcing the strict 150 ms total hook round-trip budget.
  - `skills/callyard/SKILL.md` exposing `/callyard`, paired with deterministic zero-token `PreInvocation` `terminate` interception when arguments are provided (letting the skill run only when name/description are omitted for suggestion).
  - `sidecars/callyard-bridge/sidecar.json` pushing live mail via `agentapi send-message` (never `--as-user`) and/or `agy server` per `ADR-0006`; honest `PreInvocation` `injectSteps` fallback clearly marked as from Callyard + sender if live push cannot deliver safely (keeping live push failures visible even when fallback passes!).
  - Speaking-session binding (`ADR-0008`), subagent rejection (`conversationId == rootConversationId`), `toolCall.id` (`ANTIGRAVITY_SOURCE_METADATA`) correlation, `PreInvocation` guidance restoration (since `agy` has no `PostCompact`), and no `/clear` reclaim offer.
- **`adapters/pi-extension/` (`pi 1.10.x`):**
  - Thin TypeScript extension subscribing to daemon UDS (graduated from `M1b-04` smoke probe), injecting visible messages, verifying interactive root session (`ctx.mode === "tui"` + root ownership) and speaking-session binding, exposing `/clear` predecessor via `previousSessionFile` (`ADR-0010`), hook tracking, and guidance restoration.
- **`adapters/omp-extension/` (`omp 19.8.x`):**
  - Thin TypeScript extension subscribing to daemon UDS, delivering visible agent-attributed messages, excluding worker/subagent views, speaking-session binding, `/clear` lineage per `ADR-0010`, hook tracking, and guidance restoration.
- **`adapters/opencode-plugin/` (`opencode 2.6.x`):**
  - Thin TypeScript plugin subscribing to daemon UDS, delivering visible queued messages via current OpenCode server/session API, excluding child sessions with `parentID`, distinguishing forks, speaking-session binding, `/clear` lineage per `ADR-0010`, and hook tracking.
- **Full 6-Harness Live Qualification Matrix (`Claude #10` & `Codex #9`):**
  - Requalify version-sensitive behavior if any harness upgraded since `M1`; record the full capability table distinguishing `accepted`, `approval_pending`, `visible`, `next_turn`, and `inbox_only` paths (and measure unjoined static slash-command cost separately from model turns & prompt-prefix changes).
  - For **all four added harnesses** (`agy`, `pi`, `omp`, `opencode`), execute at least one live pass covering:
    1. Cross-harness delivery (fresh, idle, busy, resumed) & visible fallback if live push fails
    2. `brb` planned restart with resume-note handback & stale type-5 notice check
    3. Restart recovery (service-only restart + session resume)
    4. `pause` / `resume`
    5. Alerts with verified click-to-focus (and offline resume fallback)
    6. Two-window single-receiver fence
    7. Subagent rejection, speaking-session ACL isolation, operator gating, hook correlation, guidance restoration, and `/clear` behavior

## Scope OUT (Deferred)
- Unified manifest-driven `install`/`uninstall`, automatic self-check, `doctor`, `N-1` upgrades, `purge`, OTel (`M6`)
- Linux, Windows, LAN & A2A bridges (`M7a..d`)

## Task Checklist
- [x] `M5-01`: Implement `agy` adapter in `callyard-harnesses` + `adapters/agy-plugin/` (hooks, skill, sidecar, visible fallback, `toolCall.id` correlation, 150 ms hook budget, RAM-only `AgyCredentialVault` with zero `csrf_token`/`ls_address` in SQLite).
- [x] `M5-02`: Implement `pi` adapter + `adapters/pi-extension/` (including `previousSessionFile` `/clear` reclaim, resumable tail compaction scanner, transcript-bound local guidance ledger, and `tsc --noEmit` + `16/16` Bun tests).
- [x] `M5-03`: Implement `omp` adapter + `adapters/omp-extension/` (including in-process task subagent rejection, `/new` reclaim, resumable tail compaction scanner, and `tsc --noEmit` + `17/17` Bun tests).
- [x] `M5-04`: Implement `opencode` adapter + `adapters/opencode-plugin/` (including `parentID` subagent exclusion, fork exclusion, deterministic synthetic IDs, authenticated third-party server hygiene, and `tsc --noEmit` + `14/14` Bun tests).
- [x] `M5-05`: Add TypeScript type-check (`tsc --noEmit`) and `bun test` suites for all three TS extensions + compiled Rust `.rs` adapter & hook-parsing integration tests (`crates/callyard-daemon/tests/m5_harnesses.rs`, `12/12` passing, covering positive & negative permission cases per mode) + `probes/m5/test_common.py` (`10/10` passing).
- [x] `M5-06`: Run the full 6-harness live qualification matrix (`claude 2.1.358`, `codex 0.180.0`, `agy 1.6.4`, `pi 1.12.0`, `omp 19.8.14`, `opencode v2.6.7`) in a single end-to-end run (`m5-1798437584-f0d54b`, `5/5 PASS`) covering delivery, `brb` + resume notes, restart recovery, `pause`/`resume`, alerts/click-to-focus, two-window fence, ACLs, subagent rejection, hook correlation, post-compaction guidance restoration, `/clear`, and daemon-down/stalled `<= 150 ms` fail-open, and record structured verdict [`docs/evidence/M5/live-results.json`](../evidence/M5/live-results.json).
- [x] `M5-07`: Save redacted evidence + canonical capability table ([`docs/evidence/M5/live-6-harness-matrix.md`](../evidence/M5/live-6-harness-matrix.md)), pass `./scripts/verify-milestone.sh m5` ([`docs/evidence/M5/verify-m5.log`](../evidence/M5/verify-m5.log)) and `/bin/bash ./scripts/test-verifier.sh` (`55/55` M5 mutation fixtures rejected), update `docs/STATUS.md`, fill Review Packet, commit, tag `milestone/m5`, and pause for operator sign-off.

## Hard Exit Gate
```sh
./scripts/verify-milestone.sh m5
```
Must pass:
1. All `m4` checks + Rust, Swift, TypeScript `tsc --noEmit`, and `bun test` checks across all 3 TS adapters (0 ignored tests).
2. Compiled `.rs` `agy`, `pi`, `omp`, and `opencode` modules exist in `crates/callyard-harnesses/src/` and are exercised by tests; plugin/extension assets exist under `adapters/`.
3. Valid structured `docs/evidence/M5/live-results.json` with redacted 6-harness matrix evidence under `docs/evidence/M5/`.

## Review Packet

- **Review Command:** `git diff milestone/m4.5b..milestone/m5`
- **Commit Range:** `milestone/m4.5b..milestone/m5`
- **Verification Evidence:**
  - Single-run 6-harness live matrix verdict (`5/5 PASS`, `run_id: m5-1798437584-f0d54b`, `2026-12-28T05:59:44Z`, `ProfileWatchdog: True`): [`docs/evidence/M5/live-results.json`](../evidence/M5/live-results.json) & canonical capability report [`docs/evidence/M5/live-6-harness-matrix.md`](../evidence/M5/live-6-harness-matrix.md).
  - Full fail-closed gate log (`cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` with `12/12` `m5_harnesses`, Swift build/tests, TS `tsc --noEmit` + `bun test` `pi: 16/16`, `omp: 17/17`, `opencode: 14/14`, `probes/m5/test_common.py` `10/10`, 14-way provenance SHA-256 verification, redaction check, `probes/m1b/` immutability): [`docs/evidence/M5/verify-m5.log`](../evidence/M5/verify-m5.log).
  - Verifier mutation suite (`/bin/bash ./scripts/test-verifier.sh`): ALL PASS (`55/55` M5 mutation fixtures rejected cleanly via `die()`).
  - **14-Way Provenance Digests (`m5-1798437584-f0d54b`):**
    - `callyard_bin_sha256`: `e6b91cea7d519359d1e0f4927a3f31d24ccd9f51bcf48b890a2e1d44c73f5444`
    - `rust_sources_sha256`: `73fa5e8ca368e667f36cf8212b15f55d937e44faea83e45dce7bd62d257ef3ae`
    - `probe_script_sha256`: `c5ee0e52e42fbb5fc9cd3cb9546e59e7732d017691a2e1d939b477a5b25d93a5`
    - `m5_common_sha256`: `01c9757ce53059c156220659c7a4358001cd766737a5303652c4dda0d2dc35de`
    - `pi_extension_index_sha256`: `f5918c1cd77b58de9c8178a9e07b9a4e4862eeac71b4916355b45ae3bbc4d76c`
    - `pi_extension_core_sha256`: `9842304e35631f19f60bb8d89e79471e7df4213a092e65d8d576f9145b92eda7`
    - `omp_extension_index_sha256`: `a1ecb1f960a766934e8e1642288ee75963cbe0af13fcd0c5f597162d1fec8f8b`
    - `omp_extension_core_sha256`: `7d65dc81cb319770571361a8371efaa7f297f394d56f29f51d66dce65621a6b9`
    - `opencode_plugin_index_sha256`: `7be8f64fe125f458aa2c465534ddbc2b4083a0476bff187204bae77e17f02038`
    - `opencode_plugin_core_sha256`: `cc503a8a13810882128133d11651480a521c801db01749633e80b15d3af08fee`
    - `agy_plugin_json_sha256`: `da4321b06f2a44b4da0da327ab110fa0b136d72365e2efd41088fcecfec6c9e4`
    - `agy_hooks_json_sha256`: `076b1d0c61d25a880a2aa255a5c4737a9327cb0f2440866b5162fe82f9e68d1a`
    - `agy_skill_md_sha256`: `5e4eea99dc13e33ccdddae8555449b40c5a71478ffa48222e7eca3c9b5e9df77`
    - `agy_sidecar_json_sha256`: `94e9bebea3258b944966be4b06177a15f8623334c7da9b6e2eceab5a5cad1cb3`
- **Dual-Vendor Independent Audit Summary (25 Rounds, `xhigh`):**
  - **Claude Opus 5.6 `xhigh`:** **`VERDICT: APPROVE`** (approved back-to-back in Rounds 24 & 25; zero High/Medium issues; security, provenance, redaction, and immutability verified).
  - **GPT-6.3 Astra `xhigh`:** **Zero High findings** at Round 25 (all 14 provenance digests, 5/5 live cases, canonical Markdown, redaction, immutability, and `tsc --noEmit` verified PASS; operator-approved 25-round audit ceiling).
  - **Post-Round 25 Polish (Applied Before Moving to `M5.5`, No Round 26 Audit per Operator Direction):** Resolved all three Astra Round 25 Mediums (`M-1` Pi/OMP same-inode shrink broker watermark pruning on `/hello` + `/guidance-check` + `/guidance-ack`, `M-2` OpenCode `sessObjHasCompletionMeta` rejecting bare `{ id }` records, `M-3` OpenCode candidate-marker deduplication across `{ data: undefined }` fallback & recovery) plus Opus Round 25 Lows (`L-1`, `L-2` regression tests, `L-5` `agy` sidecar partial-line preservation across 5s read timeout). Verified with `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace --locked` (`192/192` PASS), `tsc --noEmit` + `bun test` (`pi` 17/17, `omp` 18/18, `opencode` 15/15), `probes/m5/test_common.py` (`10/10`), `/bin/bash ./scripts/test-verifier.sh` (ALL PASS), and live `pi`/`omp`/`opencode`/`agy`/`claude` passes (operator waived re-running live Codex requalification this round due to ChatGPT 5-hour quota until 03:29 AM; cumulative `M5` provenance refresh queued for `M5.5` gate once Codex quota resets).
- **ADRs Created / Amended:**
  - Amended [`ADR-0006`](../adr/0006-delivery-routes-and-ack-semantics.md) §3 with the empirical `agy 1.6.4` TUI qualification note (non-`--as-user` `agentapi send-message --title` wakes silently and renders the computed wake response `AGY_WAKE_421` without rendering `--title` as a visible TUI banner, while recording `SYSTEM_MESSAGE` in `transcript.jsonl`).
- **Deviations / Follow-Up Notes:**
  1. **Preserving `probes/m1b/` immutability:** The upgraded `safe_clean_agy_conversations()` `.db` cleanup guard and unit tests were implemented in [`probes/m5/_common.py`](../../probes/m5/_common.py) + [`probes/m5/test_common.py`](../../probes/m5/test_common.py) rather than editing frozen `probes/m1b/_common.py` (`git diff milestone/m4.5b -- probes/m1b/` is empty).
  2. **Round 25 follow-ups resolved post-tag:** All Astra R25 `M-1..M-3` and Opus R25 `L-1/L-2/L-5` items were resolved and unit-tested before starting `M5.5`. Remaining minor hygiene note (`Astra R21` temporary workspace credential comparison file cleanup in `probes/m5/live-6-harness-matrix.py`) can be folded into `M6` / next probe refresh.
- **Operator Sign-Off:** `APPROVED` (operator approved moving to `M5.5` after Round 25 fixes; skipped Codex re-run this round due to 5h quota)
