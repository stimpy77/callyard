# Milestone M5 — Remaining Harness Adapters: `agy`, `pi`, `omp`, and `OpenCode`

- **Status:** `NOT_STARTED`
- **Spec Step:** Build Order Step 5 (updated per `ADR-0004`, `Codex #3/#9`, `Claude #10`)
- **Predecessor Tag:** `milestone/m4`
- **Target Tag:** `milestone/m5`

> [!NOTE]
> **Pre-`M5` Prerequisites:**
> 1. **Post-`M4` Midpoint Design Checkpoint:** Before beginning `M5` implementation, confirm the **Post-`M4` Midpoint Design Checkpoint** (see [`docs/milestones/M4-alerts-and-watch.md`](M4-alerts-and-watch.md) & [`docs/BRAINSTORM_SIDEBAR_APP.md`](../BRAINSTORM_SIDEBAR_APP.md)) has been reviewed with the operator so any new brainstorms, `watch` stream additions, or companion-app ADRs are weighed in before locking `M5`–`M6`.
> 2. **`agy` `.db` Cleanup Pre-Run Fix (`M1b` Round 5):** Before running any `agy` probe or live `M5` qualification, update `safe_clean_agy_conversations()` in `probes/m1b/_common.py` to match & delete probe-owned `<cid>.db` files (not only `<cid>.pb`) and add a `.db` unit test in `probes/m1b/test_common.py` (per `docs/PROBE_PLAYBOOK.md`).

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
- [ ] `M5-01`: Implement `agy` adapter in `callyard-harnesses` + `adapters/agy-plugin/` (hooks, skill, sidecar, visible fallback, `toolCall.id` correlation, 150 ms hook budget).
- [ ] `M5-02`: Implement `pi` adapter + `adapters/pi-extension/` (including `previousSessionFile` `/clear` reclaim).
- [ ] `M5-03`: Implement `omp` adapter + `adapters/omp-extension/`.
- [ ] `M5-04`: Implement `opencode` adapter + `adapters/opencode-plugin/`.
- [ ] `M5-05`: Add TypeScript type-check (`tsc --noEmit`) and `bun test` suites for all three TS extensions + compiled Rust `.rs` adapter & hook-parsing integration tests for all 6 harnesses (including positive & negative permission cases per mode).
- [ ] `M5-06`: Run the full 6-harness live qualification matrix (`claude`, `codex`, `agy`, `pi`, `omp`, `opencode`) covering delivery, `brb` + resume notes, restart recovery, `pause`, alerts/click-to-focus, two-window fence, ACLs, subagent rejection, hook correlation, guidance restoration, `/clear`, and daemon-down 150 ms fail-open (using disposable profiles & backups), and record structured verdict `docs/evidence/M5/live-results.json`.
- [ ] `M5-07`: Save redacted evidence + capability table, pass `./scripts/verify-milestone.sh m5`, update `docs/STATUS.md`, fill Review Packet, commit, tag `milestone/m5`, pause for review.

## Hard Exit Gate
```sh
./scripts/verify-milestone.sh m5
```
Must pass:
1. All `m4` checks + Rust, Swift, TypeScript `tsc --noEmit`, and `bun test` checks across all 3 TS adapters (0 ignored tests).
2. Compiled `.rs` `agy`, `pi`, `omp`, and `opencode` modules exist in `crates/callyard-harnesses/src/` and are exercised by tests; plugin/extension assets exist under `adapters/`.
3. Valid structured `docs/evidence/M5/live-results.json` with redacted 6-harness matrix evidence under `docs/evidence/M5/`.

## Review Packet
*(Populated upon completion before tagging `milestone/m5`.)*

- **Review Command:** `git diff milestone/m4..milestone/m5`
- **Commit Range:** *(pending)*
- **Verification Evidence:** *(pending)*
- **ADRs Created:** *(pending)*
- **Deviations / Notes:** *(pending)*
- **Operator Sign-Off:** `PENDING`
