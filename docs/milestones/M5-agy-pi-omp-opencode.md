# Milestone M5 — Remaining Harness Adapters: `agy`, `pi`, `omp`, and `OpenCode`

- **Status:** `NOT_STARTED`
- **Spec Step:** Build Order Step 5
- **Predecessor Tag:** `milestone/m4`
- **Target Tag:** `milestone/m5`

## Scope IN
Extend `callyard-harnesses` and build thin harness-native plugins/extensions for the remaining four harnesses (guided by `M1` ADRs `0005`–`0008`):
- **`adapters/agy-plugin/` (`agy 1.6.x`):**
  - `hooks.json` (`SessionStart`, `PreInvocation`, `PreToolUse`, `PostToolUse`, `Stop`).
  - `skills/callyard/SKILL.md` exposing `/callyard`, paired with deterministic zero-token `PreInvocation` `terminate` interception when arguments are provided (letting the skill run only when name/description are omitted for suggestion).
  - `sidecars/callyard-bridge/sidecar.json` pushing live mail via `agentapi send-message` (never `--as-user`) and/or `agy server` per `ADR-0005`; honest `PreInvocation` `injectSteps` fallback clearly marked as from Callyard + sender if live push cannot deliver safely, keeping mail in inbox otherwise.
  - Subagent rejection (`conversationId == rootConversationId`), `toolCall.id` (`ANTIGRAVITY_SOURCE_METADATA`) tracking correlation, `PreInvocation` guidance restoration (since `agy` has no `PostCompact`), and no `/clear` reclaim offer.
- **`adapters/pi-extension/` (`pi 1.10.x`):**
  - Thin TypeScript extension subscribing to daemon UDS, injecting visible messages, verifying interactive root session (`ctx.mode === "tui"` + root ownership), exposing `/clear` predecessor via `previousSessionFile` (`ADR-0008`), hook tracking, and guidance restoration.
- **`adapters/omp-extension/` (`omp 19.8.x`):**
  - Thin TypeScript extension subscribing to daemon UDS, delivering visible agent-attributed messages, excluding worker/subagent views, `/clear` lineage per `ADR-0008`, hook tracking, and guidance restoration.
- **`adapters/opencode-plugin/` (`opencode 2.6.x`):**
  - Thin TypeScript plugin subscribing to daemon UDS, delivering visible queued messages via current OpenCode server/session API, excluding child sessions with `parentID`, distinguishing forks, `/clear` lineage per `ADR-0008`, and hook tracking.

## Scope OUT (Deferred)
- Unified installer/uninstaller, `launchd` plist, automatic self-check, `doctor`, OTel (`M6`)
- Linux, Windows, LAN & A2A bridges (`M7`)

## Task Checklist
- [ ] `M5-01`: Implement `agy` adapter in `callyard-harnesses` + `adapters/agy-plugin/` (hooks, skill, sidecar, fallback, `toolCall.id` correlation).
- [ ] `M5-02`: Implement `pi` adapter + `adapters/pi-extension/` (including `previousSessionFile` `/clear` reclaim).
- [ ] `M5-03`: Implement `omp` adapter + `adapters/omp-extension/`.
- [ ] `M5-04`: Implement `opencode` adapter + `adapters/opencode-plugin/`.
- [ ] `M5-05`: Add TypeScript type-check/unit tests for all three TS extensions and Rust hook-parsing tests for all 6 harnesses.
- [ ] `M5-06`: Run live cross-harness qualification matrix (`claude ↔ codex ↔ agy ↔ pi ↔ omp ↔ opencode`): fresh/idle/busy/resumed delivery, subagent rejection, operator gating, hook correlation, guidance restoration, `/clear` behavior, and daemon-down fast fail-open.
- [ ] `M5-07`: Save evidence to `docs/evidence/M5/`, pass `./scripts/verify-milestone.sh m5`, update `docs/STATUS.md`, fill Review Packet, commit, tag `milestone/m5`, pause for review.

## Hard Exit Gate
```sh
./scripts/verify-milestone.sh m5
```
Must pass:
1. Rust workspace checks + Swift checks + TS typecheck/tests across all 3 TypeScript adapters.
2. Live 6-harness matrix evidence in `docs/evidence/M5/` with exact versions and verified zero-token unjoined overhead.

## Review Packet
*(Populated upon completion before tagging `milestone/m5`.)*

- **Review Command:** `git diff milestone/m4..milestone/m5`
- **Commit Range:** *(pending)*
- **Verification Evidence:** *(pending)*
- **ADRs Created:** *(pending)*
- **Deviations / Notes:** *(pending)*
- **Operator Sign-Off:** `PENDING`
