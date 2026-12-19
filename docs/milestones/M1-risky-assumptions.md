# Milestone M1 — Empirical Qualification of Risky Assumptions

- **Status:** `NOT_STARTED`
- **Spec Step:** Build Order Step 1
- **Predecessor Tag:** `milestone/m0`
- **Target Tag:** `milestone/m1`

## Scope IN
Build reproducible probe scripts under `probes/` and execute live tests against installed harnesses on `tardis.local` (`claude`, `codex`, `agy`, `pi`, `omp`, `opencode`, `cmux 2`, macOS Focus), capturing durable evidence under `docs/evidence/M1/` and locking ADRs (`ADR-0003`–`ADR-0008`) **before** broker/adapter implementation in `M2`:

1. **Sandbox IPC reachability (`M1-01` → `ADR-0003`):** Test per-user `0700` Unix domain socket reachability from inside `agy`, Codex Seatbelt, and Claude Code sandboxes (`/tmp/callyard-$UID/` vs `$TMPDIR`), plus peer credential extraction (`LOCAL_PEERCRED` + `LOCAL_PEERPID`).
2. **Native delivery mechanics (`M1-02` → `ADR-0004`):** Live-test Claude Code inbox socket, Codex queue / app-server `thread/queue/add`, and `agy` (`agentapi send-message` via plugin sidecar, `agy server` shared local server, and `PreInvocation` `injectSteps` fallback) across **fresh, idle, busy, and resumed** sessions.
3. **Idle restoration without human input (`M1-03` → `ADR-0004`):** Verify resumed idle sessions reconnect and receive mail with zero user input across both plain terminals (outside `cmux 2`) and service-only restarts.
4. **Operator-only authority enforcement (`M1-04` → `ADR-0005`):** Verify OS process-tree ancestor detection (`LOCAL_PEERPID` → `libproc`) across every harness shell (including unsandboxed/env-stripped shells), test human-input hook pass minting per harness, and document exactly which harnesses require out-of-band confirmation fallback (e.g., Codex).
5. **Positive root vs subagent discrimination (`M1-05` → `ADR-0006`):** Launch one top-level root and one native subagent in each harness (`claude`, `codex`, `agy`, `pi`, `omp`, `opencode`) and verify positive root identification and reliable subagent rejection.
6. **Hook tracking, correlation & guidance restoration (`M1-06` → `ADR-0006`):** Verify hook payloads for sends, replies, and incoming mail in each harness (including `toolCall.id` / `ANTIGRAVITY_SOURCE_METADATA` in `agy`), and verify how standing guidance is restored after compaction/reset (specifically `agy`, which has no `PostCompact`).
7. **`/clear` predecessor lineage (`M1-07` → `ADR-0007`):** Live-test `/clear` (or equivalent reset) in Claude Code, Codex, `pi`, `omp`, and OpenCode (confirming `agy` exposes no predecessor) to lock exactly which harnesses offer `--reclaim`.
8. **Urgent notifications through macOS Focus (`M1-08` → `ADR-0008`):** Compile a minimal ad-hoc signed Swift `UNUserNotificationCenter` probe requesting `timeSensitive` + `Sosumi` sound; test with macOS Focus ON (Time Sensitive allowed & denied) and OFF to determine empirically whether a paid Apple Developer signing identity is required.

## Scope OUT (Deferred)
- Production daemon, SQLite store, CLI commands (`M2`)
- Full host adapters & `brb` (`M3`)
- Production Swift app & `watch` panel (`M4`)
- Production `agy`/`pi`/`omp`/`opencode` extensions (`M5`)

## Task Checklist
- [ ] `M1-01`: Sandbox UDS reachability & peer-cred probe (`agy`, Codex, Claude) → `ADR-0003`.
- [ ] `M1-02`: Fresh/idle/busy/resumed delivery probes (Claude, Codex, `agy` sidecar + `agy server` + fallback) → `ADR-0004`.
- [ ] `M1-03`: Idle resume wake without human input (outside `cmux 2`, including daemon-only restart) → `ADR-0004`.
- [ ] `M1-04`: Operator authority gate probe (process ancestry + hook pass + OOB fallback map) → `ADR-0005`.
- [ ] `M1-05`: Root vs subagent discrimination probe across all 6 harnesses → `ADR-0006`.
- [ ] `M1-06`: Hook correlation (`#id` / `toolCall.id`) & post-compaction guidance restoration probe → `ADR-0006`.
- [ ] `M1-07`: `/clear` predecessor lineage probe across Claude, Codex, `pi`, `omp`, OpenCode, `agy` → `ADR-0007`.
- [ ] `M1-08`: macOS Focus + `timeSensitive` + `Sosumi` Swift probe (ad-hoc signing test) → `ADR-0008`.
- [ ] `M1-09`: Record exact harness versions + evidence logs in `docs/evidence/M1/`, update `docs/STATUS.md`, pass `./scripts/verify-milestone.sh m1`, commit, tag `milestone/m1`, pause for review.

## Hard Exit Gate
```sh
./scripts/verify-milestone.sh m1
```
Must pass:
1. All workspace Rust checks still green.
2. Evidence files exist in `docs/evidence/M1/` for all 8 probe groups with exact installed versions and `[VERIFIED]` / `[MITIGATED]` verdicts.
3. `docs/adr/0003` through `docs/adr/0008` exist and are `ACCEPTED` or ready for operator sign-off.
4. Zero unverified critical assumptions blocking `M2`.

## Review Packet
*(Populated upon completion before tagging `milestone/m1`.)*

- **Review Command:** `git diff milestone/m0..milestone/m1`
- **Commit Range:** *(pending)*
- **Verification Evidence:** *(pending)*
- **ADRs Created:** `ADR-0003`..`ADR-0008`
- **Deviations / Notes:** *(pending)*
- **Operator Sign-Off:** `PENDING`
