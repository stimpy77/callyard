# Callyard plan and M0 implementation review

**19 December 2026 · Reviewed tag `milestone/m0.2` · Commit `f4d657644ddb35d225344cf49b4415ac30496b3c`**

**Recommendation — request a focused M0 follow-up before sign-off.** Keep the architecture, the M1a/M1b and M2a/M2b splits, and the local YOLO option. The immediate problem is that the verifier can report success with no real probe results. I reproduced that on the tagged script. Two plan decisions also affect which M1 observations would count as a pass.

| Priority | Action | When |
|---|---|---|
| High | Require complete probe evidence and executed tests. Reject the false passes in findings 1–2. | Fix the shared verifier and M1 checks before collecting evidence. |
| High | Define local YOLO permissions and how an operator authorizes the first startup. Qualify transport and caller identity together. | Before M1a probes are designed. |
| High | Correct the guidance ordering test and the stale restart instructions. | In the M0 documentation follow-up. |
| Medium | Correct Rust compatibility, wildcard matching and ambiguous CLI behavior. | Small, independently testable M0 fixes. |
| Medium | Resolve the scheduling and delivery edge cases below. | Assign them to the indicated milestones. |

## Scope and checks

I reviewed the current `docs/` tree, including the baseline, decision records, both archived reviews, evidence and all milestone dossiers. I checked the ten crates, manifests, embedded reference, command parser and verification script across the three M0 revisions. I used [the ADR index](adr/README.md) for precedence. This report is advisory and does not change the plan or approve a milestone.

- The working tree matched the tag at the start. All three tags are annotated and resolve to `4bb0bd1`, `7cb443c` and `f4d6576` in order. The [specification](SPEC.md) matches its recorded SHA-256. The diff from M0 through M0.2 passed `git diff --check`.
- In a clean export of the tag, `./scripts/verify-milestone.sh m0.2` passed on macOS ARM64 with Rust and Cargo 1.100.1. Formatting, Clippy, 16 protocol tests, 4 CLI tests and embedded documentation smoke checks passed.
- All 12 future gates failed on the untouched skeleton, both cumulatively and when invoked individually. Every cumulative run stopped at missing ADR-0005. The individual runs stopped at the first missing artifact. Those are useful absence tests.
- I used a separate disposable export for the synthetic cases below. No live agent sessions, hook installations, operating-system settings or real member data were involved. The runtime commands deliberately return a milestone stub at [main.rs lines 216–222](../crates/callyard-cli/src/main.rs#L216). M0 implements syntax and protocol helpers. It provides no evidence of runtime authority or delivery behavior yet.

## Findings that affect the next review

### 1 · High — M1a and M1b can pass without a single qualified route

[Verifier lines 49–87 and 134–162](../scripts/verify-milestone.sh#L49) · [M1a lines 13–28 and 80–84](milestones/M1a-go-no-go-probes.md#L13) · [M1b lines 11–12 and 57–61](milestones/M1b-remaining-probes.md#L11)

**Reproduced.** In a disposable export, I put one line reading `proposed` in each numbered ADR placeholder, a non-executable comment-only shell file in `probes/m1a/`, and only a README in `probes/m1b/`. I used the same object in each of the eight required result files, without any probe evidence Markdown.

```json
{"probe_id":"wrong","harness":"","version":"","sandbox_mode":"","permission_mode":null,"status":"fallback_verified","evidence_file":"Cargo.toml"}
```

I also added `extra.result.json` containing `{"status":"fail"}` in each evidence directory. The unmodified cumulative command exited **0**.

```text
==> [M1a] Go/no-go empirical probes, JSON verdicts & ADRs 0005..0008
==> [M1b] Remaining empirical probes, TS smoke tests, JSON verdicts & ADRs 0009..0011
==> m1b gate checks passed.
```

The validator correctly rejected explicit `fail` and `blocked` in a required file, a mixed pass/fail array, absent keys, missing evidence and empty arrays. It accepted duplicate records, empty identities, an untested fallback and unrelated evidence. It reads eight fixed filenames. The dossiers promise to inspect every result. The schema also lacks a route or scenario key, so two results cannot reliably distinguish Claude's two routes or idle versus busy delivery.

**Change.** Define required cases by group, harness, mode, route and scenario. Validate nonempty typed fields, exact group and unique case IDs, expected coverage, and evidence paths resolving to the corresponding regular files under that milestone. Reject orphan verdict files. Require a named fallback with a passing demonstration. Record candidate failures separately from the final capability verdict so an abandoned candidate remains visible. Enforce the special Claude idle stop rule even if an inbox fallback succeeds. Check script entry points and ADR status. Keep human review of the evidence itself.

**Regression test.** Start with one small complete synthetic matrix, then remove each required case, duplicate one, swap groups, select an unrelated evidence file, add an orphan failure and remove the fallback proof. Each mutation must turn a passing fixture red.

### 2 · High — Ignored tests and placeholder files satisfy the M2a gate

[Verifier lines 13–47, 164–174 and 233–255](../scripts/verify-milestone.sh#L33) · [M2a lines 24–32 and 58–62](milestones/M2a-minimal-claude-codex.md#L24)

**Reproduced.** Starting with the prior synthetic fixture, I added `failed.log` containing only `FAIL` under M2a evidence, `claude.txt` and `codex.txt` in the harness source directory, and one ignored test in each of store, daemon and harnesses. Each test was named `crash_idempotency`, annotated `#[ignore = "audit fixture"]`, and would panic if executed. I formatted the disposable copy and ran the unchanged verifier.

```text
test crash_idempotency ... ignored, audit fixture
test crash_idempotency ... ignored, audit fixture
test crash_idempotency ... ignored, audit fixture
==> m2a gate checks passed.
```

`cargo test -- --list` discovers ignored tests. The same daemon test name matched both required patterns. File globs also accept arbitrary extensions. The existing negative tests catch absent artifacts, leaving these cases uncovered.

**Change.** Give the required scenarios stable test IDs. Run them and check that each executed and passed, rejecting zero matches and ignored results. Exercise adapters through a compiled integration test and require a structured live summary with linked evidence. Harden the common helpers now. Expand each later gate alongside its implementation. M5-05 needs an actual TypeScript type check, M6 requires multiple independent lifecycle checks, and M7a/c currently accept source text matches even in comments. For M7, separate platform-native checks from checks of previously recorded macOS evidence so Linux and Windows runs need no macOS notifier build.

### 3 · High — YOLO has two incompatible definitions and no startup authorization sequence

[ADR-0004 lines 23–37 and 68–72](adr/0004-broker-contracts-threat-model-and-brb-semantics.md#L23) · [Architecture lines 39–48](ARCHITECTURE.md#L39) · [CLI lines 27–40](../crates/callyard-cli/src/main.rs#L27) · [Type 5 reference](../crates/callyard-protocol/docs/type-5.md)

The CLI describes skipping confirmations. ADR-0004 also removes local operator-only restrictions, then reserves yard controls to the operator in its access table. Type 5 allows a nonhuman issuer in YOLO, while the [overview](../crates/callyard-protocol/docs/overview.md) calls it human-originated and the formatter always prints `callyard operator`. An implementer could either leave the desired agent autonomy disabled or grant it while attributing an agent's action to Jon.

**Recommendation.** Keep all three settings. In `relaxed`, the verified operator avoids extra terminal prompts. For `yolo`, the following is my proposed boundary for a low-friction personal machine. It needs an operator decision before becoming policy.

| Action | Proposed local YOLO behavior |
|---|---|
| Own membership, description, subscriptions, DND and mute | Allow an authenticated local root to act without prompts. |
| Yard pause, resume and ordinary restart coordination | Allow unattended local control, record the actor, and attribute any notice to its actual initiator. |
| Change guardrail mode, install code, edit event commands, enable export, purge, or launch `--then` | Keep an operator as the initiator. Skip redundant prompts in YOLO. Keep `--then` outside the harness. |
| Other members' mail, impersonation, full `watch`, remote rights | Preserve the principal checks in every mode. |

The event-command distinction matters because a sandboxed caller choosing the program executed by the broker would effectively choose what runs with the broker's permissions. Fixed arguments and JSON stdin protect the data channel while executable selection remains a separate authority.

The daemon flag is available before the broker exists. Treat it as an operator request and specify how it is verified on cold start. Distinguish a process-only flag from a persisted setting. Define precedence on service restart, a direct return to standard, and how outstanding grants are rechecked when the mode changes. Test both activation paths from a human terminal, an agent shell and a detached process. Verify persistence and badges. The current tests cover parsing and badge strings only.

M2a introduces high-impact mode changes and dev installation. The first confirmation UI and `confirm` arrive in M2b. Specify a working independent confirmation path in M2a or move its minimal implementation forward. Also cover first install with no daemon. Consume approval with a durable intent before external file changes, then report completion or interruption separately. A SQLite transaction cannot roll back edits to external hook files.

### 4 · High — A transport pass and an identity pass can describe different paths

[M1a lines 32–39, 51–63](milestones/M1a-go-no-go-probes.md#L32) · [M2a lines 19–23](milestones/M2a-minimal-claude-codex.md#L19) · [CLI lines 41–52](../crates/callyard-cli/src/main.rs#L41)

A file drop could work in a restricted shell while a per-session socket proves identity only in an unrestricted shell. Both groups could report success without a usable authenticated request path. There is also no specified way for an outside operator terminal to target one of two unjoined roots when the harness cannot prove human input. The current CLI describes joining the current session, and unjoined sessions intentionally stay out of the directory.

**Change.** Tie ADR-0005, ADR-0007 and ADR-0008 to the same version, mode, transport and caller path. Have two sibling roots request distinct joins, approve exactly one from outside, and verify the resulting identity through the selected transport. Reconnect it, refuse its stale binding, and test a fork with inherited context. Include the client check of broker identity. If the selected transport loses process identity, demonstrate its replacement in that same case. A missing authenticated path for either required M2a harness should trigger the M1a scope decision. Preserve the agreed best-effort label for modes without OS isolation.

### 5 · High — Two instructions put work ahead of the required check

- [M1b line 20](milestones/M1b-remaining-probes.md#L20) says first mail arrives with or before restored guidance. [SPEC line 55](SPEC.md#L55) requires guidance with or before that mail. The current wording passes a late instruction and can fail the correct order. Assert that guidance is available when the first post-compaction message reaches the model. Include an idle, queued delivery and a service restart.
- [Embedded Type 5 lines 7–14](../crates/callyard-protocol/docs/type-5.md#L7) tell the recipient to stop tasks immediately. [ADR-0004 line 72](adr/0004-broker-contracts-threat-model-and-brb-semantics.md#L72) requires checking the exact run before acting. [M3 line 27](milestones/M3-hosts-and-restarts.md#L27) allows documenting a hook limitation, while line 40 requires zero stale shutdown work. The CLI's `--status` shows the active tally with no run selector. A notice from cancelled run A can arrive while run B is active. Give the recipient a read-only check for its exact run and membership, and require a positive match before taking action. If status is unavailable, do no shutdown work. Test A cancelled, B active, A delivered late.

## Additional M0 implementation findings

| Priority | Observed behavior | Recommended correction |
|---|---|---|
| Medium | [Cargo.toml line 19](../Cargo.toml#L19) declares Rust 1.85. [format.rs lines 53–54](../crates/callyard-protocol/src/format.rs#L53) uses an `if let` chain, stabilized in [Rust 1.88](https://blog.rust-lang.org/2025/06/26/Rust-1.88.0/#let-chains). The installed 1.100.1 compiler accepts it. I did not run 1.85. | Rewrite the condition or raise the declared minimum. Add a locked build on the declared minimum. |
| Medium | [name.rs lines 140–147](../crates/callyard-protocol/src/name.rs#L140) treats a pattern star as a literal when the text also contains a star at that position. I called the exported helper on the tagged build. `wildcard_matches("*", "*notes")`, `("*auth*", "**auth**")` and `("foo*", "foo*bar")` all returned false. Member descriptions may contain Markdown. | Process the star branch before literal equality. Add these regressions and compare small inputs against a simple reference matcher. |
| Medium | [main.rs lines 15–23 and 202–223](../crates/callyard-cli/src/main.rs#L202) returns **0** for `callyard --doc security pause` and prints documentation. It silently ignores the requested action. The parser also accepts `brb --status --cancel --then true` and `config set guardrails typo` through to their unimplemented stubs. | Make documentation and operational commands mutually exclusive. Reject conflicting restart intents, use typed guardrail values, and test the command variant and output as well as exit status. The stubs already exit 2, which can conceal parse errors. |
| Low | [name.rs lines 35–46](../crates/callyard-protocol/src/name.rs#L35) accepts `-x` as a short ID. `show -x` fails argument parsing while `show "#-x"` reaches the stub. The [preview hint](../crates/callyard-protocol/src/format.rs#L170) prints the rejected bare form. | Require generated and parsed IDs to start with an ASCII alphanumeric character. Round-trip IDs through both CLI commands. |
| Low | [format.rs lines 158–170 and 187–210](../crates/callyard-protocol/src/format.rs#L158) caps the preview before adding continuation prefixes. A 2,048-newline body produced a 10,267-byte rendered message in my test. | Define whether 2 KiB measures input or rendered text. For a token budget, bound the final preview including continuation markers and the retrieval hint. Preserve UTF-8 boundaries and the anti-forgery prefix. |

## Contracts to settle as implementation proceeds

**M2a — Make inbox-only delivery usable.** [SPEC lines 48–50](SPEC.md#L48) allow a recipient to get mail through its inbox. [DeliveryStatus lines 221–253](../crates/callyard-protocol/src/types.rs#L221) allow a reply from `attempting`, `accepted` or `unknown`, with no corresponding rule for inbox retrieval of stored mail. Define when retrieval counts as handoff and how it races a push. Exercise an inbox-only request, authenticated reply, reconnect and later route recovery. Preserve one response and prevent a redundant push. Specify whether held mail may be read via `inbox` or `show`, including known IDs. Use the same policy for both.

**M2a — Make lost-response recovery available to a fresh CLI.** [Architecture lines 51 and 87](ARCHITECTURE.md#L51) require a matching `op_id` and provide an expiry column. A new CLI invocation after a crash needs a way to recover or inspect that ID. Specify the retry window, stable caller identity across attachment replacement, and behavior after expiry. Test the case where the first invocation dies after commit and a new member joins before the sender returns. Reusing the original operation must preserve the frozen recipients. Intentionally sending identical text again must still work.

**M2a through M6 — Start retention when storage starts.** [M2a-02](milestones/M2a-minimal-claude-codex.md#L46) lists configuration. [M6-03](milestones/M6-packaging-doctor-otel.md#L32) lists sweeping. [ADR-0004 line 64](adr/0004-broker-contracts-threat-model-and-brb-semantics.md#L64) already requires enforcement in M2. Assign the first sweep and a clock-controlled test to M2a. Cover cached RPC results, pending approvals and diagnostic copies as those arrive. Specify how the deadline interacts with offline mail, active runs and outstanding obligations. Preserve the minimal tombstones.

**M2b through M4 — Avoid tests that pass because the feature is absent.** [M2b lines 35–42](milestones/M2b-full-core-events-notifier.md#L35) require rejecting another member's readiness reply and stalling a watch reader before restart and watch ship. Use a real authorized stream subscriber as a positive control in M2b. Move the readiness assertion to M3 with both an accepted self-reply and a denied cross-member reply. For [M4 lines 19–25](milestones/M4-alerts-and-watch.md#L19), define the four combinations of pause and DND for normal resume, drop and explicit DND inclusion. The current [CLI](../crates/callyard-cli/src/main.rs#L109) lacks `--include-dnd`. Define when reminder eligibility starts for a submission still awaiting harness approval. A reminder should not create a second delivery route for an unapproved request.

**M5 through M7 — Carry forward the same acceptance criteria.** Keep the six-harness matrix and requalify changed versions. Require positive and negative permission cases under each mode. In M6 verify that retained user data and edited hooks survive uninstall and that outbound telemetry never opens a listener. For [M7b line 26](milestones/M7-cross-platform-federation.md#L26), deduplication by origin and message ID needs an atomic frozen recipient set or recipient-level deduplication. Test two recipients on one remote machine, a partially completed transfer and a retry. Both should receive one copy. Retain the remote exclusions in every local mode.

## Cross-check with the parallel review

After drafting the findings above, I read Claude's independent `M0_2_REVIEW_CLAUDE.md` and reran the following cases against the tagged build.

- **Closed pipe.** With the pipe's read end already closed, `callyard --doc` panicked at [main.rs line 205](../crates/callyard-cli/src/main.rs#L205) and exited 101. Handle a broken pipe quietly and report genuine output errors. This matters for a reference intended to be piped through filters.
- **Leading hyphens.** `send @a "- fixed"`, `reply k7q "- done"`, `alert "- look"` and a separate dash-leading `--note` value failed parsing. `send @a -- "- fixed"` and `--note="- stopped"` reached the intended stubs. Document the escape forms and test any parser change against the spec's recipient-before-`--type` syntax.
- **Wire format.** [MessageType](../crates/callyard-protocol/src/types.rs#L92) serialized as `"Request"` and refused JSON `2`. The display number and Rust representation do not specify a wire encoding. Select one before M2a, preferably numeric, and share round-trip fixtures with the TypeScript adapters. There is no wire implementation in M0 to break yet.
- **Invisible text.** The sanitizer preserved U+E0061 and U+200B. Define how to surface invisible payloads without damaging legitimate language and emoji sequences. The existing tests for explicit line breaks and header indentation passed.

I would preserve the original uncertain attempt when late evidence arrives. Record a separate authenticated observation tied to the exact attempt, recipient epoch and native correlation ID. A hook merely seeing a copied short ID is insufficient to promote a delivery to accepted. Also test timely restart control delivery while an older peer item is held or backing off.

## Documentation and evidence cleanup

- [ADR-0001 line 23](adr/0001-rust-and-locked-scope.md#L23) still points Focus to ADR-0009. [ADR-0003 line 37](adr/0003-bare-short-ids-in-commands.md#L37) still reserves ADR-0004 through 0009 for M1. The current index assigns Focus to M1b-03 / ADR-0011 and probes to ADR-0005 through 0011. Update those references. The archived Codex review has three links to retired M1/M2 dossiers. Preserve its historical text and provide a link to the old revision or an archive note.
- [Embedded security lines 14–15](../crates/callyard-protocol/docs/security.md#L14) say unjoined sessions cannot join. Distinguish an eligible root requesting a join from a subagent that can never join. [Type 3](../crates/callyard-protocol/docs/type-3.md) describes every reply as linked. Explain how free-standing type 3 differs from an authenticated reply.
- [The committed build log lines 5–12](evidence/M0/verify-m0.log#L5) contain absolute home-directory paths despite the redaction rule. Normalize paths before recording future evidence, retain tool versions and exit codes, and add a pre-commit evidence check. The M0 gate checks only that the baseline file is nonempty. Assert its recorded digest as well.

**Review boundary.** The most useful next check is a rerun of the synthetic failures against a corrected verifier, alongside one complete passing fixture. The later delivery and lifecycle scenarios belong in their milestone dossiers. The M0 tags and approval status remain unchanged.
