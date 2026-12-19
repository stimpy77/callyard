# Callyard implementation plan review

**18 December 2026 · Recommendation to the operator**

Keep the architecture and milestone order. **Revise the M1 probes before running them, then settle the broker contracts below before M2 implementation.** The greatest risk is qualifying a harness because it accepts a message while leaving unanswered who sent it, whose authority it carries, and which conversation actually received it.

The single daemon, one SQLite writer, frozen recipients, membership epochs, native delivery, and conservative treatment of uncertain submissions fit the product. I would retain the locked choices in [ADR-0001](adr/0001-rust-and-locked-scope.md) and the review pauses in [ADR-0002](adr/0002-milestone-continuity-workflow.md). No extra service or milestone is needed.

| When | Decision | Evidence that should change the decision |
|---|---|---|
| Before M1 | Define which operator and session identities the broker can trust. | If a mode cannot protect the broker or distinguish callers, disable the affected capability in that mode. |
| At M1 exit | Qualify each delivery route for attribution, permission handling, exact recipient and recovery. | If a route fails, demonstrate the safe fallback and state the resulting limitation. |
| Before M2 schema and RPC freeze | Specify retry identity, ordered delivery, authorization, pause and attachment changes. | Run deterministic failure tests against a fake adapter before connecting live sessions. |
| Before M3 | Specify what happens if the invoking terminal disappears or a restart notice arrives late. | Require an explicit uncertain outcome wherever external execution cannot be established. |

**Scope.** This is design feedback on the full 364-line Antigravity `implementation_plan.md` from brain `f8d21429-90fd-4a56-bc03-60107d5ede51` (SHA-256 `df11f3bcd1d663a8c79b029dfb3ebb96e6a86f78aef4ff9d6bd203cefb3b72f9`). Plan line numbers below refer to that snapshot. I compared it with the [specification](SPEC.md), [architecture](ARCHITECTURE.md), ADRs and milestone dossiers as they were being updated. This review makes no M0/M0.1 implementation or sign-off judgment. The failure scenarios are proposed tests. No live harness result is claimed.

The working documents already strengthen the terminal proof requirement, use [bare command IDs](adr/0003-bare-short-ids-in-commands.md), shift M1 decisions to ADR-0004 through ADR-0009, and call for interactive M2 sessions. Use those revisions over the older plan at lines 34, 140, 332 and 360.

## Changes to make before M1

### 1. Establish where operator authority is enforceable

*Plan lines 138–142, 240, 250–251, 286 · [M1-01 and M1-04](milestones/M1-risky-assumptions.md) · M2-03*

The revised positive-proof requirement is a good start. A human and an unrestricted agent can run under the same OS account. A user-owned `0600` file alone cannot distinguish them. If an agent can write the database, replace the program receiving approvals, or change the configured event commands, even a perfect check on the operator RPC leaves another route to the same effect. [Apple documents the separate roles of sandbox restrictions and file permissions](https://developer.apple.com/documentation/security/accessing-files-from-the-macos-app-sandbox).

**Decision.** For each supported harness and permission mode, record whether the agent can access the credential, database and WAL, installed code, hook configuration, event command configuration, or approval surface. Include unsandboxed modes. Use disposable equivalents. Require an enforceable isolation boundary for the human-only guarantee. If the agent can alter the trusted components, report that mode as unsupported for the guarantee. An approval button alone cannot fix writable broker state.

For each permitted approval path, show the exact action and target. Bind approval to the resolved conversation and membership epoch where applicable, arguments, run or request ID, and expiry. Consume approval atomically with the mutation. A pending confirmation ID is a lookup key. Whoever approves still needs independent proof. Protect changes to telemetry, installation and event commands as well. This follows [OWASP transaction authorization guidance](https://cheatsheetseries.owasp.org/cheatsheets/Transaction_Authorization_Cheat_Sheet.html).

**Gate.** Change the target membership between request and confirmation, replay an approval, and submit a queued peer message that resembles an operator command. All must leave state unchanged. If M1 finds no trustworthy terminal or hook path, move the smallest working independent confirmation path into M2. The full notifier is scheduled for M4, while M2 already requires real human joins.

### 2. Authenticate the speaking session and authorize reads

*Plan lines 110–116, 216–218, 231–237, 250–256, 294–305 · M1-05/06 · [M2-01 through M2-05](milestones/M2-core-claude-codex.md)*

The plan distinguishes a root from a subagent and assigns durable IDs. It leaves open how a fresh `callyard send` process proves it belongs to a particular root. Two legitimate roots can share a user, project, executable and host. Being a root alone cannot authorize one to speak for the other. A CLI argument, environment variable or short ID is a claim the broker must check.

**Decision.** Require a demonstrated binding between each caller and its current attachment. Derive the sender at the broker. Establish the binding through a qualified harness channel or broker-issued, narrowly scoped capability protected from other sessions. Verify the daemon endpoint from the client as well. Define the minimum rights for each principal, following [OWASP guidance on per-request authorization](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html).

| Caller | Recommended rights |
|---|---|
| Unjoined root | Request its own join or suggestion flow. No mail, history or traffic feed. |
| Joined root | Directory, own inbox and obligations, authorized message bodies, sends and replies as its current membership. |
| Hook or adapter | Only the lifecycle and delivery operations for its bound attachment. A hook event alone grants no operator authority. |
| Operator | Yard controls and full `watch` feed through a verified surface. |
| Unknown caller, stale attachment or child | Deny protected operations by default. |

**Gate.** Use three joined roots A, B and C. Send A → B. C must be unable to read the body via `show`, observe it through `watch`, reply as B, or mark B ready for a restart. Repeat with B's old attachment after reconnect and a new owner of B's name. A free-standing `send --type 3` must never close a request. Require an authorized reply link for that effect.

### 3. Test what a native submission actually does

*Plan lines 128–136, 264–268, 332–336, 359–363 · [Spec lines 44–58](SPEC.md) · M1-02/03/06 and [M5-06](milestones/M5-agy-pi-omp-opencode.md)*

An API success could mean an item was queued, held for approval, displayed in history, or delivered to the model. The distinction matters when peer text appears in a user turn or runs a command hook. The [Codex hooks reference](https://learn.chatgpt.com/docs/hooks) describes hook events. Human authorship still needs independent evidence. [Claude Code's changelog](https://code.claude.com/docs/en/changelog) documents approval handling for cross-session messages. Qualify the exact route and version Callyard will use.

For each route, record the installed version, permission mode, native target, acknowledgement meaning, visible attribution, approval and rejection behavior, idle wake, and what survives a service-only restart. Include a busy session, two windows on one conversation, compaction, and a reset while mail is queued. Record whether the adapter can address one attachment or only the entire conversation. A broker-side generation counter cannot direct a conversation-wide API to a particular window.

**Gate.** Deliver inert command-shaped text in a disposable session. Verify there is no human-input pass, operator mutation, permission escalation or hidden system-level instruction. The first post-compaction mail must have guidance with or before it. Demonstrate how an idle session rediscovers the broker when its start hook has already returned. If safe live delivery is unavailable, hold mail, expose the reason to the sender, and prove the inbox or next-turn path. An ambiguous push must never trigger a second path automatically. If a required Claude↔Codex live case fails, record a blocked gate or seek an explicit scope decision.

Use the same table for the other four adapters in M5. A mitigation needs a passing fallback test. Record the unjoined slash-command cost separately from model turns and changes to the prompt prefix. The spec allows a small static entry.

## Contracts to settle before M2

### 4. Handle lost acknowledgements on both sides of the broker

*Plan lines 118–136, 216, 235–241, 253–254, 349–353 · M2-01/02/05/06/08*

**Failure case.** A sends to `@all`. SQLite commits the message, then the CLI loses its connection before receiving the ID. C joins. A transport retry can now create a second message and reach C. Both deliveries could obey every existing worker rule.

Give each intentional mutation a client-generated operation ID that survives transport retries. In one transaction, save the authenticated caller, operation ID, canonical request digest, result IDs and domain changes. A matching retry returns the original result without resolving names again. Reject the same key with different arguments. An intentional repeat uses a fresh key. Define the retry window and a way to inspect an uncertain operation without resubmitting. A one-use approval must authorize at most one mutation even when its result is retrieved again. [AWS describes this retry contract and its atomicity requirement](https://aws.amazon.com/builders-library/making-retries-safe-with-idempotent-APIs/).

On the delivery side, add a durable per-recipient sequence, claim owner, lease or daemon generation, expected attachment generation and attempt ID. Enforce uniqueness for each message and recipient epoch. Keep one ordered submission stream per recipient. Define what happens behind a retryable failure and an uncertain outcome. I recommend holding later peer mail behind a scheduled retry, then allowing it past a recorded `unknown` with the gap visible. Report broker submission order separately from native processing order.

| Injected interruption | Required observable outcome |
|---|---|
| Commit succeeds, response is lost, roster changes | Retry returns the original message and frozen recipients. Same body with a fresh key creates a new message. |
| Worker dies in `claimed` | Reclaim safely, fence the old worker, and drain in order. No native write occurred. |
| Commit of `attempting` fails, including a full disk | No native submission. Reopen and reconcile durable state before continuing. |
| Commit succeeds, worker dies before the write | Recover as `unknown` absent definitive evidence of non-submission. This can sacrifice delivery. |
| Native write may have succeeded, acknowledgement is lost | No retry or fallback submission. Missing history alone is insufficient proof. |
| An authenticated reply arrives before the worker finishes, or after `unknown` | Preserve both the attempt outcome and reply evidence. A late callback cannot erase the reply. |

Start with one envelope per native submission. Enable batching only after defining partial acceptance per ID. Keep WAL and `synchronous=FULL`. Document the failure model separately for process death, reboot and power loss. [SQLite documents a separate macOS fullfsync setting](https://www.sqlite.org/pragma.html#pragma_fullfsync). A process-kill test alone cannot establish power-loss durability.

### 5. Make pause and ownership changes effective at handoff

*Plan lines 116, 121–131, 233–236, 252–255 · [Spec lines 103–108](SPEC.md) · M2-04/06, M3-04, M4-03*

A worker can claim mail, then lose its attachment or encounter a pause before writing. Rechecking once at claim time leaves a race. A second race exists between committing `attempting` and beginning the native operation.

**Decision.** Serialize the final dispatch decision with pause, leave, reclaim, attachment replacement and DND. Recheck recipient epoch, generation, expiry, hold reasons and attempt ownership. Use a short dispatch barrier through initiation of the native handoff. Keep SQLite transactions out of native I/O. A successful pause must leave no earlier worker able to start a new peer submission. Report any already in flight. Apply the same rule to event and reminder paths. Keep alerts and authorized restart traffic available.

Track overlapping holds independently. Define which deliveries `resume --drop-held` discards when DND also applies. Make attachment generations increase per conversation across processes. A missed heartbeat alone cannot prove the old window is gone. Hold on uncertain ownership. For the 30-day `gone` transition, define what happens when the old owner resumes after its name was reassigned. Never displace the new owner or transfer history.

**Gate.** Stop a worker after claim and again after the durable attempt commit. Race each point against pause, leave and window replacement. Assert the native submission count and actual target, then restart the daemon. Combine pause and DND in both orders, expire mail under both, and verify that clearing one hold cannot release the other.

### 6. Give references and reminders a durable meaning

*Plan lines 217–218, 235–239, 335 · M2-02/05 and [M4-04](milestones/M4-alerts-and-watch.md)*

The CLI accepts one short ID for a message, join event or restart run. The schema lists three sets of short IDs. Define one unambiguous lookup across kinds with a durable mapping to full IDs. Never silently reuse a purged code while it can survive in a transcript. Prefer lengthening codes and keeping minimal tombstones. Link each registry event to the envelope used by its deliveries and to its original subject epoch.

Keep request obligations separate from transport state. For A → B and C, B's reply closes only B's obligation. Schedule at most one reminder per eligible recipient, with a unique durable key. Define when the clock starts, and suppress reminders for unsubmitted, uncertain, expired, dropped or departed targets. Recheck for a reply immediately before dispatch. Keep a historical outcome for requests that close without a reply.

**Gate.** Force an ID collision across kinds, purge an old body, then use its old code. Require an unavailable result. Race C's reply against the reminder and crash between scheduling and submission. B must receive no reminder and C at most one.

### 7. Keep event commands and slow clients outside the delivery path

*Plan lines 227, 241, 256, 305, 308 · M2-06/07, M4-05, M6-04*

The service runs operator-configured commands on events containing agent-controlled text. Use an operator-controlled executable and fixed arguments, structured input on stdin, a minimal environment and a trusted working directory. Never interpolate event data into shell source. Bound runtime, output, concurrency and recursion. Specify whether an interrupted event command is skipped or explicitly retryable. See [OWASP command execution guidance](https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html).

Put limits on queued bytes and recipient expansion as well as frames. Keep blocking database work, slow watchers and external commands off the hook response path. Apply the 150 ms daemon-down budget to the complete hook interaction, including a connected daemon that never replies. On timeout the harness continues and protected operations remain denied until proved. Preserve an event sequence so a slow watch client can resume or display a gap.

**Gate.** Use literal shell punctuation in a synthetic message, stall an event command and a watch reader, then simulate a nonresponsive broker. Check that data remains literal, queue growth is bounded, hooks return on time and other sessions can still make progress.

## Later milestones with decisions worth making now

### 8. Specify the limit of `brb --then` and the lifetime of notices

*Plan lines 144–152, 238–239, 334, 361 · [Spec lines 83–92](SPEC.md) · [M3-02 through M3-05](milestones/M3-hosts-and-restarts.md)*

The conditional update decides whether cancellation or permission to proceed wins. The terminal can disappear after permission is issued but before the command starts, or after it starts but before the result is recorded. Those cases can leave the same database state. **Recommend one authorized launch at most, with an explicit uncertain result and no automatic rerun.** Record this clarification in an ADR because the spec also says “exactly once.”

- Bind the grant to the initiating client instance, exact operator-approved command, run ID and roster revision. Recheck readiness and roster changes atomically with granting. Define how joining, leaving, going offline and returning affect the roster. A refresh cannot silently replace the command or inherit another terminal's grant.
- Give `wait pls`, timeout and the human decision explicit transitions. Define how a run ends when no `--then` is supplied, the host alone restarts, or a reboot occurs before everyone replies. Distinguish the recovery timer's origin from daemon launch after a delayed login.
- Test `!callyard brb` from a member that must itself reply. **[ASSUMPTION]** A foreground tally may keep that harness busy until the tally exits. Probe this in M1-02. If the session cannot consume its own notice, return control promptly and let the operator follow the tally separately. Never infer readiness from having initiated the run.
- Preserve attribution when returning a resume note. An agent wrote the note. Keep it visibly separate from the operator's type-5 instructions and prevent it from supplying command arguments or permissions.
- A queued type-5 notice may already be outside broker control when cancelled. Rejecting its reply is too late if the session already stopped work. Verify current run state **before acting** through a qualified consumption hook or a required run-status check in the notice. Where the harness cannot enforce this, document the limitation and choose a safe fallback. Any change to the locked notice wording needs an explicit decision.

**Gate.** Race a mid-countdown join with the last ready reply, refresh from a second terminal, and interrupt the client on both sides of a harmless test command. Count launches independently. Cancel while the receiving session is busy, then let it drain. Verify that stale mail causes no shutdown work. Test a host-only restart, delayed login, and a second daemon restart during the ten-minute window. No duplicate welcome or summary should appear.

### 9. Make the remaining exit gates achievable and meaningful

| Milestone | Recommended change to the gate |
|---|---|
| [M2](milestones/M2-core-claude-codex.md) | Plan line 360 provides two roots plus a child. Use at least three interactive joined roots to exercise true 1:many and `@all` without counting a child. Take one recipient offline for a repeat trial. Capture recipient histories, sender status and child rejection. |
| [M3](milestones/M3-hosts-and-restarts.md) | LaunchAgent installation arrives in M6. Use an isolated temporary service definition and teardown for real reboot tests in M3. Run all three host fixtures over the same two planned/unplanned reboot trials where practical. Specify the fallback for a host with no focus capability. |
| [M4](milestones/M4-alerts-and-watch.md) | Separate signing, entitlement, notification permission, Focus policy and sound observations. A failed ad-hoc trial alone cannot establish that payment solves it. A denied Focus setting should produce the expected limited result. Test a stale click after surface reuse and verify that it cannot focus a different session. |
| [M5](milestones/M5-agy-pi-omp-opencode.md) | Reuse the M1 capability table for all six harnesses. Distinguish accepted, approval-pending, visible, next-turn and inbox-only paths. Requalify version-sensitive behavior after upgrades. A live push failure must remain visible even when a fallback passes. |
| [M6](milestones/M6-packaging-doctor-otel.md) | Test an interrupted migration with stored, claimed, attempting and unknown mail, then an actual previous client. Preserve user-edited hooks on uninstall. State which user data survives uninstall versus explicit purge. Test retention across bodies, event payloads, notes and logs. Use a field allowlist for telemetry and synthetic secrets in error fields. Distinguish zero listening sockets from opt-in outbound OTLP traffic, and resolve the wording before enabling export. |
| [M7a–d](milestones/M7-cross-platform-federation.md) | Preserve the existing separation of remote receipt from harness acceptance. Define machine-scoped recipient identity, authenticated origin, revocation of queued work, remote retry scope and which metadata can leave the machine. Test duplicate receipt, revoked peers and import/export loops. Remote peers must never mint local operator notices, approvals or restart grants. Requalify the operator boundary independently on Linux and Windows. |

## Suggested review sequence

1. **Before recording probe evidence**, put the trust assumptions and required observations from findings 1–3 in the M1 checklist. Use disposable sessions and redact credentials, real prompts and personal paths before committing logs.
2. **At M1 sign-off**, require a versioned result for every supported route, the evidence file, the fallback actually demonstrated, and the effect on the M2 gate. Keep unresolved critical routes visible as blockers.
3. **Within M2**, build the smallest complete send, persist, deliver and reply path with a deterministic fake adapter. Run findings 4–7 against it before adding fan-out, join events and native adapters. Keep the live interactive matrix as the exit gate.
4. **Before M3**, record the operator decision on uncertain command execution and stale notices. Carry the remaining gate changes into their existing dossiers. Keep [SPEC.md](SPEC.md) verbatim and record accepted refinements in ADRs.
