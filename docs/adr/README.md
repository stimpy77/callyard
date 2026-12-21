# Architecture Decision Records & `SPEC.md` Override Index

[`docs/SPEC.md`](../SPEC.md) is preserved verbatim as the imported baseline from `plan-for-review.md` (SHA-256 `3c730d70dcce549f87a061e6312c98c57722a72f6ed80c5fa34ecbe213a7fd3c`). Whenever a locked decision or empirical probe supersedes or refines `docs/SPEC.md`, it is recorded here as an accepted ADR. **Where an accepted ADR conflicts with `docs/SPEC.md`, the ADR wins.**

## Accepted ADRs

| ADR | Status | Summary of `SPEC.md` Overrides / Refinements |
|---|---|---|
| [ADR-0001](0001-rust-and-locked-scope.md) | `ACCEPTED` | Locks Rust single binary, drops **`cmux classic`**, chooses **`cyrd`** short alias, defers Apple Developer membership until `M1b-03` (`ADR-0011`), keeps `list`/`who`/`ls`, includes DND + open Type-2 tracking in `M4`, tracks employment-terms check as an open operator item (no `session-link` code copied). |
| [ADR-0002](0002-milestone-continuity-workflow.md) | `ACCEPTED` | Establishes `docs/` as the sole authoritative in-repo plan, harness-agnostic continuity rails, annotated milestone tags, and operator review pauses between milestones (including `M1a`/`M1b` and `M2a`/`M2b`). |
| [ADR-0003](0003-bare-short-ids-in-commands.md) | `ACCEPTED` | Supersedes `SPEC.md` L87 `#r2m` command syntax: all CLI commands, docs, and examples use **bare short IDs** (`callyard reply k7q ...`, alphanumeric start); quoted `"#k7q"` is still accepted; `#` is kept for display. |
| [ADR-0004](0004-broker-contracts-threat-model-and-brb-semantics.md) | `ACCEPTED` | Locks hybrid same-user operator threat model + bounded `standard`/`relaxed`/`yolo` permissions table & cold-start daemon auth, speaking-session auth & ACLs, numeric `MessageType` wire encoding, client `op_id` idempotency + CLI retry/`callyard op`, 1-envelope-per-submission (no v1 batching), orthogonal `HoldFlags` (`paused`/`dnd`), `Stored → Replied` & attempt-bound `Unknown → Accepted`, type-5 priority lane, dispatch barrier, unified short-ID tombstones, safe `execve` event commands, 30-day retention sweep starting in `M2a`, at-most-once `brb --then` (superseding `SPEC.md` L92), non-blocking `!callyard brb`, and exact `brb --status <id>` pre-action check. |
| [ADR-0005](0005-sandbox-ipc-transports.md) | `ACCEPTED` | Locks `/tmp/callyard-<uid>/` (`0700`, `O_NOFOLLOW`, `<= 80` bytes for macOS 104-byte `sun_path`) UDS + HTTP-over-UDS; Claude `sandbox.network.allowUnixSockets`; Codex & `agy` outside-sandbox `PreToolUse` (`updatedInput` / `overwrite`) UDS relay (zero `network_access=true`); rejects `/tmp` file-drop queues. |
| [ADR-0006](0006-delivery-routes-and-ack-semantics.md) | `ACCEPTED` | Selects Claude **`in-session-plugin`** (`$.http.stream` reconnect loop + `$.prompt.submit` without `asUser`, abandoning `raw-inbox-socket`), Codex **`app-server-queue`** (WebSocket-over-UDS `thread/queue/add` + broker-side idempotency because `clientUserMessageId` is NOT natively deduped) with `codex-queue-cli` fallback, and `agy` **`agentapi send-message`** (without `--as-user`) + `PreInvocation` intercept. Satisfies M1a Claude/Codex idle-delivery Go/No-Go gate. |
| [ADR-0007](0007-operator-authority-and-isolation.md) | `ACCEPTED` | Locks positive operator-terminal proof, replaces `!callyard` with Claude `/callyard` (`command.run` `origin.kind == "composer"`) in `standard` mode (since `!` is indistinguishable from agent Bash), documents per-mode isolation labels (including `agy --sandbox` vs. `--dangerously-skip-permissions`), confirms Codex `UserPromptSubmit` is non-human-verifiable, confirms foreground `!` blocking, and signs off same-user `launchctl`/`tmux`/`cmux` limitations. |
| [ADR-0008](0008-speaking-session-auth.md) | `ACCEPTED` | Locks joint speaking-session caller↔attachment binding over qualified transports (`PreToolUse` UDS relay for Codex/`agy`, hook-minted single-use nonce for Claude; combined plugin `$.session.info()` auth under `sandbox-enabled` deferred to `M2a`), outside-terminal `joinas --session`, attachment epoch rotation, fork isolation (`--fork-session` / `codex exec fork`), and mandatory client-side broker endpoint verification. |

## Planned Empirical ADRs (`M1b`)

| ADR | Milestone | Topic |
|---|---|---|
| `ADR-0009` | `M1b` | Subagent discrimination, hook correlation, unjoined hook overhead, and post-compaction guidance restoration |
| `ADR-0010` | `M1b` | `/clear` predecessor lineage matrix (including Claude end+start process pairing) |
| `ADR-0011` | `M1b` | macOS Focus / `timeSensitive` / `Sosumi` notification signing & policy verdict |

## Historical Review Archive Note

The four archived review files (`docs/IMPLEMENTATION_PLAN_REVIEW.md`, `docs/PLAN_REVIEW_CLAUDE.md`, `docs/M0_2_REVIEW.md`, `docs/M0_2_REVIEW_CLAUDE.md`) are preserved verbatim as audit records. Note that `docs/IMPLEMENTATION_PLAN_REVIEW.md` (written against `milestone/m0.1`) contains three historical links to the pre-split `M1-risky-assumptions.md` and `M2-core-claude-codex.md` dossiers (viewable at `git show milestone/m0.1:docs/milestones/...`); those were split into `M1a`/`M1b` and `M2a`/`M2b` in `milestone/m0.2`.
