# Milestone M0 — Repo Foundation, Continuity System & Rust Workspace Skeleton

- **Status:** `AWAITING_REVIEW` (`M0.2` plan revision integrating Codex & Claude plan reviews)
- **Spec Step:** Preparation (before Step 1a)
- **Predecessor Tags:** `milestone/m0`, `milestone/m0.1`
- **Target Tag:** `milestone/m0.2`

## Scope IN
- Import `/tmp/claude-501/s/080328949030/scratchpad/plan-for-review.md` byte-for-byte into `docs/SPEC.md` (verbatim baseline).
- Establish `docs/` as the **sole authoritative implementation plan** (superseding any harness-private plan artifacts): `AGENTS.md`, `CLAUDE.md`, `docs/STATUS.md`, `docs/ARCHITECTURE.md`, `docs/RESEARCH_NOTES.md`, `docs/adr/README.md`, `.gitignore`.
- Archive independent pre-M1 plan reviews (`docs/IMPLEMENTATION_PLAN_REVIEW.md` from Codex and `docs/PLAN_REVIEW_CLAUDE.md` from Claude) and integrate all accepted findings into `ADR-0004` and the milestone dossiers.
- Lock initial ADRs:
  - `ADR-0001`: Rust & locked scope (no `session-link` code copied; employment-terms check tracked as an open operator item)
  - `ADR-0002`: Harness-agnostic continuity, `M1a`/`M1b` + `M2a`/`M2b` split pauses, & git review workflow
  - `ADR-0003`: Bare short IDs in CLI commands (supersedes `SPEC.md` `#` command syntax; keeps `#` for display; accepts quoted `"#id"`)
  - `ADR-0004`: Broker contracts, hybrid operator threat model + `standard`/`relaxed`/`yolo` guardrails, speaking-session auth & ACLs, `op_id` idempotency, 1-envelope-per-submission (no v1 batching), dispatch barrier, unified short-ID tombstones, non-shell `execve` event commands, 30-day default retention from `M2`, at-most-once `brb --then`, and non-blocking `!callyard brb`
- Create full split milestone dossiers `docs/milestones/{M0,M1a,M1b,M2a,M2b,M3,M4,M5,M6,M7}*.md`.
- Scaffold the Rust 2024 Cargo workspace (all 10 crates compiling with 0 warnings):
  - `callyard-protocol`: `MessageType` (`send` restricted to `1..=3`), `DeliveryStatus` (with validated transition helper including `Claimed → Stored`, `Unknown → Replied`, `HeldDnd → Expired|Stored`), `GuardrailMode` (`Standard`/`Relaxed`/`Yolo`), member-name validation, `parse_short_id`, recipient parsing, wildcard matcher, ANSI/CSI/OSC sanitizer (preserving text after unterminated escapes), Unicode line-break normalization, bidi stripping, `"  | "` continuation-line anti-forgery framing, embedded `--doc` catalog, and unit tests.
  - `callyard-cli`: single binary `callyard` supporting `--doc [topic]`, bare/quoted short IDs on `reply`/`show`, `reply --note`, `send --type 1..=3`, `brb --status`, `config`, `daemon --dangerously-skip-guardrails`, and all locked aliases.
  - Skeleton library crates establishing clean workspace boundaries.
- Create `scripts/verify-milestone.sh` with strict fail-closed gates (`m0`/`m0.2` pass; `m1a`..`m7d` fail until their real deliverables, machine-readable JSON probe verdicts, adapters, tests, and evidence exist).

## Scope OUT (Deferred)
- Go/no-go empirical harness probes (`M1a`) and remaining probes + TS smoke tests (`M1b`)
- Minimal Claude↔Codex core + fake-adapter failure suite + dev installer (`M2a`) and full core + minimal Swift notifier (`M2b`)
- `cmux 2`/`tmux` host adapters, minimal `launchd` agent, and `brb` (`M3`)
- Full Swift notifier, `callyard watch`, DND, open request tracking (`M4`)
- `agy`, `pi`, `omp`, OpenCode adapters (`M5`)
- Full installer, `doctor`, self-check, upgrades, OTel (`M6`)
- Cross-platform & federation (`M7a..d`)

## Task Checklist
- [x] `M0-01`: Copy `plan-for-review.md` verbatim into `docs/SPEC.md` (`SHA-256 3c730d70dcce549f87a061e6312c98c57722a72f6ed80c5fa34ecbe213a7fd3c`).
- [x] `M0-02`: Write continuity docs (`AGENTS.md`, `CLAUDE.md`, `docs/RESEARCH_NOTES.md`, `docs/ARCHITECTURE.md`, `docs/STATUS.md`, `docs/adr/README.md`, `.gitignore`, `adapters/README.md`, `probes/README.md`).
- [x] `M0-03`: Write `docs/adr/0000-template.md` and lock `ADR-0001` through `ADR-0004`.
- [x] `M0-04`: Write split milestone dossiers (`M0`, `M1a`, `M1b`, `M2a`, `M2b`, `M3`–`M7`).
- [x] `M0-05`: Scaffold Cargo workspace (10 crates) with `callyard-protocol` primitives, transition validation, guardrail modes, anti-header-forgery framing, embedded `--doc`, and `callyard` CLI entry point.
- [x] `M0-06`: Write fail-closed `scripts/verify-milestone.sh` (including JSON probe verdict checking for `M1a`/`M1b`) and pass `./scripts/verify-milestone.sh m0.2` with 0 warnings.
- [x] `M0-07`: Complete `M0.1` review fixes and `M0.2` Codex + Claude plan review integration, mark private artifact superseded, commit, tag `milestone/m0.2`, and pause for review.

## Hard Exit Gate
```sh
./scripts/verify-milestone.sh m0.2
```
Must pass with exit code 0 and 0 warnings, AND `./scripts/verify-milestone.sh <m1a..m7d>` must each exit non-zero both cumulatively and in direct per-check isolation.

## Review Packet

- **Review Commands:**
  - `git diff milestone/m0.1..milestone/m0.2` (full Codex + Claude plan revision diff)
  - `git show --stat milestone/m0.2`
- **Tags:** `milestone/m0` → `milestone/m0.1` → `milestone/m0.2`
- **Verification Evidence:**
  - [`docs/evidence/M0/verify-m0.log`](../evidence/M0/verify-m0.log)
  - [`docs/evidence/M0/verify-m0.2-negative-gates.log`](../evidence/M0/verify-m0.2-negative-gates.log)
- **SPEC Integrity:** `docs/SPEC.md` SHA-256 = `3c730d70dcce549f87a061e6312c98c57722a72f6ed80c5fa34ecbe213a7fd3c` (untouched verbatim copy)
- **ADRs Created / Updated:** `ADR-0001`, `ADR-0002`, `ADR-0003`, `ADR-0004`, plus [`docs/adr/README.md`](../adr/README.md)
- **Open Operator Items:**
  - Employment-terms check for a personal successor to `session-link` (tracked in `docs/STATUS.md` and `ADR-0001`).
- **Operator Sign-Off:** `AWAITING_REVIEW`
