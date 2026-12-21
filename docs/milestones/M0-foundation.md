# Milestone M0 — Repo Foundation, Continuity System & Rust Workspace Skeleton

- **Status:** `APPROVED` (`M0.3` signed off by operator along with bounded local `yolo` split in `ADR-0004`)
- **Spec Step:** Preparation (before Step 1a)
- **Predecessor Tags:** `milestone/m0`, `milestone/m0.1`, `milestone/m0.2`
- **Target Tag:** `milestone/m0.3`

## Scope IN
- Import `/tmp/claude-501/s/080328949030/scratchpad/plan-for-review.md` byte-for-byte into `docs/SPEC.md` (verbatim baseline; exact SHA-256 verified by gate).
- Establish `docs/` as the **sole authoritative implementation plan** (`AGENTS.md`, `CLAUDE.md`, `docs/STATUS.md`, `docs/ARCHITECTURE.md`, `docs/RESEARCH_NOTES.md`, `docs/adr/README.md`, `.gitignore`).
- Archive all four independent pre-M1 reviews (`IMPLEMENTATION_PLAN_REVIEW.md`, `PLAN_REVIEW_CLAUDE.md`, `M0_2_REVIEW.md`, `M0_2_REVIEW_CLAUDE.md`) and lock `ADR-0001` through `ADR-0004` (including the bounded local `yolo` permissions table and cold-start daemon verification rules).
- Create full split milestone dossiers `docs/milestones/{M0,M1a,M1b,M2a,M2b,M3,M4,M5,M6,M7}*.md`.
- Scaffold the Rust 2024 Cargo workspace (10 crates compiling with 0 warnings, compatible with Rust 1.85 MSRV):
  - `callyard-protocol`: numeric `MessageType` (`1..=6`, `send` limited to `1..=3`), `DeliveryStatus` + orthogonal `HoldFlags`, `GuardrailMode`, alphanumeric-start `parse_short_id`, fixed `wildcard_matches` (with exhaustive reference-matcher test), strict rendered 2 KiB anti-header-forgery formatter (capped recipient lists & join descriptions), invisible/Unicode-tag sanitizer preserving emoji ZWJ/ZWNJ, agent-attributed `yolo` `brb` formatter, and embedded `--doc` catalog.
  - `callyard-cli`: single binary `callyard` supporting `--doc [topic]` (mutually exclusive with subcommands, quiet on `BrokenPipe`), leading-hyphen bodies/notes without breaking `--type`, conflicting-flag guards on `brb`, typed `config`, required `alert`/`describe` args, `resume --include-dnd`, outside-terminal `--session`/`--for` targets, `callyard op`, `callyard confirm`, and all locked aliases.
  - Skeleton library crates establishing clean workspace boundaries.
- Harden `scripts/verify-milestone.sh` (strict required `M1a`/`M1b` probe matrices, path-scoped evidence, orphan rejection, Claude idle stop rule, executed non-ignored test checks, structured live-test JSON verdicts for `M2a`+, `SPEC.md` SHA-256 verification, and evidence path-redaction check) plus `scripts/test-verifier.sh` proving one complete synthetic passing fixture and rejecting every adversarial mutation.

## Scope OUT (Deferred)
- Go/no-go empirical harness probes (`M1a`) and remaining probes + TS smoke tests (`M1b`)
- Minimal Claude↔Codex core + fake-adapter failure suite + retention sweep + `confirm` + dev installer (`M2a`) and full core + minimal Swift notifier (`M2b`)
- `cmux 2`/`tmux` host adapters, minimal `launchd` agent, and `brb` (`M3`)
- Full Swift notifier, `callyard watch`, DND overlap, open request tracking (`M4`)
- `agy`, `pi`, `omp`, OpenCode adapters (`M5`)
- Full installer, `doctor`, self-check, upgrades, OTel (`M6`)
- Cross-platform & federation (`M7a..d`)

## Task Checklist
- [x] `M0-01`: Copy `plan-for-review.md` verbatim into `docs/SPEC.md` (`SHA-256 3c730d70dcce549f87a061e6312c98c57722a72f6ed80c5fa34ecbe213a7fd3c`).
- [x] `M0-02`: Write continuity docs (`AGENTS.md`, `CLAUDE.md`, `docs/RESEARCH_NOTES.md`, `docs/ARCHITECTURE.md`, `docs/STATUS.md`, `docs/adr/README.md`, `.gitignore`, `adapters/README.md`, `probes/README.md`).
- [x] `M0-03`: Write `docs/adr/0000-template.md` and lock `ADR-0001` through `ADR-0004`.
- [x] `M0-04`: Write split milestone dossiers (`M0`, `M1a`, `M1b`, `M2a`, `M2b`, `M3`–`M7`).
- [x] `M0-05`: Scaffold Cargo workspace (10 crates) with `callyard-protocol` primitives, Rust 1.85 compatibility, numeric `MessageType`, orthogonal `HoldFlags`, strict 2 KiB framing, invisible-char stripping, `wildcard_matches` fix, and `callyard` CLI entry point.
- [x] `M0-06`: Harden `scripts/verify-milestone.sh`, add `scripts/test-verifier.sh` regression suite, redact home paths in committed evidence logs, and pass both `./scripts/verify-milestone.sh m0.3` and `./scripts/test-verifier.sh`.
- [x] `M0-07`: Complete `M0.1`, `M0.2`, and `M0.3` review hardening passes, commit cleanly, tag `milestone/m0.3`, and pause for operator sign-off before `M1a`.

## Hard Exit Gate
```sh
./scripts/verify-milestone.sh m0.3
./scripts/test-verifier.sh
```
Must pass with exit code 0, 0 warnings, 0 ignored tests, intact `docs/SPEC.md` SHA-256, zero raw `/Users/<user>/` paths in `docs/evidence/`, and all verifier regression mutations turning red while the synthetic complete fixture passes.

## Review Packet

- **Review Commands:**
  - `git diff milestone/m0.2..milestone/m0.3`
  - `git show --stat milestone/m0.3`
  - `./scripts/verify-milestone.sh m0.3 && ./scripts/test-verifier.sh`
- **Tags:** `milestone/m0` → `milestone/m0.1` → `milestone/m0.2` → `milestone/m0.3`
- **Verification Evidence:**
  - [`docs/evidence/M0/verify-m0.log`](../evidence/M0/verify-m0.log) (path-normalized)
  - [`docs/evidence/M0/verify-m0.3-verifier-regression.log`](../evidence/M0/verify-m0.3-verifier-regression.log)
- **SPEC Integrity:** `docs/SPEC.md` SHA-256 = `3c730d70dcce549f87a061e6312c98c57722a72f6ed80c5fa34ecbe213a7fd3c` (asserted automatically by verifier)
- **ADRs Locked:** `ADR-0001`, `ADR-0002`, `ADR-0003`, `ADR-0004`, plus [`docs/adr/README.md`](../adr/README.md)
- **Open Operator Items:**
  - Employment-terms check for a personal successor to `session-link` (`docs/STATUS.md` & `ADR-0001`).
- **Operator Sign-Off:** `APPROVED` (2026-12-19)
