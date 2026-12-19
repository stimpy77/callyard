# Milestone M0 — Repo Foundation, Continuity System & Rust Workspace Skeleton

- **Status:** `AWAITING_REVIEW` (`M0.1` review follow-up applied)
- **Spec Step:** Preparation (before Step 1)
- **Predecessor Tag:** `milestone/m0` (initial commit)
- **Target Tag:** `milestone/m0.1`

## Scope IN
- Import `/tmp/claude-501/s/080328949030/scratchpad/plan-for-review.md` byte-for-byte into `docs/SPEC.md`.
- Establish harness-agnostic continuity & governance docs: `AGENTS.md`, `CLAUDE.md`, `docs/STATUS.md`, `docs/ARCHITECTURE.md`, `docs/RESEARCH_NOTES.md`, `.gitignore`.
- Create ADR template and initial ADRs:
  - `ADR-0001`: Rust & locked scope (no `session-link` code copied; employment-terms check tracked as an open operator item)
  - `ADR-0002`: Harness-agnostic continuity & git review workflow
  - `ADR-0003`: Bare short IDs in CLI commands (supersedes `SPEC.md` `#` command syntax; keeps `#` for display; accepts quoted `"#id"`)
- Create full milestone dossiers `docs/milestones/M0..M7.md`.
- Scaffold the Rust 2024 Cargo workspace with all 10 crates compiling cleanly:
  - `callyard-protocol`: `MessageType` (`send` restricted to `1..=3`), `DeliveryStatus`, member-name validation, `parse_short_id` (bare & optional `#`), recipient parsing, wildcard matcher, ANSI/CSI/OSC sanitizer (preserving text after unterminated escapes), Unicode line-separator normalization (`\r\n`, `\r`, `U+0085`, `U+2028`, `U+2029`), bidi control stripping, `"  | "` continuation-line anti-forgery framing, embedded `--doc` catalog, and unit tests.
  - `callyard-cli`: single binary `callyard` supporting `--doc [topic]`, `--version`, `--help`, bare/quoted short IDs on `reply`/`show`, `reply --note`, `send --type 1..=3`, and all locked subcommand aliases.
  - Skeleton library crates (`callyard-store`, `callyard-daemon`, `callyard-harnesses`, `callyard-hosts`, `callyard-notify`, `callyard-watch`, `callyard-telemetry`, `callyard-bridge`).
- Create `scripts/verify-milestone.sh` with strict per-milestone gates (`m0` passes; `m1`..`m7d` fail until their real deliverables, adapters, tests, and evidence exist).

## Scope OUT (Deferred)
- Live empirical harness probes (`M1`)
- SQLite database, UDS daemon, positive-proof operator authority gate, Claude/Codex adapters (`M2`)
- `cmux 2`/`tmux` host adapters and `brb` orchestration (`M3`)
- Swift notifier, `callyard watch`, DND, open request tracking (`M4`)
- `agy`, `pi`, `omp`, OpenCode adapters (`M5`)
- Installer, `doctor`, self-check, OTel (`M6`)
- Cross-platform & federation (`M7`)

## Task Checklist
- [x] `M0-01`: Copy `plan-for-review.md` verbatim into `docs/SPEC.md` and verify SHA-256 match (`3c730d70dcce549f87a061e6312c98c57722a72f6ed80c5fa34ecbe213a7fd3c`).
- [x] `M0-02`: Write `AGENTS.md`, `CLAUDE.md`, `docs/RESEARCH_NOTES.md`, `docs/ARCHITECTURE.md`, `docs/STATUS.md`, `.gitignore`, `adapters/README.md`, `probes/README.md`.
- [x] `M0-03`: Write `docs/adr/0000-template.md`, `ADR-0001`, `ADR-0002`, and `ADR-0003`.
- [x] `M0-04`: Write `docs/milestones/M0..M7.md`.
- [x] `M0-05`: Scaffold Cargo workspace (`Cargo.toml` + 10 crates) with `callyard-protocol` primitives, anti-header-forgery framing, embedded `--doc` catalog, and `callyard` CLI entry point.
- [x] `M0-06`: Write `scripts/verify-milestone.sh` (strict fail-closed gates for `m1..m7d`) and pass `./scripts/verify-milestone.sh m0` with zero warnings.
- [x] `M0-07`: Apply all 7 `M0` review fixes (bare IDs + `ADR-0003`, anti-header-forgery + Unicode line breaks/bidi + unterminated CSI/OSC, strict `verify-milestone.sh`, `M1-04` positive-proof operator terminal + bypass probes, `reply --note`, `send --type 1..=3`, `M2-08` interactive sessions, relabeled `RESEARCH_NOTES.md`, "no `session-link` code copied" + open employment-terms check), tag `milestone/m0.1`, and pause.

## Hard Exit Gate
```sh
./scripts/verify-milestone.sh m0
```
Must pass with exit code 0 and zero warnings, AND `./scripts/verify-milestone.sh <m1..m7d>` must each exit non-zero on the `M0.1` skeleton.

## Review Packet

- **Review Commands:**
  - `git diff milestone/m0..milestone/m0.1` (exact review follow-up diff)
  - `git show --stat milestone/m0.1`
- **Tags:** `milestone/m0` → `milestone/m0.1`
- **Verification Evidence:**
  - [`docs/evidence/M0/verify-m0.log`](../evidence/M0/verify-m0.log)
  - [`docs/evidence/M0/verify-m0.1-negative-gates.log`](../evidence/M0/verify-m0.1-negative-gates.log) (proving `m1`..`m7d` all fail on `M0.1`)
- **SPEC Integrity:** `docs/SPEC.md` SHA-256 = `3c730d70dcce549f87a061e6312c98c57722a72f6ed80c5fa34ecbe213a7fd3c` (untouched verbatim copy of `plan-for-review.md`)
- **ADRs Created:**
  - [`docs/adr/0001-rust-and-locked-scope.md`](../adr/0001-rust-and-locked-scope.md)
  - [`docs/adr/0002-milestone-continuity-workflow.md`](../adr/0002-milestone-continuity-workflow.md)
  - [`docs/adr/0003-bare-short-ids-in-commands.md`](../adr/0003-bare-short-ids-in-commands.md)
- **Open Operator Items:**
  - Employment-terms check for a personal successor to `session-link` (tracked in `docs/STATUS.md` and `ADR-0001`).
- **Operator Sign-Off:** `AWAITING_REVIEW`
