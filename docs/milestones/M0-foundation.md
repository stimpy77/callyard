# Milestone M0 — Repo Foundation, Continuity System & Rust Workspace Skeleton

- **Status:** `AWAITING_REVIEW`
- **Spec Step:** Preparation (before Step 1)
- **Predecessor Tag:** *(none — initial milestone)*
- **Target Tag:** `milestone/m0`

## Scope IN
- Import `/tmp/claude-501/s/080328949030/scratchpad/plan-for-review.md` byte-for-byte into `docs/SPEC.md`.
- Establish harness-agnostic continuity & governance docs: `AGENTS.md`, `CLAUDE.md`, `docs/STATUS.md`, `docs/ARCHITECTURE.md`, `docs/RESEARCH_NOTES.md`, `.gitignore`.
- Create ADR template and initial ADRs (`ADR-0001` Rust & locked scope; `ADR-0002` continuity & git review workflow).
- Create full milestone dossiers `docs/milestones/M0..M7.md`.
- Scaffold the Rust 2024 Cargo workspace with all 10 crates compiling cleanly:
  - `callyard-protocol` (core `MessageType`, `DeliveryStatus`, member-name validation, `@name`/`@name@machine`/`@all` recipient parsing, wildcard matcher, ANSI/control-char sanitizer, spec-exact message formatters, embedded `--doc` catalog with 10 unit tests)
  - `callyard-cli` (real binary `callyard` supporting `--doc [topic]`, `--version`, `--help`, and all locked subcommand aliases with 2 unit tests)
  - Skeleton library crates (`callyard-store`, `callyard-daemon`, `callyard-harnesses`, `callyard-hosts`, `callyard-notify`, `callyard-watch`, `callyard-telemetry`, `callyard-bridge`) establishing clean module boundaries.
- Create `scripts/verify-milestone.sh` supporting uniform milestone gate verification.

## Scope OUT (Deferred)
- Live empirical harness probes (`M1`)
- SQLite database, UDS daemon, operator authority gate, Claude/Codex adapters (`M2`)
- `cmux 2`/`tmux` host adapters and `brb` orchestration (`M3`)
- Swift notifier, `callyard watch`, DND, open request tracking (`M4`)
- `agy`, `pi`, `omp`, OpenCode adapters (`M5`)
- Installer, `doctor`, self-check, OTel (`M6`)
- Cross-platform & federation (`M7`)

## Task Checklist
- [x] `M0-01`: Copy `plan-for-review.md` verbatim into `docs/SPEC.md` and verify SHA-256 match (`3c730d70dcce549f87a061e6312c98c57722a72f6ed80c5fa34ecbe213a7fd3c`).
- [x] `M0-02`: Write `AGENTS.md`, `CLAUDE.md`, `docs/RESEARCH_NOTES.md`, `docs/ARCHITECTURE.md`, `docs/STATUS.md`, `.gitignore`, `adapters/README.md`, `probes/README.md`.
- [x] `M0-03`: Write `docs/adr/0000-template.md`, `ADR-0001`, and `ADR-0002`.
- [x] `M0-04`: Write `docs/milestones/M0..M7.md`.
- [x] `M0-05`: Scaffold Cargo workspace (`Cargo.toml` + 10 crates) with real `callyard-protocol` primitives, embedded `--doc` catalog, 12 unit tests, and `callyard` CLI entry point.
- [x] `M0-06`: Write `scripts/verify-milestone.sh` and pass `./scripts/verify-milestone.sh m0` with zero warnings (evidence saved in `docs/evidence/M0/verify-m0.log`).
- [x] `M0-07`: Update `docs/STATUS.md`, fill Review Packet below, commit cleanly, and create annotated tag `milestone/m0`.

## Hard Exit Gate
```sh
./scripts/verify-milestone.sh m0
```
Passed with exit code 0 and zero compiler/clippy/manifest warnings:
1. Continuity files verified non-empty (`AGENTS.md`, `CLAUDE.md`, `docs/SPEC.md`, `docs/STATUS.md`, `docs/ARCHITECTURE.md`, `ADR-0001`, `ADR-0002`).
2. `cargo fmt --all -- --check` — pass.
3. `cargo clippy --workspace --all-targets -- -D warnings` — pass (0 warnings across all 10 crates).
4. `cargo test --workspace` — pass (12/12 unit tests: 10 in `callyard-protocol`, 2 in `callyard-cli`).
5. Embedded `--doc` smoke checks (`--doc`, `--doc type:2`, `--doc brb`) — pass.

## Review Packet

- **Review Command:** `git show --stat milestone/m0`
- **Tag:** `milestone/m0` (initial commit on `main`)
- **Verification Evidence:** [`docs/evidence/M0/verify-m0.log`](../evidence/M0/verify-m0.log)
- **SPEC Integrity:** `docs/SPEC.md` SHA-256 = `3c730d70dcce549f87a061e6312c98c57722a72f6ed80c5fa34ecbe213a7fd3c` (byte-identical to `/tmp/claude-501/s/080328949030/scratchpad/plan-for-review.md`)
- **ADRs Created:**
  - [`docs/adr/0001-rust-and-locked-scope.md`](../adr/0001-rust-and-locked-scope.md)
  - [`docs/adr/0002-milestone-continuity-workflow.md`](../adr/0002-milestone-continuity-workflow.md)
- **Deviations / Notes:**
  - Rust 1.100 enables `cargo::unused_dependencies` and `cargo::unused_workspace_dependencies` by default, so skeleton crates omit unused `[dependencies]` until the milestone that wires them in (keeping `M0` completely warning-free while still compiling/linting/testing all 10 workspace crates).
- **Operator Sign-Off:** `AWAITING_REVIEW`
