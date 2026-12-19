# ADR-0002: Harness-Agnostic Continuity & Per-Milestone Git Review Workflow

- **Status:** `ACCEPTED`
- **Date:** 2026-12-18
- **Milestone:** `M0`

## Context

Callyard spans 8 milestones (`M0`–`M7`) across Rust, Swift, TypeScript, and six different coding harnesses. Implementation may be resumed by **any** agent or harness (Claude Code, Codex, `agy`, `pi`, `omp`, OpenCode), and the operator wants explicit progress tracking and clean, auditable review of every prior milestone's scope.

## Decision

1. **Universal in-repo entrypoints:**
   - `AGENTS.md` (and `CLAUDE.md` containing `@AGENTS.md`) points every agent to `docs/STATUS.md` → active `docs/milestones/M<n>-*.md` → `docs/adr/`.
   - `docs/SPEC.md` holds a verbatim, reboot-safe copy of `plan-for-review.md`.
2. **Milestone dossiers & Review Packets:**
   - Each milestone (`M0`–`M7`) has a dedicated file in `docs/milestones/` declaring Scope IN, Scope OUT, stable task IDs (`M<n>-01`, …), hard exit gates, and a **Review Packet** populated upon completion.
   - Reproducible verification output and live probe results are stored durably in `docs/evidence/M<n>/`.
3. **Git tagging & pause cadence:**
   - Each completed milestone passes `./scripts/verify-milestone.sh m<n>`, commits cleanly, and receives an annotated git tag `milestone/m<n>` (or `milestone/m7a`..`m7d` for M7 sub-milestones).
   - **Execution pauses after every milestone** for operator review (`git diff milestone/m<n-1>..milestone/m<n>` + Review Packet) before starting the next milestone.

## Consequences

- Any harness can resume accurately in < 60 seconds without relying on chat history or private scratchpads.
- Every milestone's exact code diff, test evidence, and explicit scope boundaries remain permanently inspectable in git history.
