# ADR-0002: Harness-Agnostic Continuity & Per-Milestone Git Review Workflow

- **Status:** `ACCEPTED`
- **Date:** 2026-12-18 (amended in `M0.2`)
- **Milestone:** `M0` / `M0.2`

## Context

Callyard spans multiple milestones across Rust, Swift, TypeScript, and six coding harnesses. Implementation may be resumed by **any** agent or harness (Claude Code, Codex, `agy`, `pi`, `omp`, OpenCode), and the operator wants explicit progress tracking, clean per-milestone review, and early go/no-go checkpoints during empirical qualification (`M1`) and core bring-up (`M2`).

## Decision

1. **Single authoritative in-repo plan:**
   - The `docs/` tree (`docs/STATUS.md`, `docs/adr/README.md`, `docs/ARCHITECTURE.md`, `docs/milestones/*.md`, and `docs/SPEC.md`) is the **sole authoritative implementation plan**. Any harness-private plan artifact is superseded once the repo is initialized.
   - `AGENTS.md` (and `CLAUDE.md` containing `@AGENTS.md`) directs every agent to `docs/STATUS.md` → `docs/adr/README.md` → active `docs/milestones/*.md`.
   - `docs/SPEC.md` holds a verbatim, reboot-safe copy of `plan-for-review.md`; `docs/adr/README.md` lists every ADR overriding it.
2. **Milestone pacing & split gates (`M0.2` revision):**
   - `M1` is split into **`M1a`** (go/no-go empirical probes: sandbox transports, Claude/Codex/`agy` delivery, operator authority/isolation audit, speaking-session auth) and **`M1b`** (remaining probes: subagents/hooks/guidance, `/clear` lineage, Focus alerts, and `pi`/`omp`/`opencode` delivery smoke tests).
   - `M2` is split into **`M2a`** (minimal Claude↔Codex end-to-end + deterministic fake-adapter failure suite + reversible dev installer) and **`M2b`** (full core, fan-out/`@all`, join events, `pause`, reclaim, safe event commands, minimal Swift notifier, and ≥3-root interactive matrix).
   - Each milestone dossier declares Scope IN, Scope OUT, stable task IDs, hard exit gates, and a **Review Packet** populated upon completion.
   - Reproducible verification output and machine-readable probe results live under `docs/evidence/M<n>/`.
3. **Git tagging & pause cadence:**
   - Each completed milestone passes `./scripts/verify-milestone.sh <mN>`, commits cleanly, and receives an annotated git tag (`milestone/m0`, `milestone/m0.1`, `milestone/m0.2`, `milestone/m1a`, `milestone/m1b`, `milestone/m2a`, `milestone/m2b`, `milestone/m3`..`milestone/m6`, `milestone/m7a`..`m7d`).
   - **Execution pauses after every milestone** for operator review (`git diff milestone/<prev>..milestone/<curr>` + Review Packet) before starting the next milestone.

## Consequences

- Any harness can resume accurately in under a minute without relying on chat history or private scratchpads.
- Go/no-go risks surface at `M1a` and first live agent-to-agent messaging lands early at `M2a`.
- Every milestone's exact diff, machine-checked evidence, and scope boundaries stay permanently inspectable in git history.
