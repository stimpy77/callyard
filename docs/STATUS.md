# Callyard — Live Milestone Status

> **Any agent or harness resuming work:** Read [`AGENTS.md`](../AGENTS.md), check the **Resume Pointer** below, then open the active milestone dossier under [`docs/milestones/`](milestones/).

## Resume Pointer

- **Active Milestone:** `M0.1` — `AWAITING_REVIEW` (M0 review follow-up; pause gate per `ADR-0002`)
- **Last Completed Tag:** `milestone/m0.1`
- **Branch:** `main`
- **Next Concrete Action:** Operator reviews `M0.1` (`git diff milestone/m0..milestone/m0.1` and [`docs/milestones/M0-foundation.md`](milestones/M0-foundation.md)). Once approved, update `M0` status to `APPROVED` and begin **`M1`** (`docs/milestones/M1-risky-assumptions.md`), starting with `M1-01` (sandbox UDS reachability probe across `agy`, Codex, and Claude Code).
- **Open Blockers:** Awaiting operator sign-off on `M0.1` before starting `M1`.

## Open Operator Items

- **Employment-terms check (`OPEN`):** Per `docs/SPEC.md` L132 and `ADR-0001`, verify that employment terms allow a personal successor to `session-link` (no `session-link` code is copied in this repo).
- **Apple Developer membership (`DEFERRED → M1-08`):** Decide after `M1` probe #8 (`ADR-0009`) tests ad-hoc signed Focus (`timeSensitive`) delivery.

## Milestone Tracker

| ID | Spec Step | Title | Status | Tag | Commit Range | Dossier |
|---|---|---|---|---|---|---|
| `M0` / `M0.1` | Prep | Repo Foundation, Continuity & Cargo Skeleton | `AWAITING_REVIEW` | `milestone/m0.1` | root..`milestone/m0.1` | [M0-foundation.md](milestones/M0-foundation.md) |
| `M1` | Step 1 | Empirical Qualification of Risky Assumptions | `NOT_STARTED` | — | — | [M1-risky-assumptions.md](milestones/M1-risky-assumptions.md) |
| `M2` | Step 2 | Core Broker, Join Events & Claude↔Codex | `NOT_STARTED` | — | — | [M2-core-claude-codex.md](milestones/M2-core-claude-codex.md) |
| `M3` | Step 3 | Terminal Hosts (`cmux 2`, `tmux`, plain) & Restarts/`brb` | `NOT_STARTED` | — | — | [M3-hosts-and-restarts.md](milestones/M3-hosts-and-restarts.md) |
| `M4` | Step 4 | Alerts, Swift Notifier, `watch`, DND & Open Requests | `NOT_STARTED` | — | — | [M4-alerts-and-watch.md](milestones/M4-alerts-and-watch.md) |
| `M5` | Step 5 | `agy`, `pi`, `omp` & OpenCode Adapters | `NOT_STARTED` | — | — | [M5-agy-pi-omp-opencode.md](milestones/M5-agy-pi-omp-opencode.md) |
| `M6` | Step 6 | Installer, Self-Check, `doctor`, Upgrades & OTel | `NOT_STARTED` | — | — | [M6-packaging-doctor-otel.md](milestones/M6-packaging-doctor-otel.md) |
| `M7` | Step 7 | Linux, LAN Bridge, Windows & A2A Internet Bridge | `NOT_STARTED` | — | — | [M7-cross-platform-federation.md](milestones/M7-cross-platform-federation.md) |

## Locked ADRs

| ADR | Title | Status |
|---|---|---|
| [ADR-0001](adr/0001-rust-and-locked-scope.md) | Rust Implementation & Locked Scope Decisions | `ACCEPTED` |
| [ADR-0002](adr/0002-milestone-continuity-workflow.md) | Harness-Agnostic Continuity & Per-Milestone Git Review Workflow | `ACCEPTED` |
| [ADR-0003](adr/0003-bare-short-ids-in-commands.md) | Bare Short IDs in CLI Commands (Supersedes SPEC `#` Command Syntax) | `ACCEPTED` |
