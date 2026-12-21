# Callyard — Live Milestone Status

> **Sole authoritative plan:** `docs/` is the single source of truth (superseding any harness-private plan artifacts). Any agent or harness resuming work reads [`AGENTS.md`](../AGENTS.md) → [`docs/adr/README.md`](adr/README.md) → this file → the active dossier under [`docs/milestones/`](milestones/).

## Resume Pointer

- **Active Milestone:** `M1a` — `AWAITING_REVIEW` (Go/No-Go Empirical Probes passed — **GO**; 40 verdicts: 26 `pass`, 5 `fallback_verified`, 6 `candidate_failed`, 3 `known_limitation_signed_off`, 0 `fail`/`blocked`; pause gate per `ADR-0002`)
- **Milestone Tag:** `milestone/m1a` (target tag for this review packet; prior approved tag `milestone/m0.3`)
- **Branch:** `main`
- **Next Concrete Action:** Operator reviews `M1a` (`git diff milestone/m0.3..milestone/m1a`, `ADR-0005`..`ADR-0008`, `docs/PROBE_PLAYBOOK.md`, and `./scripts/verify-milestone.sh m1a && /bin/bash ./scripts/test-verifier.sh`). Once approved, update `M1a` status to `APPROVED` and begin **`M1b`** (`docs/milestones/M1b-remaining-probes.md`).
- **Open Blockers:** Awaiting operator sign-off on `M1a` before starting `M1b`.

## Open Operator Items

- **Employment-terms check (`OPEN`):** Per `docs/SPEC.md` L132 and `ADR-0001`, verify that employment terms allow a personal successor to `session-link` (no `session-link` code is copied in this repo).
- **Apple Developer membership (`DEFERRED → M1b-03`):** Decide after `M1b-03` (`ADR-0011`) tests ad-hoc signed Focus (`timeSensitive`) delivery.

## Milestone Tracker

| ID | Spec Step | Title | Status | Tag | Commit Range | Dossier |
|---|---|---|---|---|---|---|
| `M0` / `M0.3` | Prep | Repo Foundation, Continuity, Revised Plan, Hardened Verifier & Cargo Skeleton | `APPROVED` | `milestone/m0.3` | root..`milestone/m0.3` | [M0-foundation.md](milestones/M0-foundation.md) |
| `M1a` | Step 1a | Go/No-Go Empirical Probes (Joint Transport+Identity, Delivery, Authority, `!callyard`) | `AWAITING_REVIEW` | `milestone/m1a` | `milestone/m0.3`..`milestone/m1a` | [M1a-go-no-go-probes.md](milestones/M1a-go-no-go-probes.md) |
| `M1b` | Step 1b | Remaining Probes (Subagents, Hooks, Guidance Order, `/clear`, Focus & TS Smoke) | `NOT_STARTED` | — | — | [M1b-remaining-probes.md](milestones/M1b-remaining-probes.md) |
| `M2a` | Step 2a | Minimal Core, Fake-Adapter Crash Suite, Retention Sweep, `confirm`, Dev Installer & Claude↔Codex | `NOT_STARTED` | — | — | [M2a-minimal-claude-codex.md](milestones/M2a-minimal-claude-codex.md) |
| `M2b` | Step 2b | Full Core, Fan-Out, Join Events, Pause, Reclaim & Minimal Notifier | `NOT_STARTED` | — | — | [M2b-full-core-events-notifier.md](milestones/M2b-full-core-events-notifier.md) |
| `M3` | Step 3 | Terminal Hosts (`cmux 2`, `tmux`, plain), Minimal `launchd` & Restarts/`brb` | `NOT_STARTED` | — | — | [M3-hosts-and-restarts.md](milestones/M3-hosts-and-restarts.md) |
| `M4` | Step 4 | Full Alerts, Swift Notifier, `watch`, DND Overlap & Open Requests (`owed`) | `NOT_STARTED` | — | — | [M4-alerts-and-watch.md](milestones/M4-alerts-and-watch.md) |
| `M5` | Step 5 | `agy`, `pi`, `omp` & OpenCode Adapters (Full Matrix + `tsc`) | `NOT_STARTED` | — | — | [M5-agy-pi-omp-opencode.md](milestones/M5-agy-pi-omp-opencode.md) |
| `M6` | Step 6 | Full Installer, Self-Check, `doctor`, Upgrades, Retention & OTel | `NOT_STARTED` | — | — | [M6-packaging-doctor-otel.md](milestones/M6-packaging-doctor-otel.md) |
| `M7` | Step 7 | Linux (`M7a`), LAN Bridge (`M7b`), Windows (`M7c`) & A2A Bridge (`M7d`) | `NOT_STARTED` | — | — | [M7-cross-platform-federation.md](milestones/M7-cross-platform-federation.md) |

## Accepted ADRs (See [`docs/adr/README.md`](adr/README.md) for `SPEC.md` Override Map)

| ADR | Title | Status |
|---|---|---|
| [ADR-0001](adr/0001-rust-and-locked-scope.md) | Rust Implementation & Locked Scope Decisions | `ACCEPTED` |
| [ADR-0002](adr/0002-milestone-continuity-workflow.md) | Harness-Agnostic Continuity & Per-Milestone Git Review Workflow | `ACCEPTED` |
| [ADR-0003](adr/0003-bare-short-ids-in-commands.md) | Bare Short IDs in CLI Commands (Supersedes SPEC `#` Command Syntax) | `ACCEPTED` |
| [ADR-0004](adr/0004-broker-contracts-threat-model-and-brb-semantics.md) | Broker Contracts, Hybrid Operator Threat Model, Bounded YOLO & `brb` Semantics | `ACCEPTED` |
| [ADR-0005](adr/0005-sandbox-ipc-transports.md) | Sandbox-Compatible IPC Transports & Socket Directory Hygiene | `ACCEPTED` |
| [ADR-0006](adr/0006-delivery-routes-and-ack-semantics.md) | Live Delivery Routes, Idle Restoration & Acknowledgement Semantics | `ACCEPTED` |
| [ADR-0007](adr/0007-operator-authority-and-isolation.md) | Hybrid Operator Authority, `!callyard` Distinguishability & Per-Mode Isolation Audit | `ACCEPTED` |
| [ADR-0008](adr/0008-speaking-session-auth.md) | Speaking-Session Caller↔Attachment Authentication Binding | `ACCEPTED` |

## Archived Pre-M1 Reviews

- Plan reviews (`M0.1` → `M0.2`): [`docs/IMPLEMENTATION_PLAN_REVIEW.md`](IMPLEMENTATION_PLAN_REVIEW.md) (Codex) & [`docs/PLAN_REVIEW_CLAUDE.md`](PLAN_REVIEW_CLAUDE.md) (Claude)
- `M0.2` implementation & plan reviews (`M0.2` → `M0.3`): [`docs/M0_2_REVIEW.md`](M0_2_REVIEW.md) (Codex) & [`docs/M0_2_REVIEW_CLAUDE.md`](M0_2_REVIEW_CLAUDE.md) (Claude)
