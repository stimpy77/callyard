# Callyard — Live Milestone Status

> **Sole authoritative plan:** `docs/` is the single source of truth (superseding any harness-private plan artifacts). Any agent or harness resuming work reads [`AGENTS.md`](../AGENTS.md) → [`docs/adr/README.md`](adr/README.md) → this file → the active dossier under [`docs/milestones/`](milestones/).

## Resume Pointer

- **Active Milestone:** `M6` — `PENDING_REVIEW` (Full Installer, Self-Check, `doctor`, Clean Uninstall, Upgrades, Retention & OTel)
- **Milestone Tag:** `milestone/m6` (awaiting operator sign-off before starting `M7` or post-`M6` branding polish)
- **Branch:** `main`
- **Next Concrete Action:** Operator reviews [`docs/milestones/M6-packaging-doctor-otel.md`](milestones/M6-packaging-doctor-otel.md) Review Packet and approves proceeding to post-`M6` open-source README/logo/website polish or **`M7` — Cross-Platform & Federation** ([`docs/milestones/M7-cross-platform-federation.md`](milestones/M7-cross-platform-federation.md)).
- **Open Blockers:** None (`verify-milestone.sh m6` passes cumulatively `m0..m6`, `test-verifier.sh` passes, and all 9H/17M/11L cross-vendor Opus audit findings are resolved).

## Open Operator Items

- **Companion foreground OS key-window focus & IME manual spot-check (`OPEN` for `M4.5a` sign-off):** Automated Case 2 launches `CallyardCompanion.app` in the background (`open -n -g -a`) so it never steals desktop focus; during interactive `M4.5a` review, click into Companion's Operator Mail Composer and verify foreground macOS key-window focus and live IME input before starting `M4.5b`.
- **Employment-terms check (`OPEN`):** Per `docs/SPEC.md` L132 and `ADR-0001`, verify that employment terms allow a personal successor to `session-link` (no `session-link` code is copied in this repo).
- **Leftover probe `agy` `.db` cleanup (`RESOLVED FOR M5+ — probes/m5/_common.py`):** Implemented `.db`-aware `safe_clean_agy_conversations()` + `10/10` unit tests in [`probes/m5/_common.py`](../probes/m5/_common.py) and [`probes/m5/test_common.py`](../probes/m5/test_common.py) (preserving frozen `probes/m1b/` immutability); verified `agy_db_safe_cleanup_all_zero: true` and `agy_preexisting_conversations_intact: true` in `M5` live matrix. The `6` historical pre-M5 dev-run `.db` files (`07c78bfc`, `544e3de2`, `10d090df`, `1c4190ac`, `37c89088`, `77b6a665`) remain untouched pending any operator cleanup decision.
- **Post-`M6` Open-Source Launch & Branding Polish (`PLANNED`):** Once `M6` (`install`/`doctor`/self-check) lands, revamp `README.md` with a thoughtful logo, fresh screenshots, a lighthearted "25 Rounds of Dual-Vendor Adversarial Hardening" credibility section, and a free static landing site (e.g., Cloudflare Pages / GitHub Pages) initially on `callyard.headsense.net` (or `headsense.net/callyard`) before picking a dedicated cheap TLD.
- **Apple Developer membership (`RESOLVED — NOT REQUIRED` per `ADR-0011`):** `M1b-03` (`docs/evidence/M1b/03-focus-alerts.md`, run `m1b03-1797883760-88f265f9`) empirically confirmed that ad-hoc signing + Focus **Allowed Apps** on an urgent-dedicated `CallyardNotifier.app` (installed outside `/tmp`, verified by controlled same-bundle literal `/tmp` A/B) delivers live Focus breakthrough (`interruptionSuppression: none`, `shouldPresent: true`, `effectiveStyle: banner`, `hasSound: true`, `focus_allowed_is_muted: null`, post-delivery `operator_audible_confirmed_post_delivery: true` bound to `cy-m1b03-focus-allowed-1797884135` with verified UTC chronology and request-bound daemon logs) at `$0/yr`, plus live paired `NSSound` fallback during denied Focus, while keeping an optional untested `$99/yr` Developer ID `.timeSensitive` upgrade path preserved in code.

## Milestone Tracker

| ID | Spec Step | Title | Status | Tag | Commit Range | Dossier |
|---|---|---|---|---|---|---|
| `M0` / `M0.3` | Prep | Repo Foundation, Continuity, Revised Plan, Hardened Verifier & Cargo Skeleton | `APPROVED` | `milestone/m0.3` | root..`milestone/m0.3` | [M0-foundation.md](milestones/M0-foundation.md) |
| `M1a` | Step 1a | Go/No-Go Empirical Probes (Joint Transport+Identity, Delivery, Authority, `!callyard`) | `APPROVED` | `milestone/m1a` | `milestone/m0.3`..`milestone/m1a` | [M1a-go-no-go-probes.md](milestones/M1a-go-no-go-probes.md) |
| `M1b` | Step 1b | Remaining Probes (Subagents, Hooks, Guidance Order, `/clear`, Focus & TS Smoke) | `APPROVED` | `milestone/m1b` | `milestone/m1a`..`milestone/m1b` | [M1b-remaining-probes.md](milestones/M1b-remaining-probes.md) |
| `M2a` | Step 2a | Minimal Core, Fake-Adapter Crash Suite, Retention Sweep, `confirm`, Dev Installer & Claude↔Codex | `APPROVED` | `milestone/m2a` | `milestone/m1b`..`milestone/m2a` | [M2a-minimal-claude-codex.md](milestones/M2a-minimal-claude-codex.md) |
| `M2b` | Step 2b | Full Core, Fan-Out, Join Events, Pause, Reclaim & Minimal Notifier | `APPROVED` | `milestone/m2b` | `milestone/m2a`..`milestone/m2b` | [M2b-full-core-events-notifier.md](milestones/M2b-full-core-events-notifier.md) |
| `M3` | Step 3 | Terminal Hosts (`cmux 2`, `rex`, `tmux`, plain), Minimal `launchd` & Restarts/`brb` | `APPROVED` | `milestone/m3` | `milestone/m2b`..`milestone/m3` | [M3-hosts-and-restarts.md](milestones/M3-hosts-and-restarts.md) |
| `M4` | Step 4 | Full Alerts, Swift Notifier, `watch`, DND Overlap & Open Requests (`owed`) | `APPROVED` | `milestone/m4` | `milestone/m3`..`milestone/m4` | [M4-alerts-and-watch.md](milestones/M4-alerts-and-watch.md) |
| *Checkpoint* | *Post-`M4` Aside* | *Formal Midpoint Review resolved: Companion Sidebar + Menu Bar formalized in [`ADR-0012`](adr/0012-companion-sidebar-menubar-and-groups.md) & [`SIDEBAR_DESIGN_SPEC.md`](SIDEBAR_DESIGN_SPEC.md) (`M4.5a`/`M4.5b`)* | `COMPLETED` | — | — | [SIDEBAR_DESIGN_SPEC.md](SIDEBAR_DESIGN_SPEC.md) |
| `M4.5a` | Step 4.5a | Core Hierarchical Groups (`V5`→`V6`), Operator Mailbox & Companion Sidebar / OS Menu Bar App (Phase A: `gpui-kit` Precision HUD UI, GUI Preferences, `Attention`, Composer, Inspector, 120Hz 2D Metal Traffic Canvas) | `APPROVED` | `milestone/m4.5a` | `milestone/m4`..`milestone/m4.5a` | [M4.5a-companion-core-ui-and-groups.md](milestones/M4.5a-companion-core-ui-and-groups.md) |
| `M4.5b` | Step 4.5b | Magnetic Host Docking, `~14px` Edge Sliver, Lockstep Split-Divider, Vorssaint-Plus Layouts & Deep Focus (Phase B) | `APPROVED` | `milestone/m4.5b` | `milestone/m4.5a`..`milestone/m4.5b` | [M4.5b-magnetic-docking-and-layouts.md](milestones/M4.5b-magnetic-docking-and-layouts.md) |
| `M5` | Step 5 | `agy`, `pi`, `omp` & OpenCode Adapters (Full 6-Harness Matrix + `tsc` + 25-Round Audit + R25 Fixes) | `APPROVED` | `milestone/m5` | `milestone/m4.5b`..`milestone/m5` | [M5-agy-pi-omp-opencode.md](milestones/M5-agy-pi-omp-opencode.md) |
| `M5.5` | Step 5.5 | Devin CLI (`devin 3000.18.13`) Empirical Qualification, `ADR-0013` & Production Adapter | `APPROVED` | `milestone/m5.5` | `milestone/m5`..`milestone/m5.5` | [M5.5-devin-cli.md](milestones/M5.5-devin-cli.md) |
| `M6` | Step 6 | Full Installer (`install`/`uninstall`), Self-Check, `doctor`, True V5 Upgrades/`N-1`, Retention/`purge` & Opt-In OTel | `PENDING_REVIEW` | `milestone/m6` | `milestone/m5.5`..`milestone/m6` | [M6-packaging-doctor-otel.md](milestones/M6-packaging-doctor-otel.md) |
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
| [ADR-0009](adr/0009-subagents-hooks-and-compaction-guidance.md) | Subagent Discrimination, Hook Correlation, Unjoined Overhead & Post-Compaction Guidance Ordering | `ACCEPTED` |
| [ADR-0010](adr/0010-clear-lineage-and-attachment-liveness.md) | `/clear` Predecessor Lineage & Attachment-Based Reclaim Liveness | `ACCEPTED` |
| [ADR-0011](adr/0011-macos-focus-notifications-and-signing.md) | macOS Focus Notifications, Ad-Hoc Signing, `timeSensitive` & `Sosumi` Audio Policy | `ACCEPTED` |
| [ADR-0012](adr/0012-companion-sidebar-menubar-and-groups.md) | Companion Sidebar App, OS Menu Bar Residency, Hierarchical Groups & Cross-Platform UI Architecture | `ACCEPTED` |
| [ADR-0013](adr/0013-devin-cli-qualification-and-adapter.md) | Devin CLI (`devin`) Empirical Qualification & Production Adapter | `ACCEPTED` |

## Archived Pre-M1 Reviews

- Plan reviews (`M0.1` → `M0.2`): [`docs/IMPLEMENTATION_PLAN_REVIEW.md`](IMPLEMENTATION_PLAN_REVIEW.md) (Codex) & [`docs/PLAN_REVIEW_CLAUDE.md`](PLAN_REVIEW_CLAUDE.md) (Claude)
- `M0.2` implementation & plan reviews (`M0.2` → `M0.3`): [`docs/M0_2_REVIEW.md`](M0_2_REVIEW.md) (Codex) & [`docs/M0_2_REVIEW_CLAUDE.md`](M0_2_REVIEW_CLAUDE.md) (Claude)
