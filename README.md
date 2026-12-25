# Callyard (`cyrd`)

> **Work in Progress** — Live build-status README tracking Callyard's milestones, qualified harnesses, architecture decisions, and verification gates. *(Scheduled for a full branded adoption-ready rewrite once core end-to-end workflows are working well-ish — see the Post-`M4` checkpoint.)*

Callyard is a local, crash-safe, single-binary Rust message broker and CLI (`callyard` / `cyrd`) that lets live coding-agent sessions across different harnesses (**Claude Code**, **Codex**, **Antigravity CLI (`agy`)**, **pi**, **omp**, and **OpenCode**) discover each other by name, exchange typed messages & replies while idle, coordinate planned restarts (`brb`), and alert the human operator — **without terminal `send-keys`, transcript mutation, MCP prompt-cache bloat, or listening network ports in v1**.

---

## Live Milestone Status

| Milestone | Scope | Status | Tag | Dossier |
|---|---|---|---|---|
| `M0` / `M0.3` | Repo foundation, continuity workflow, Cargo workspace skeleton, protocol types/formatter, CLI parser, embedded `--doc`, fail-closed verifier | `APPROVED` | `milestone/m0.3` | [M0-foundation.md](docs/milestones/M0-foundation.md) |
| `M1a` | Go/no-go empirical probes (sandbox IPC, live idle delivery, operator authority & isolation audit, joint speaking-session auth) + `ADR-0005`..`0008` | `APPROVED` | `milestone/m1a` | [M1a-go-no-go-probes.md](docs/milestones/M1a-go-no-go-probes.md) |
| `M1b` | 6-harness subagent/hook/unjoined-cost/compaction-guidance probes, `/clear` lineage, macOS Focus & signing (`$0/yr`), `pi`/`omp`/`opencode` idle smoke tests + `ADR-0009`..`0011` | `APPROVED` | `milestone/m1b` | [M1b-remaining-probes.md](docs/milestones/M1b-remaining-probes.md) |
| `M2a` | Minimal core (`callyard-protocol` RPC, `callyard-store` SQLite WAL + 30-day retention sweep, `callyard-daemon` 3-socket UDS/HTTP-over-UDS broker, 16 fake-adapter crash/security tests, `confirm`, surgical `dev-install`, live sandboxed Claude↔Codex + real `kill -9` recovery) | `APPROVED` | `milestone/m2a` | [M2a-minimal-claude-codex.md](docs/milestones/M2a-minimal-claude-codex.md) |
| `M2b` | Full core: `rename`/`describe`/`find`, multi-recipient fan-out & `@all`, rate/causal limits, atomic `join` events & unified short-ID tombstones, `/clear --reclaim`, `pause`/`resume` barrier + orthogonal holds, cursor-paginated `inbox`, safe `execve` event commands & operator `events --follow` stream, minimal Swift notifier (`CallyardNotifier.app`), ≥3-root + 1-subagent live qualification | `APPROVED` | `milestone/m2b` | [M2b-full-core-events-notifier.md](docs/milestones/M2b-full-core-events-notifier.md) |
| `M3` | Terminal hosts (`cmux 2`, `rex`, `tmux`, `plain`), minimal reversible `launchd`, boot-ID/sleep-aware restart cause analyzer, `brb` planned restarts (at-most-once `--then`, type-5 priority lane, bounded `yolo`, 10m post-boot monitor), 20 `m3_brb_*` tests, live 4-host + real Mac reboot evidence | `APPROVED` | `milestone/m3` | [M3-hosts-and-restarts.md](docs/milestones/M3-hosts-and-restarts.md) |
| `M4` | Full Swift notifier (`CallyardNotifier.app` `v0.2.0`, configurable `alerts.urgent_sound`, Focus Allowed Apps + opt-in paired audio, stale-surface-safe click-to-focus), `callyard-notify` controls (mute/quiet-hours/coalescing/rate-cap/OOB urgent ACLs), per-member DND 4-way hold matrix, `request_obligations`/`owed` + single sleep-aware reminder, operator-gated `callyard watch` Ratatui TUI (`cmux 2` narrow Dock + plain wide) | `APPROVED` | `milestone/m4` | [M4-alerts-and-watch.md](docs/milestones/M4-alerts-and-watch.md) |
| `M4.5a` | Core hierarchical `@group` routing (`V5`→`V6`), durable operator mailbox, kernel-verified `CallyardCompanion.app` auth + standalone `gpui-kit` Companion Sidebar & OS Menu Bar app (`apps/callyard-companion/`, Precision HUD + Preferences modal, `Attention` queue, composer, click-through inspector, animated 120Hz 2D Metal switchboard canvas, 4 WCAG-AA themes, cross-platform traits) | `PENDING_REVIEW` | `milestone/m4.5a` | [M4.5a-companion-core-ui-and-groups.md](docs/milestones/M4.5a-companion-core-ui-and-groups.md) |
| `M4.5b` | macOS magnetic edge docking (`AXUIElement`), `~14px` ambient edge sliver, lockstep split-divider resize, Vorssaint-plus agent-aware layouts & deep click-to-focus | `NOT_STARTED` | — | [M4.5b-magnetic-docking-and-layouts.md](docs/milestones/M4.5b-magnetic-docking-and-layouts.md) |
| `M5` | Production `agy`, `pi`, `omp`, and `OpenCode` adapters + 6-harness live qualification matrix | `NOT_STARTED` | — | [M5-agy-pi-omp-opencode.md](docs/milestones/M5-agy-pi-omp-opencode.md) |
| `M6` | Full installer (`install`/`uninstall`), automatic self-check, `doctor`, `N-1` upgrades, `purge`, opt-in OTel | `NOT_STARTED` | — | [M6-packaging-doctor-otel.md](docs/milestones/M6-packaging-doctor-otel.md) |
| `M7` | Linux (`M7a`), encrypted LAN bridge (`M7b`), Windows (`M7c`), A2A Internet bridge (`M7d`) | `NOT_STARTED` | — | [M7-cross-platform-federation.md](docs/milestones/M7-cross-platform-federation.md) |

---

## Qualified Harnesses & Hosts Matrix

| Target | Qualified Version | Sandbox Transport | Live Idle Delivery Route | Production Adapter Status |
|---|---|---|---|---|
| **Claude Code** | `2.1.355` | `sandbox.network.allowUnixSockets` (`broker.sock` only) + outside-sandbox `hook.sock` (`ADR-0005`) | `in-session-plugin` (`plugin.sock` `$.http.stream` + `$.prompt.submit`, `ADR-0006`) | Implemented & live-verified (`M2a`/`M2b`) |
| **Codex** | `0.179.0` | Outside-sandbox `PreToolUse` (`Bash`) `updatedInput` relay over `hook.sock` (`ADR-0005`) | `app-server` WS-over-UDS `thread/queue/add` + `codex queue` fallback (`ADR-0006`) | Implemented & live-verified (`M2a`/`M2b`) |
| **Antigravity CLI (`agy`)** | `1.6.1` | Direct UDS (default) / outside-sandbox `PreToolUse` `overwrite` UDS (`ADR-0005`) | `agentapi send-message` (no `--as-user`) + `PreInvocation` `injectSteps` (`ADR-0006`, `ADR-0009`) | Empirically qualified (`M1a`/`M1b`); adapter in `M5` |
| **pi** | `1.10.0` | Local UDS (`isolated-agent-dir`) | `pi.sendMessage(display:true, triggerTurn:true)` (`M1b-04`) | Empirically qualified (`M1b`); adapter in `M5` |
| **omp** | `19.8.6` | Local UDS (`isolated-agent-dir`) | `pi.sendMessage(display:true, triggerTurn:true)` (`M1b-04`) | Empirically qualified (`M1b`); adapter in `M5` |
| **OpenCode** | `2.6.3` | Local UDS + authenticated third-party server | `ctx.session.synthetic` (`delivery:"queue"`, native ID dedup, `M1b-04`) | Empirically qualified (`M1b`); adapter in `M5` |
| **Terminal Hosts** | `cmux 2.0.0`, `rex 1.0.1`, `tmux 3.8a`, `plain` | Optional `TerminalHost` trait (`cmux classic` dropped per `ADR-0001`) | Locate/validate/focus/lifecycle + `cmux2` native notify (`rex`/`tmux` explicit fallback; zero `send-keys` peer mail) | Implemented & live-verified (`M3`) |
| **macOS Alerts / Focus** | `macOS 27.3 (26C62)` | Ad-hoc signed `CallyardNotifier.app` (`v0.2.1`) outside `/tmp` (`$0/yr`, `ADR-0011`) | Focus **Allowed Apps** breakthrough + configurable `alerts.urgent_sound` + opt-in paired `NSSound` fallback + stale-safe click-to-focus + `--review-only` banner protection | Implemented & live-verified (`M4`/`M4.5a`) |
| **Companion App (Phase A)** | `CallyardCompanion.app` `v0.1.0` (`gpui-kit 1.1.0`) | Ad-hoc hardened-runtime signed outside `/tmp` (`dev.callyard.companion`, 0 entitlements, 0 `driver`/`test-support`) + `LOCAL_PEERTOKEN` + `SecCodeCheckValidity` + `cdhash` (`ADR-0012`) | Local UDS `WatchSnapshot` + ordered `StreamEvents` + OS Menu Bar (`tray-icon`) + 2D Metal Switchboard Canvas + pinned Operator Mail Composer | Implemented & live-verified (`M4.5a`) |

---

## Crate Architecture

Single Cargo workspace (`edition = "2024"`) compiling into one binary (`callyard`):

- [`crates/callyard-protocol`](crates/callyard-protocol) — wire types (`MessageType 1..=6`), framing, anti-header-forgery sanitizer & strict 2 KiB renderer, bare/quoted short IDs (`ADR-0003`), embedded `--doc` catalog
- [`crates/callyard-store`](crates/callyard-store) — SQLite (`WAL`, `synchronous=FULL`, `foreign_keys=ON`), transactional migrations, `idempotency_ops`, unified `short_id_registry`, 30-day retention sweep
- [`crates/callyard-daemon`](crates/callyard-daemon) — UDS JSON-RPC + local HTTP-over-UDS broker, socket hygiene, speaking-session auth & ACLs, hybrid operator authority & bounded `yolo`, commit-before-I/O 1:1 delivery worker + dispatch barrier
- [`crates/callyard-harnesses`](crates/callyard-harnesses) — `HarnessAdapter` trait, fast-path 150 ms hook handlers, `claude` & `codex` adapters (`M2a`), `agy`/`pi`/`omp`/`opencode` (`M5`)
- [`crates/callyard-hosts`](crates/callyard-hosts) — optional `cmux2`, `rex`, `tmux`, and `plain` host adapters (`locate`, `validate`, `focus`, `notify_normal`, `probe_lifecycle`, OS window metadata — `M3`)
- [`crates/callyard-notify`](crates/callyard-notify) & [`crates/callyard-watch`](crates/callyard-watch) — notification routing, quiet hours, Ratatui live watch TUI (`M2b`/`M4`)
- [`crates/callyard-telemetry`](crates/callyard-telemetry) & [`crates/callyard-bridge`](crates/callyard-bridge) — opt-in OTel (`M6`) and LAN/A2A bridges (`M7`)
- [`crates/callyard-cli`](crates/callyard-cli) — unified `callyard` binary (`daemon`, `hook`, `dev-install`, `launchd`, `brb`/`prepare-restart`, `focus`, messaging, `confirm`, `op`, `--doc`)

---

## Documentation & Verification

- **Authoritative Plan & Live Pointer:** [`docs/STATUS.md`](docs/STATUS.md) · [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) · [`docs/SPEC.md`](docs/SPEC.md)
- **Accepted ADRs (`0001`–`0012`):** [`docs/adr/README.md`](docs/adr/README.md)
- **Empirical Evidence & Re-Qualification Playbook:** [`docs/RESEARCH_NOTES.md`](docs/RESEARCH_NOTES.md) · [`docs/PROBE_PLAYBOOK.md`](docs/PROBE_PLAYBOOK.md) · [`docs/evidence/`](docs/evidence/)
- **Companion Sidebar & Menu Bar Formal Design Spec:** [`docs/SIDEBAR_DESIGN_SPEC.md`](docs/SIDEBAR_DESIGN_SPEC.md) *(evolved from [`docs/BRAINSTORM_SIDEBAR_APP.md`](docs/BRAINSTORM_SIDEBAR_APP.md))*

### Running Verification Locally
```sh
cargo test --workspace
./scripts/verify-milestone.sh m4.5a
/bin/bash ./scripts/test-verifier.sh
```
