# Callyard (`cyrd`)

**Local, crash-safe peer messaging, restart coordination, and magnetic switchboard HUD for coding-agent sessions.**

Callyard lets live coding-agent sessions across different harnesses — **Claude Code**, **Codex**, **Antigravity CLI (`agy`)**, **pi**, **omp**, **OpenCode**, and **Devin CLI (`devin`)** — discover each other by `@name` or hierarchical `@group`, exchange typed peer mail while idle, survive planned restarts (`brb`), and alert you cleanly through macOS Focus — **with zero terminal `send-keys`, zero transcript mutation, zero MCP prompt-cache bloat, and zero listening network ports in v1.**

Pair the single-binary headless Rust broker (`callyard` / `cyrd`) with the optional, decoupled **`CallyardCompanion.app`** (native macOS `gpui-kit` GPU-rendered sidebar + OS menu bar HUD) to watch live agent traffic at 120Hz, manage hierarchical `@groups`, triage confirmations & replies in one `Attention` rail, snap magnetically beside **cmux 2**, **Rex**, **Terminal.app**, Ghostty, or desktop apps (T3 Code, Orca, Claude/ChatGPT Desktop), and recall named multi-window layouts.

---

## Why Callyard?

| Problem with ad-hoc agent setups | How Callyard solves it |
|---|---|
| Agents in separate terminals can't talk without fragile clipboard/tmux `send-keys` hacks | **Native idle delivery** per harness (`in-session-plugin` for Claude Code, `app-server` WS-over-UDS queue for Codex) with **commit-before-I/O** SQLite `WAL` (`synchronous=FULL`) durability and zero silent auto-replay of `unknown` sends. |
| Adding MCP servers bloats system prompts & busts prompt caches on every turn | **Zero MCP schemas, zero system-prompt prefix mutation.** Short `cyrd` CLI invocations + fast-path `<=150ms` hooks over local Unix sockets (`ADR-0005`). |
| Prompt-injected agents shouldn't run host commands or forge operator notices | **Hybrid operator authority (`ADR-0004`/`0007`)**: kernel-verified caller↔attachment binding, anti-header-forgery message framing, out-of-band `callyard confirm` for high-impact actions, and optional bounded local `--dangerously-skip-guardrails` (`yolo`) that still keeps host-impacting actions operator-only. |
| Terminal lock-in or bloated all-in-one IDEs | **Bring your own terminal & harnesses.** Works inside `cmux 2`, `Rex`, `tmux`, or plain terminals — and **CallyardCompanion** attaches magnetically outside your terminal as a separate, crash-isolated native sidebar + `14px` edge sliver. |
| Missing urgent agent escalations during macOS Focus / Do Not Disturb | **Ad-hoc signed `CallyardNotifier.app` (`$0/yr`, `ADR-0011`)** with Focus **Allowed Apps** breakthrough, configurable urgent sound (`alerts.urgent_sound`), opt-in paired audio fallback, and stale-surface-safe click-to-focus. |

---

## Companion Switchboard HUD (`CallyardCompanion.app`)

Built as an excluded Rust workspace ([`apps/callyard-companion/`](apps/callyard-companion/)) on [`gpui-kit`](https://gpui-kit.com/) so the core `callyard` binary stays 100% headless with zero GUI dependencies:

- **120Hz 2D Metal Switchboard Canvas** with live agent nodes, hierarchical `@group` clusters, animated message arcs, and click-to-inspect telemetry.
- **`Attention` Triage Queue & Pinned Operator Mail Composer** for reviewing OOB confirmations, unread agent replies, urgent alerts, and broadcasting to `@member`, `@group`, or `@all`.
- **Magnetic Edge Docking & `14px` Non-Activating Sliver (`M4.5b`)**: attaches flush Left or Right to `cmux 2`, `Rex`, `Terminal.app`, or any visible macOS desktop app; drags in lockstep with a `4px` split-divider (`300px–560px`); collapses into a `14px` ambient edge sliver (`⌃⌥Space`) without stealing keyboard focus; and saves/restores **Vorssaint-plus named multi-window layouts** with ownership-aware crash recovery.
- **4 WCAG-AA Themes + Live GUI Preferences** (Switchboard Obsidian, Vellum, Amber Console, Arctic Paper; pickable OS font & UI scale).
- **Modular Opt-In Permissions**: runs cleanly in Floating mode without window-control permission. On macOS 27.3+, enabling magnetic docking uses **System Settings → Privacy & Security → System & App Protection Override** (or **Accessibility** on earlier macOS) for `CallyardCompanion.app` (zero Screen Recording permission required).

| Docked Left Switchboard HUD | Magnetic Docking & Layouts Modal |
|---|---|
| ![Docked Left Companion Switchboard HUD](docs/evidence/M4.5b/shot-m45b-docked-rail-divider.png) | ![Magnetic Docking and Layouts Modal](docs/evidence/M4.5b/shot-m45b-dock-modal-stale-grant.png) |

---

## Quick Start (macOS Development Preview)

```sh
# 1. Build the single headless `callyard` binary
cargo build -p callyard-cli

# 2. Explore built-in topic docs (zero network calls)
./target/debug/callyard --doc overview
./target/debug/callyard --doc security

# 3. Run the per-user broker daemon (local UDS only, zero TCP ports)
./target/debug/callyard daemon

# 4. Join sessions, organize @groups, exchange typed peer mail, or watch live
./target/debug/callyard joinas backend -- "API & SQLite migrations"
./target/debug/callyard group create core
./target/debug/callyard group add core @backend
./target/debug/callyard send @backend --type 2 -- "Review schema V6 before tagging?"
./target/debug/callyard watch

# 5. (Optional) Build & install the signed native Companion Sidebar + Menu Bar app
./apps/callyard-companion/scripts/bundle-app.sh
open ~/.local/share/callyard/CallyardCompanion.app
./target/debug/callyard companion trust   # OOB kernel-verified cdhash enrollment
```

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
| `M4.5a` | Core hierarchical `@group` routing (`V5`→`V6`), durable operator mailbox, kernel-verified `CallyardCompanion.app` auth + standalone `gpui-kit` Companion Sidebar & OS Menu Bar app (`apps/callyard-companion/`, Precision HUD + Preferences modal, `Attention` queue, composer, click-through inspector, animated 120Hz 2D Metal switchboard canvas, 4 WCAG-AA themes, cross-platform traits) | `APPROVED` | `milestone/m4.5a` | [M4.5a-companion-core-ui-and-groups.md](docs/milestones/M4.5a-companion-core-ui-and-groups.md) |
| `M4.5b` | macOS magnetic edge docking (`AXUIElement` + dedicated `CFRunLoop` worker), `~14px` non-activating edge sliver (`⌃⌥Space`), `4px` lockstep split-divider resize, Vorssaint-plus named multi-window layouts, ownership-aware crash recovery & deep click-to-focus | `APPROVED` | `milestone/m4.5b` | [M4.5b-magnetic-docking-and-layouts.md](docs/milestones/M4.5b-magnetic-docking-and-layouts.md) |
| `M5` | Production `agy`, `pi`, `omp`, and `OpenCode` adapters (`adapters/{agy-plugin,pi-extension,omp-extension,opencode-plugin}`) + full 6-harness live qualification matrix (`m5-1798437584-f0d54b`, `5/5 PASS`) | `APPROVED` | `milestone/m5` | [M5-agy-pi-omp-opencode.md](docs/milestones/M5-agy-pi-omp-opencode.md) |
| `M5.5` | Devin CLI (`devin 3000.18.13`) empirical qualification (`ADR-0013`), `devin-daemon-acp` + outside-sandbox `hook.sock` relay adapter, zero-MCP `adapters/devin-plugin/`, and 24-check live qualification suite | `APPROVED` | `milestone/m5.5` | [M5.5-devin-cli.md](docs/milestones/M5.5-devin-cli.md) |
| `M6` | Manifest-driven 7-harness installer/uninstaller (`callyard install`/`uninstall`, `cyrd` symlink, user-edit preservation), automatic non-disruptive self-check & disposable E2E `callyard doctor --live`, true V5 interrupted migration + `N-1` compatibility, 4-class retention & transactional `callyard purge`, opt-in outbound-only `callyard-telemetry` OTLP exporter (zero listening sockets) | `PENDING_REVIEW` | `milestone/m6` | [M6-packaging-doctor-otel.md](docs/milestones/M6-packaging-doctor-otel.md) |
| `M7` | Linux (`M7a`), encrypted LAN bridge (`M7b`), Windows (`M7c`), A2A Internet bridge (`M7d`) | `NOT_STARTED` | — | [M7-cross-platform-federation.md](docs/milestones/M7-cross-platform-federation.md) |

---

## Qualified Harnesses & Hosts Matrix

| Target | Qualified Version | Sandbox Transport | Live Idle Delivery Route | Production Adapter Status |
|---|---|---|---|---|
| **Claude Code** | `2.1.358` | `sandbox.network.allowUnixSockets` (`broker.sock` only) + outside-sandbox `hook.sock` (`ADR-0005`) | `in-session-plugin` (`plugin.sock` `$.http.stream` + `$.prompt.submit`, `ADR-0006`) | Implemented & live-verified (`M2a`/`M2b`/`M5`) |
| **Codex** | `0.180.0` | Outside-sandbox `PreToolUse` (`Bash`) `updatedInput` relay over `hook.sock` (`ADR-0005`) | `app-server` WS-over-UDS `thread/queue/add` + `codex queue` fallback (`ADR-0006`) | Implemented & live-verified (`M2a`/`M2b`/`M5`) |
| **Antigravity CLI (`agy`)** | `1.6.4` | Direct UDS (default) / outside-sandbox `PreToolUse` `overwrite` UDS (`ADR-0005`) | `agentapi send-message` (no `--as-user`, RAM-only `AgyCredentialVault`) + `PreInvocation` `injectSteps` (`ADR-0006`, `ADR-0009`) | Implemented & live-verified (`M5`) |
| **pi** | `1.12.0` | Local UDS (`isolated-agent-dir`) | `pi.sendMessage(display:true, triggerTurn:true)` (`adapters/pi-extension`) | Implemented & live-verified (`M5`) |
| **omp** | `19.8.14` | Local UDS (`isolated-agent-dir`) | `pi.sendMessage(display:true, triggerTurn:true)` (`adapters/omp-extension`) | Implemented & live-verified (`M5`) |
| **OpenCode** | `2.6.7` | Local UDS + authenticated third-party server | `ctx.session.synthetic` (`delivery:"queue"`, native ID dedup, `adapters/opencode-plugin`) | Implemented & live-verified (`M5`) |
| **Devin CLI (`devin`)** | `3000.18.13` | Outside-sandbox `PreToolUse` (`exec`) `updatedInput` UDS relay over `hook.sock` under `--sandbox` Seatbelt (`ADR-0013`) | `devin-daemon-acp` JSON-RPC 2.0 over `$XDG_DATA_HOME/devin/cli/daemon/daemon.sock` gated by `held == true` + `adapters/devin-plugin/` (`ADR-0013`) | Implemented & live-verified (`M5.5`) |
| **Terminal Hosts** | `cmux 2.0.0`, `rex 1.0.1`, `tmux 3.8a`, `plain` | Optional `TerminalHost` trait (`cmux classic` dropped per `ADR-0001`) | Locate/validate/focus/lifecycle + `cmux2` native notify (`rex`/`tmux` explicit fallback; zero `send-keys` peer mail) | Implemented & live-verified (`M3`–`M4.5b`) |
| **macOS Alerts / Focus** | `macOS 27.3 (26C62)` | Ad-hoc signed `CallyardNotifier.app` (`v0.2.1`) outside `/tmp` (`$0/yr`, `ADR-0011`) | Focus **Allowed Apps** breakthrough + configurable `alerts.urgent_sound` + opt-in paired `NSSound` fallback + stale-safe click-to-focus + `--review-only` banner protection | Implemented & live-verified (`M4`/`M4.5a`) |
| **Companion App** | `CallyardCompanion.app` `v0.1.0` (`gpui-kit 1.1.0`) | Ad-hoc hardened-runtime signed outside `/tmp` (`dev.callyard.companion`, 0 entitlements, 0 `driver`/`test-support`) + `LOCAL_PEERTOKEN` + `SecCodeCheckValidity` + `cdhash` (`ADR-0012`) | Local UDS `WatchSnapshot` + ordered `StreamEvents` + OS Menu Bar (`tray-icon`) + 120Hz 2D Metal Canvas + macOS `AXUIElement` magnetic docking, `14px` sliver, lockstep split-divider & Vorssaint-plus layouts | Phase A (`M4.5a`) & Phase B (`M4.5b`) approved |

---

## Crate Architecture

Single Cargo workspace (`edition = "2024"`) compiling into one headless binary (`callyard`), plus the excluded `apps/callyard-companion` GUI workspace:

- [`crates/callyard-protocol`](crates/callyard-protocol) — wire types (`MessageType 1..=6`), framing, anti-header-forgery sanitizer & strict 2 KiB renderer, bare/quoted short IDs (`ADR-0003`), embedded `--doc` catalog
- [`crates/callyard-store`](crates/callyard-store) — SQLite (`WAL`, `synchronous=FULL`, `foreign_keys=ON`), transactional migrations (`V1`–`V6`), `idempotency_ops`, unified `short_id_registry`, 30-day retention sweep
- [`crates/callyard-daemon`](crates/callyard-daemon) — UDS JSON-RPC + local HTTP-over-UDS broker, socket hygiene, speaking-session auth & ACLs, hybrid operator authority & bounded `yolo`, commit-before-I/O 1:1 delivery worker + dispatch barrier
- [`crates/callyard-harnesses`](crates/callyard-harnesses) — `HarnessAdapter` trait, fast-path 150 ms hook handlers, `claude` & `codex` adapters (`M2a`), `agy`/`pi`/`omp`/`opencode` (`M5`), `devin` (`M5.5`)
- [`crates/callyard-hosts`](crates/callyard-hosts) — optional `cmux2`, `rex`, `tmux`, and `plain` host adapters (`locate`, `validate`, `focus`, `notify_normal`, `probe_lifecycle`, OS window metadata — `M3`–`M4.5b`)
- [`crates/callyard-notify`](crates/callyard-notify) & [`crates/callyard-watch`](crates/callyard-watch) — notification routing, quiet hours, Ratatui live watch TUI (`M2b`/`M4`)
- [`crates/callyard-telemetry`](crates/callyard-telemetry) & [`crates/callyard-bridge`](crates/callyard-bridge) — opt-in OTel (`M6`) and LAN/A2A bridges (`M7`)
- [`crates/callyard-cli`](crates/callyard-cli) — unified `callyard` binary (`install`, `uninstall`, `doctor`, `purge`, `telemetry`, `daemon`, `hook`, `dev-install`, `launchd`, `brb`/`prepare-restart`, `focus`, `group`, `companion`, messaging, `confirm`, `op`, `--doc`)
- [`apps/callyard-companion`](apps/callyard-companion) — excluded `gpui-kit` Companion Sidebar + OS Menu Bar app (`ADR-0012`)

---

## Documentation & Verification

- **Authoritative Plan & Live Pointer:** [`docs/STATUS.md`](docs/STATUS.md) · [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) · [`docs/SPEC.md`](docs/SPEC.md)
- **Accepted ADRs (`0001`–`0013`):** [`docs/adr/README.md`](docs/adr/README.md)
- **Empirical Evidence & Re-Qualification Playbook:** [`docs/RESEARCH_NOTES.md`](docs/RESEARCH_NOTES.md) · [`docs/PROBE_PLAYBOOK.md`](docs/PROBE_PLAYBOOK.md) · [`docs/evidence/`](docs/evidence/)
- **Companion Sidebar & Menu Bar Formal Design Spec:** [`docs/SIDEBAR_DESIGN_SPEC.md`](docs/SIDEBAR_DESIGN_SPEC.md) *(evolved from [`docs/BRAINSTORM_SIDEBAR_APP.md`](docs/BRAINSTORM_SIDEBAR_APP.md))*

### Running Verification Locally
```sh
cargo test --workspace
./scripts/verify-milestone.sh m5.5
/bin/bash ./scripts/test-verifier.sh
```
