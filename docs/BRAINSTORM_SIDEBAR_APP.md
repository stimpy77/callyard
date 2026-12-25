# Callyard Companion Sidebar & Window Organizer — Architecture & Visual Brainstorm

- **Status:** `BRAINSTORM` *(Non-Normative / Post-v1 Exploration — does not modify locked `SPEC.md` or `M0`–`M6` exit gates)*
- **Date:** 2026-12-21
- **Stack Direction:** Rust (`gpui` + `gpui-kit` on Metal; optional `wgpu` shader canvas if 3D/bloom effects exceed 2D Metal paths — zero Electron / zero WebView bloat)
- **Target Placement:** Optional standalone workspace crate / companion binary (e.g., `crates/callyard-companion/` or separate repo talking strictly over Callyard's local UDS broker + event stream, post-`M4`)

---

## 1. Core Thesis: Anti-Lock-In Visual Chrome for *Any* Terminal Host

Most modern agent desktop apps (`cmux`, `rex`, T3 Code, Orca Desktop, Claude Desktop, ChatGPT Desktop, Hermes Desktop) try to be either an all-in-one IDE or a lock-in terminal. Callyard's core stays strictly headless, broker-first, and harness-agnostic.

The companion app extends that same philosophy to the desktop:
- **Runs as a separate, lightweight native Rust process** (`gpui` + `gpui-kit`) that attaches visually to **whichever terminal host you already use** (`cmux 2`, `rex`, Ghostty, iTerm2, `Terminal.app`, WezTerm, etc.).
- **Zero lock-in, zero daemon coupling:** Connects read/write strictly as an authenticated operator client over Callyard's UDS socket (reusing the same event stream and SQLite-backed history as `callyard watch` and `callyard show`). Closing or never installing the sidebar leaves Callyard 100% functional.
- **Instant 120Hz responsiveness:** Native GPU rendering on Apple Silicon Metal via `gpui` (sub-10ms wake, silky spring animations, zero Chromium memory footprint).

---

## 2. Visual Direction & Kinetic Aesthetic

Inspired by four high-craft telemetry/mission-control references (frame-studied and synthesized into selectable native themes):

| Aesthetic Archetype | Reference Signal | Visual Elements to Adopt in Callyard |
|---|---|---|
| **Drafting-Table Schematic** | `0xAIGOAT` (NOCA) | Tactile warm-paper surface, crisp 1px structural hairlines, bright lime/signal-green active focus highlights, PCB-style orthogonal routing buses fanning from a central hub to miniature agent cards, live step badges (`step 2/5`), scrolling `ACTION STREAM` ticker. |
| **Obsidian Fiber-Optic** | `v1lrok` (Second Brain) | Deep obsidian background, luminous cyan/mint curved Bézier fiber-optic splines arcing across a central spine between live detail cards and a right-hand rail of per-agent sparkline activity histograms, bottom scrolling event log with glowing active row. |
| **Amber Particle Constellation** | `kobaHUB` (32 MCP Servers) | Warm dark charcoal canvas, glowing coral/amber particle-cluster constellations arranged by group/category, luminous filaments connecting rail entries to their cluster, radiant pulse blooms on live message/connect events, category completion tiles (`4/4`). |
| **Daylight Mission Control** | `zakiraicoder` (Grok Bot) | Ultra-clean tactile light canvas, color-coded agent cards on the rail that **pulse with an animated halo ring** whenever an agent speaks/receives/filters, animated node-to-node flow canvas with floating status stamps (`DELIVERED`, `QUEUED`, `OWED`, `HELD`), embedded live `tail -f` stream, clickable structured log rows. |

### Native Rendering Strategy (No Three.js Needed for 2D Kinetic Polish)
- **Primary canvas (`gpui` Metal `canvas` + `PathBuilder`):** Glowing Bézier message arcs with traveling light packets, radial group constellations, spring-eased active halos, real-time activity sparklines, and smooth collapse/expand spring physics at native ProMotion 120Hz.
- **Optional shader pass (`wgpu` Metal surface embedded inside a GPUI element):** Only if we later want true 3D orbital camera views or GPU multi-pass Gaussian bloom / particle fields — keeps everything in pure Rust with zero JS bridge or WebView overhead.

---

## 3. Magnetic Docked Sidebar + Vorssaint-Plus Window Organizing

Going beyond standalone window utilities like **Vorssaint** (modular macOS Accessibility window tiling, edge-snapping, live `⌘Tab`/Dock previews, green-button maximize override) with deep **agent-aware window orchestration**:

1. **Magnetic Host Attachment & Collapsible Sliver:**
   - Attaches flush to the left or right edge of a chosen host window (`cmux`, `rex`, `Terminal`, etc.), tracking host move, resize, minimize, macOS Space switches, and z-order via `AXUIElement` + `CGWindowList` / `NSWorkspace` notifications.
   - **Collapsed state:** Shrinks to a sleek ~12–16px edge sliver that still communicates ambient telemetry (subtle glow pulses when messages fly, urgent alert halo, unread/owed dot indicators).
   - **Expanded state + Live Split Divider:** Clicking the sliver (or pressing a global hotkey) smoothly expands the sidebar and **synchronously shrinks/shifts the attached host window** via `AXUIElement`. Dragging the divider between sidebar and host resizes both in lockstep so they feel like a single split-pane native app.
2. **More Control Than Vorssaint (Agent-Aware Layouts):**
   - **Modular opt-in permissions** (matching Vorssaint's privacy ethos): Accessibility (`AXUIElement`) is only needed for magnetic host resizing & tiling; Screen Recording is only needed if enabling live window thumbnails. Without either, the sidebar still runs cleanly as an independent floating/pinned panel.
   - **Named Workspace & Group Layouts:** Save/restore multi-window arrangements (e.g., *Sidebar + Main `cmux` + Secondary `rex` + Browser* in halves, thirds, grids, or main+stack), snap with hotkeys or edge zones, and bind layouts to Callyard groups or projects.
   - **Click-to-Focus Deep Jump:** Clicking any agent node/card raises its OS window AND invokes Callyard's `TerminalHost::focus()` (`M3`) to jump directly to the exact `cmux` surface, `rex` tab/pane, or `tmux` pane.

---

## 4. Hierarchical Groups, Ordering & Dual-Semantics Messaging

Groups serve **both** visual organization **and** first-class message routing:

- **Arbitrary Ordering & Nested Container Groups:**
  - Drag-and-drop custom ordering for individual sessions and groups.
  - Groups can contain individual sessions AND nested sub-groups (e.g., `Product` → `Backend` [`@api`, `@db`], `Frontend` [`@ui`, `@css`], `Reviewers` [`@codex`, `@claude`]).
  - Persisted in local Callyard state (synced with broker group metadata so CLI and sidebar share the exact same group definitions).
- **Group vs. Nested Agent Messaging Semantics:**
  - **Select / target a Group** (e.g. `@backend` or `@product`) → sends a **group fan-out message** to all sessions in that group (with recursive sub-group resolution and a clear recipient-chip preview before send, e.g. `→ @api, @db [2 agents]`).
  - **Expand / select a nested Agent** (e.g. `@api`) → sends a **direct 1:1 message** to that individual session only.
  - **Visual Graph Reflection:** In the live traffic visualization, group sends animate as a synchronized **1→cluster starburst/bus wave** lighting up every target node in the group, while peer/nested messages animate as **directed point-to-point arcs** between specific nodes.
- **Explicit Dual Compose Modes (Security Boundary Preserved):**
  - **Callyard Mail Mode (default):** Sends a real Callyard broker message (`type 1/2/3`, attributed as `callyard operator`, durable in SQLite, correlated in telemetry, subject to `ADR-0004` / `ADR-0007` authority).
  - **Direct Terminal Input Mode (explicit opt-in toggle, visually distinct badge):** Sends literal operator keystrokes/text via the host adapter (`cmux`/`rex`/`tmux`) when the user intentionally wants to type into an interactive prompt as the human user — never conflated with Callyard peer mail.

---

## 5. Interactive Telemetry & Click-Through Inspector

- **Live Animated Traffic View:** Directed arcs / filaments light up in real time as `message.sent`, `delivery.attempting`, `delivery.accepted`, `delivery.unknown`, `delivery.replied`, and `obligation.owed` events stream from the daemon over UDS.
- **Click-Through Message & Thread Inspector:** Clicking any animated edge, ticker item, or telemetry log row opens an inline drawer showing full authorized message body (`callyard show`), delivery state per recipient (`Stored` / `Attempting` / `Accepted` / `Unknown` / `Replied` + `HoldFlags`), latency, and one-click `Reply` / `Focus Sender` / `Focus Recipient`.
- **Ambient Status Badges:** Per-agent live status pill (`IDLE`, `BUSY`, `PAUSED`, `DND`, `OWED`, `BRB`), harness badge (`claude`, `codex`, `agy`, `pi`, `omp`, `opencode`), and compact sparkline showing recent message/activity cadence.

---

## 6. Clean Alignment with Callyard's Core Roadmap

To keep `M2a`–`M6` focused while making this companion effortless to build later:

1. **Daemon Event Stream (`M4` `callyard watch`):** Ensure the UDS structured JSON event stream emits typed lifecycle events (`member.*`, `message.*`, `delivery.*`, `obligation.*`, `group.*`) so the companion needs zero private daemon internals.
2. **Optional Group Routing in Core (`M2b` / Post-`M4`):** Support named groups (`@group` fan-out alongside `@all` and `@agent` lists) in `callyard-store` + `callyard-daemon` so CLI users and the companion UI share identical group membership and nested-resolution rules.
3. **Host Focus Primitives (`M3`):** Reuse `TerminalHost::focus()` (`cmux 2`, `rex`, `tmux`, `plain`) directly for sidebar click-to-jump.
4. **Formal Midpoint Checkpyou oint (Post-`M4`, Before `M5`):** An explicit pause/aside callout is wired into [`docs/milestones/M4-alerts-and-watch.md`](milestones/M4-alerts-and-watch.md), [`docs/milestones/M5-agy-pi-omp-opencode.md`](milestones/M5-agy-pi-omp-opencode.md), and [`docs/STATUS.md`](STATUS.md) right after `M4` (once the broker, hosts, `watch` event stream, and notifications are battle-tested in Rust) to formally evaluate this brainstorm and any other newly accumulated ideas before locking `M5`–`M6`:
   - Phase A: Standalone `gpui-kit` floating panel subscribed to UDS `watch` stream (roster tree + groups + composer + click-through telemetry + animated 2D message graph).
   - Phase B: Magnetic `AXUIElement` host attachment, collapsible edge sliver, synchronous split-divider resize, and Vorssaint-plus agent workspace layouts.
