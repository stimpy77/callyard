# Callyard Companion Sidebar & Menu Bar — Formal UX, Visual & Architecture Specification

- **Status:** `ACCEPTED` *(Hardened by independent `claude-opus-5-6` `xhigh` + `gpt-6.3-astra` `xhigh` reviews; companion to [`ADR-0012`](adr/0012-companion-sidebar-menubar-and-groups.md))*
- **Date:** 2026-12-24
- **Target Stack:** Rust `gpui-kit` (`=1.1.0`, Metal / Vulkan / DirectX) + `tray-icon` (`=0.29.0`, `--locked`) + macOS native panel shim (`M4.5a-01` release-mode spike) in `apps/callyard-companion/`
- **Milestones:** `M4.5a` (Phase A: Signed Bundle + Auth/Tray/Panel Spike, V5 Groups, Operator Mailbox, Hardened Confirmations, Ordered Events, Core UI + Menu Bar + Switchboard Canvas) → `M4.5b` (Phase B: macOS Magnetic Docking, Edge Sliver, Lockstep Split-Divider, Vorssaint-Plus Layouts)

---

## 1. User Decision, First Useful Result & Failure Prevention

| Dimension | Definition |
|---|---|
| **Primary User** | Operator running 2–10 concurrent coding-agent sessions across multiple terminal hosts (`cmux 2`, `rex`, Ghostty, `Terminal.app`, `tmux`) and multiple harnesses (`claude`, `codex`, and in `M5` `agy`, `pi`, `omp`, `opencode`). |
| **First Useful Result (< 2s)** | Glance at the menu bar badge, collapsed sliver, or expanded top strip to answer **"Does anything need my `Attention` right now?"** (driven by broker-authoritative `attention_total_count`) — then inspect full untruncated details and act safely in one flow. |
| **Costliest Mistakes to Prevent** | 1. **Misclicking an OOB approval** when live events reorder `Attention`, or approving a truncated/blind `--then` or `event-command`.<br>2. Sending to a **stale recipient target** after a group change or member rename.<br>3. Focusing a **reused/stale terminal surface** or assuming a background window rose when only a `tmux` pane switched.<br>4. Acting on **stale/truncated/disconnected state** or double-submitting after a timeout.<br>5. Losing a typed draft on error. |
| **Observable Proof of Success** | Split verification gate: (1) Automated `#[gpui_kit::test]` assertions + `GPUI_KIT_DRIVER` AccessKit & PNG checks in **non-enrolled debug/test builds** (built via `scripts/build-driver.sh` build-time manifest); (2) Signed release `CallyardCompanion.app` (verified via Cargo artifact JSON to contain **zero** `driver`/`test-support` features) enrolled via `callyard companion trust`, launched from LaunchServices (`open -n -g -a`), verified for real accessory policy, `TrayIcon` persistence across native AppKit `performClose:` -> `windowShouldClose:` & reopen, `GPUIPanel` non-activating sliver, UDS auth, and negative security tests (unenrolled hash, copied `/tmp` bundle, revocation cutting active stream, wrong binding, daemon restart); foreground OS key-window focus & live IME typing are tracked as manual interactive operator checks. |

---

## 2. Visual Direction Card (Authentic Switchboard Identity)

- **Subject Materials:** *Anodized rail aluminum, machined carbon switchboard panels, oscilloscope phosphor glass, architectural drafting vellum.*
- **Typography & Configurable Precision HUD Scale (2 families max, `tabular-nums`, crisp `I l 1 O 0` distinction):**
  - **Pickable UI Font & Precision HUD Scale:** Defaults to OS System UI (`.SystemUIFont`) at **`0.78×` Precision HUD scale** (`window.set_rem_size(16px * ui_scale)`, operator-requested tight high-DPI Retina density). Both **UI Font** (curated installed sans/HUD/mono quick-picks plus a searchable full OS font browser enumerated via GPUI's platform text system, synced across `gpui-kit` `Theme`, `gpui-base`, and the Metal Switchboard Canvas with safe fallback to `.SystemUIFont` if an uninstalled font is configured) and **UI Scale (`65%`–`130%`)** are live-configurable via **Preferences (`⌘,`)** (`⌘−` / `⌘=` / `⌘0` zoom shortcuts) and persisted atomically to `companion.json` (`0600`, with inline error surfacing on write failure). Standard `100%` scale renders `13px–14px` primary body text; at compact HUD scales, **consequential security confirmation dialogs (`confirmation-detail-modal`) enforce fixed readable floors (`14px` title, `13px` summary, `12px` structured payload & metadata)** independent of HUD scaling.
  - **Monospace:** SF Mono / JetBrains Mono (`tabular-nums` for `@names`, `#short_id`, timestamps, latencies, and copyable CLI commands using **bare short IDs** per `ADR-0003` while displaying `#short_id`).
- **Opening Screen:** **Content-first workspace (no hero, no marketing chrome, no decorative stat cards, no fake "LIVE" dots).**
- **One Signature Move:** **Live 120Hz Metal Switchboard Canvas + Magnetic Collapsible Telemetry Sliver.**
- **Themes (4 selectable `.theme-schema.json` themes — light themes specify distinct darker text variants AND opaque WCAG-AA-verified resting/hover/active interactive button fills ≥ 4.5:1, plus opaque `1.0` alpha offline canvas labels!):**

| Theme | Mode | Background | Surfaces | Border | Text / Muted | Graphical Accent (Hover / Active / Text ≥ 4.5:1) | Attention / Urgent / Reply Text (≥ 4.5:1) |
|---|---|---|---|---|---|---|---|
| **Switchboard Obsidian** *(Default Dark)* | Dark | `#0B0E11` | `#12171D` / `#182028` | `#24303B` | `#E6EDF3` / `#8A9BA8` | `#38E8B0` (`#52EEBC` / `#29CC99` / `#38E8B0`) | `#F5A623` / `#F05A5A` / `#58B4FF` |
| **Drafting Vellum** *(Default Light)* | Light | `#F4F5F2` | `#FFFFFF` / `#EAECE7` | `#D0D5CC` | `#141916` / `#4E5952` | `#137A47` (`#0F663B` / `#0B522F` / **text `#116B3D`**) | **text `#8F4B00`** / `#B42323` / `#15579C` |
| **Amber Constellation** | Dark | `#100E0C` | `#191613` / `#221E19` | `#332B24` | `#F0EAE2` / `#A39688` | `#F2994A` (`#F6AC68` / `#DF8434` / `#F2994A`) | `#F5C451` / `#E05A47` / `#7CC4B8` |
| **Daylight Telemetry** | Light | `#FAFAFB` | `#FFFFFF` / `#ECEFF3` | `#D5DCE4` | `#111827` / `#4B5868` | `#2563EB` (`#1D4ED8` / `#1E40AF` / **text `#1D4ED8`**) | **text `#92400E`** / `#B91C1C` / **text `#0A665F`** |

*Motion & Rendering Honesty:*
- Dark elevation uses lighter surfaces + 1px rules; color NEVER carries status alone (`IDLE`, `BUSY`, `APPROVAL`, `PAUSED`, `DND`, `OWED`, `UNKNOWN`).
- Active animation frames wake with **0ms latency** via `ensure_burst_ticker()` strictly during real traffic bursts or `400ms` confirmation disarm windows at the configured cadence (**`120 fps` ProMotion default**, configurable `120 / 60 / 30 fps` in Preferences) and stop completely when quiet (zero idle animation timer; lightweight `35ms`/`40ms` non-rendering main-loop queue drainers remain for incoming UDS/tray messages); macOS `NSWorkspace.accessibilityDisplayShouldReduceMotion` (or explicit `System / Off / On` override in Preferences) switches animations to crisp static 1.5s highlights and instant toggles.

---

## 3. Window Modes & Complete Responsive Widths (Zero Unspecified Ranges!)

| Width / Mode | Geometry & Layout Behavior |
|---|---|
| **Collapsed Edge Sliver (`14px`, `M4.5b`)** | Non-activating `NSPanel` hugging host edge: top `Attention` beacon (amber/coral/quiet), real-event traffic ticks, hover tooltip (`Expand Callyard · N Attention`). Hidden sidebar controls are never focusable. |
| **Compact Narrow (`300px–319px`, `M4.5b` min resize)** | Single column, ultra-compact header (brand + connection icon + overflow `•••` popover holding `PAUSED`/`MUTED`/`YOLO` badges if all active simultaneously), collapsible `Attention` strip, tabbed `Roster` \| `Stream` \| `Graph` (graph becomes a tab below `320px` to prevent cramping), anchored composer. |
| **Docked Narrow Rail (`320px–440px`, primary daily driver)** | Single column: `36px` header (with graceful overflow pill when `YOLO` + `PAUSED` + `MUTED` all appear together), pinned `Attention` strip (max `190px`), collapsible `130–180px` Switchboard Canvas, `Roster` \| `Stream` tabs, anchored composer. |
| **Medium Single-Column (`441px–679px`, wide dock / mid float)** | Same vertical structure as `320–440px` with expanded inline metadata columns (full harness version/host badge, wider preview text, roomier `200px` canvas, full header badges without overflow). |
| **Wide Floating / Split (`≥ 680px`)** | Two-column workspace: Left (`310–340px`) = `Attention` + Hierarchical Groups & Roster + Composer; Right (flex) = Top half Live Switchboard Canvas + Bottom half Live Stream & Inline Detail Inspector. |
| **OS Menu Bar Icon (`LSUIElement`, always resident)** | App-owned `TrayIcon` (`18x18@2x` monochrome template glyph + numeric `attention_total_count` ONLY when connected and `> 0`; shows `Unavailable — Untrusted/Offline` with zero stale items when disconnected). Never rebuilt while open. Submenu: `Show / Hide Sidebar` *(hotkey label added in `M4.5b`, default `⌃⌥Space`)*, `Preferences…`, `Attention (N)` *(clicking any confirmation opens full details in sidebar — NEVER 1-click blind approve!)*, `Docking` (`M4.5b`), `Yard Controls` (`Pause/Resume`, `Mute`, read-only `Guardrails`), `Theme`, `Daemon Status / Reconnect`, `Quit Companion (Daemon keeps running)`. |

---

## 4. Core Functional Modules & Contracts

### 4.1 Unified `Attention` Queue (Durable State + Anti-Misclick Hardened)
Backed by durable broker state (`pending_confirmations`, `alerts.dismissed_at IS NULL`, `operator_mailbox.read_at IS NULL`, active `waiting_approval` members, active `brb` operator decisions, open `owed` requests) and authoritative `attention_total_count`:

- **Hover & Keyboard-Focus Freeze:** While pointer hovers OR keyboard focus rests inside `Attention`, row visual ordering freezes so rows cannot slide underneath the cursor — while any item that becomes expired/consumed/obsolete disables its action buttons **immediately**.
- **Brief New-Row & Modal Disarm (`400ms`):** Newly inserted confirmation `Review` rows and freshly presented `confirmation-detail-modal` `Approve`/`Deny`/`Revoke` buttons remain non-clickable for `400ms`. Opening a confirmation modal automatically dismisses any covering Preferences/Palette overlay and renders at the highest z-order so the disarm timer runs strictly while visible.
- **Overflow & Availability Honesty:** Narrow `Attention` strips display an explicit `scroll ↕` overflow cue whenever items exceed the visible window height; disconnected/untrusted states show `Attention (Unavailable)` and `Roster unavailable` (never misleading `All clear` or `No sessions in the yard yet`).
- **Full Structural Confirmation Inspection:** Clicking a pending confirmation opens `GetConfirmationDetail` showing the complete untruncated command/argv/cwd/timeout/policy (with visible escaping of control/whitespace chars). `Approve`/`Deny` binds `(confirmation_id, binding_sha256)`, refuses truncated payloads or companion-initiated requests, transitions approved grants to **`Approved — waiting for initiator`** with `Revoke` until consumed, and requests best-effort Notifier banner withdrawal.
- **Deterministic Focus Movement:** When acting clears a row, focus moves to the next `Attention` row or the `Attention` header.

### 4.2 Hierarchical Groups & Roster Tree
- Single group per membership (`UNIQUE(conversation_id, membership_epoch)` in `V5`), nested groups depth ≤ `8` (acyclic), custom ordering for both grouped and ungrouped sessions (`memberships.display_order`), transactional reparenting on group delete, `/clear` reclaim preservation, `leave`/`gone` cleanup, and `offline` retention.
- Drag-and-drop PLUS full keyboard & menu equivalents (`⌘↑`/`⌘↓`, `Move to Group…`, `New Group`, `New Sub-Group`, `Rename`, `Delete`), all passing `expected_revision` to guard concurrent edits.
- Clicking a **Group** queries `PreviewRecipients` and displays exact resolved counts (`→ @backend (2 active, 1 offline)`, plus `Broadcast` pill if broadcast-classified); Send is disabled ONLY at `0` total targets (`0 active, 0 offline`). Clicking a nested **Agent** targets 1:1 direct mail.
- Clicking `Focus` sends expected `(conversation_id, membership_epoch, attachment_gen)` to stale-safe `FocusMember` and reports exact outcome (`Focused`, `Selected — raise terminal window to view`, or `Refused — surface changed/offline` with copyable `resume_cmd`).

### 4.3 Anchored Operator Mail Composer (`M4.5a`)
*(Note: `SendTerminalInput` / Direct Terminal Input is deferred out of `M4.5a` per `ADR-0012` §8 — use 1-click `Focus` for manual typing.)*

- **Two Explicit Modes (Eliminating Ambiguous Free-Standing Type 3):**
  1. **New Message:** `Info (1)` or `Request (2)` targeting `@<group>`, `@<agent>`, or multi-select list, backed by `PreviewRecipients` `recipient_digest` (staleness-checked on **all** sends — group, direct, and multi-select!).
  2. **Reply to `#short_id`:** Primed from Inspector or `Attention`, showing parent `#short_id`, original sender, and effective recipients explicitly.
- Sends durable **Operator Mail** (`callyard operator #k7q type 2: ...` on the wire, `op_id` scoped to `"operator:companion"`). Preserves draft text on every error or staleness mismatch; reports `Unknown` outcomes honestly with `Check op status` (`OpLookup`).

### 4.4 Animated 2D Metal Switchboard Traffic Canvas
- Consumes ordered events from the committed-`event_log` publisher (`message_sent`, `delivery_attempting`, `delivery_accepted`, `delivery_unknown`, `message_replied`, `operator_reply_received`, `alert_sent`, `alert_delivery_completed`, `obligation_owed`, `group_changed`), strictly keyed by `conversation_id` (immune to renames!).
- Renders a high-DPI schematic calibration grid (`16px` minor / `48px` major + `+` crosshairs + corner reticles), machined concentric session nodes with inline opaque `@name` labels (with optional toggleable chip bar in Preferences), dashed group cluster frames with opaque pill-backed `@group` labels painted above arcs, and 8-bar per-agent roster activity sparklines.
- Direct 1:1 arcs animate as `350ms` 3-layer fiber-optic quadratic Bézier splines with 6-stage tapered photon comet tails and arrival ripple rings (from sender node or `OP` hub, lingering `600ms` for click hit-testing); `@group` / `@all` sends and multi-recipient group replies animate as synchronized 1→cluster bus waves; clicking the nearest node selects/targets it; clicking a message edge opens Message Inspector (`CanvasHit::PulseMessage`) and clicking an alert edge opens Alert Inspector (`CanvasHit::PulseAlert`); macOS `Reduce Motion` renders crisp `1.5s` static edge highlights.

### 4.5 Click-Through Stream & Inspector Drawer
- Virtualized stream with filters (`All`, `Messages`, `Alerts`, `Owed`, `Operator Replies`, `System`) and search.
- Detail Drawer tracked by `msg_id`/`alert_id` (restoring exact filter, scroll, and selection on `Esc`), displaying sanitized `Show` body, per-recipient delivery table (`accepted`, NEVER "seen"/"read"), `Reply`, `Focus Sender/Recipient`, and `Copy ID` (copying bare short ID per `ADR-0003` while displaying `#short_id`).

### 4.6 Magnetic Host Docking & Vorssaint-Plus Layouts (`M4.5b`)
- Dedicated `CFRunLoop` worker thread for `AXObserver` / `AXUIElement` with `150–300ms` timeouts, coalesced async resize requests, self-induced geometry feedback suppression, post-snap frame readback (accounting for terminal cell-size snapping), and ownership-aware crash recovery (persisting app ID, PID start time, window ID, display ID, original frame, last applied frame, and docking generation so recovery never moves a window the operator manually rearranged).
- Cleanly handles macOS Full Screen (auto-detach/hide, re-attach on exit), Stage Manager, multi-display `visibleFrame` clamping, Accessibility-denied & post-rebuild stale-grant notices, and Vorssaint-plus named layouts + deep click-to-focus.

---

## 5. Complete State, Empty, Error & Recovery Matrix

| Scenario | UI Presentation | User's Next Action |
|---|---|---|
| **Companion Untrusted / Revoked** | Setup banner explaining one-time terminal enrollment (`callyard companion trust`) or revoked trust. | `Copy trust command` + `Retry Connection`. |
| **Daemon Offline / Restarting** | Top banner (`Daemon offline — showing snapshot from HH:MM`); composer disabled; menu bar icon dims. | `Reconnect` + `Copy daemon start command`; jittered backoff (`1s → 2s → 5s`). |
| **Stream Sequence Gap (`Gap`)** | Persistent amber `Sync gap detected (N events missed)` ribbon until fresh `WatchSnapshot` lands. | `Resync Now` (auto-triggered). |
| **Snapshot Truncated** | Explicit scope notice (`Showing 100 of 134 members`) while keeping authoritative `attention_total_count`. | Filter/search or run CLI. |
| **Empty Yard (0 members)** | Distinct **No Records** state (`callyard joinas <name>`). | `Copy join command`. |
| **Filter / Search No Matches** | Distinct **No Matches** state keeping search & filters intact. | `Clear filters`. |
| **Target Changed Before Send** | Inline warning (`Target preview changed — refreshed`) with updated chips; **draft preserved**. | Review updated recipients and Send again. |
| **Send Timeout / `Unknown`** | Status naming `op_id` (`Outcome uncertain — op <id>`); draft preserved; Send disabled until checked. | `Check op status` (`OpLookup`). |
| **Focus Outcome: Refused / Not Raised** | Refused shows non-destructive card with copyable `resume_cmd`; `SelectedWindowNotRaised` shows toast prompting window raise. | Copy resume command or raise host window. |

---

## 6. Keyboard Shortcuts & Security Invariants

- **Global Hotkey (`M4.5b`, default `⌃⌥Space`, configurable):** Toggle sidebar/sliver without clashing with macOS Stickies (`⌘⇧Y`).
- **In-App Shortcuts:** `⌘1`/`⌘2`/`⌘3` (`Roster`/`Stream`/`Graph`), `⌘,` (Preferences modal — pinned header/footer with scrollable body verified up to `130%` scale at `310×640`), `⌘−`/`⌘=`/`⌘0` (live UI zoom), `⌘K` (command palette), `⌘L` (composer, blocked while modals/overlays are open), `⌘⏎` (send, blocked while modals/overlays are open), `⌘↑`/`⌘↓` (reorder), `Esc` (dismiss topmost overlay/drawer restoring focus).
- **Security Invariants:** Zero listening ports; kernel-verified `OperatorSurface::Companion` (`audit_token` + `SecCodeCheckValidity` + enrolled `cdhash` + immediate stream revocation); zero `driver`/`test-support` in release bundles (verified via Cargo artifact JSON); zero silent `send-keys`; sanitized untrusted text; zero external network assets.
