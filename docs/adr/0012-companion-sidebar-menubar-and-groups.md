# ADR-0012: Companion Sidebar App, OS Menu Bar Residency, Hierarchical Groups & Cross-Platform UI Architecture

- **Status:** `ACCEPTED` *(Hardened by independent upfront `claude-opus-5-6` `xhigh` + `gpt-6.3-astra` `xhigh` reviews; macOS native signing/activation/withdrawal/Accessibility mechanics gated on `M4.5a-01` & `M4.5b-01` empirical spikes before downstream build)*
- **Date:** 2026-12-24
- **Context:** Post-`M4` Midpoint Design Checkpoint evaluating [`docs/BRAINSTORM_SIDEBAR_APP.md`](../BRAINSTORM_SIDEBAR_APP.md) before `M5`.
- **Amends / Refines:** `ADR-0004`, `ADR-0007`, `AGENTS.md` Rule 4 (adds kernel-verified `OperatorSurface::Companion` with explicit allowlist without weakening agent/detached-`ppid 1` rejection), `ADR-0011` (preserves urgent-only `dev.callyard.notifier` isolation).
- **Related:** [`docs/SIDEBAR_DESIGN_SPEC.md`](../SIDEBAR_DESIGN_SPEC.md), [`M4.5a`](../milestones/M4.5a-companion-core-ui-and-groups.md), [`M4.5b`](../milestones/M4.5b-magnetic-docking-and-layouts.md)

## Decision

### 1. Three Isolated Failure Domains (Headless Broker · Urgent Notifier · Companion GUI + Menu Bar)

Callyard separates desktop presentation from broker reliability into **three strictly isolated OS processes**:

1. **`callyard daemon` (100% headless broker):** Never loads AppKit/UIKit/Metal/Vulkan/DirectX, never creates a system tray icon or GUI runloop, and remains isolated from OS desktop shell, GPU driver, `WindowServer`, or Accessibility crashes. Headless Linux/SSH/CI installations carry zero GUI dependencies (verified via `cargo tree` on the root workspace).
2. **`CallyardNotifier.app` (`dev.callyard.notifier`, `ADR-0011`):** Remains a minimal, urgent-dedicated notification bundle so macOS Focus **Allowed Apps** lets only urgent Callyard alerts and OOB confirmations break through. Gains a best-effort `withdraw --id <id>` subcommand so the daemon can request notification removal through the Notifier's own bundle identity when a confirmation resolves elsewhere.
3. **`CallyardCompanion.app` (`dev.callyard.companion`, separate native GUI + OS menu bar process):** Runs as a lightweight menu-bar-resident (`LSUIElement = true` + GPUI accessory activation policy on macOS) desktop application driven by Callyard's local UDS `WatchSnapshot` + `StreamEvents` bus and authenticated operator RPCs. Closing all windows retains the app-owned `TrayIcon` instance; quitting or crashing Companion never impacts `callyard daemon` or active sessions.

### 2. Monorepo Placement & Zero-GUI-Leak Workspace Isolation

- Companion lives under **`apps/callyard-companion/`** as an **excluded nested Cargo workspace** (`exclude = ["apps/callyard-companion"]` in root `Cargo.toml`, with its own `[workspace]`, resolver, lint policy, release profile, and `--locked` `Cargo.lock`; root `.gitignore` adds `apps/callyard-companion/target/`).
- Imports `callyard-protocol` by relative path (`../../crates/callyard-protocol`) for a single source of truth on wire framing, RPCs, `WatchSnapshot`, `EventLogEntry`, `GuardrailMode`, and anti-header-forgery sanitization.
- Explicitly forwards local `test-support` and `driver` features in `apps/callyard-companion/Cargo.toml` ONLY for dev/test builds.

### 3. Rendering, System Tray & Native Window Panel Stack

- **UI Framework:** `gpui-kit = "=1.1.0"` (Apache-2.0; default `gpui-pre` feature selects official `gpui = "=0.3.0"`), plus `gpui-base`, `gpui-component`, `gpui-kit-assets`.
  - Uses `gpui-base` + 4 custom `.theme-schema.json` themes + native `gpui` Metal `canvas`/`PathBuilder`.
  - Bridges macOS `NSWorkspace.accessibilityDisplayShouldReduceMotion` into app `reduce_motion` state; drives active animation frames only during real traffic bursts (acknowledging `gpui`'s ~30fps inactive-window throttle when idle).
- **Strict Release Security Rule:** Release/enrolled `CallyardCompanion.app` bundles MUST be compiled **without** `driver`, `driver-in-release`, or `test-support` features — verified by inspecting Cargo `--message-format=json` compiler-artifact feature records (never merely stripped symbol names!) — and expose zero action-triggering URL schemes or CLI flags.
- **OS Menu Bar / System Tray:** Framework-agnostic **`tray-icon = "=0.29.0"`** (`--locked`, NOT `gpui-tray@0.3.0`) behind `SystemTrayBackend`. Created inside `gpui`'s `run` callback on the main thread, retained at application scope so dropping windows never removes the icon, posting clicks only to an async channel, and never rebuilding an open menu. On Linux (`M7a`), use `default-features = false, features = ["ksni"]` for pure D-Bus `StatusNotifierItem` without GTK3.
- **Native macOS Non-Activating Panel Shim (`[PROVED BY M4.5a-01 SPIKE]`):** Because `gpui`'s `WindowKind::PopUp` and `Floating` do not match a docked non-activating sidebar/sliver, AND because `gpui-kit`'s `driver.rs` suppresses normal macOS activation (so driver tests cannot prove real focus behavior!), **`M4.5a-01` runs a release-mode macOS spike** verifying the native `NSPanel`/style-mask/collection-behavior/IME/keyboard focus contract — with an explicit **fallback architecture** (separate non-activating `NSPanel` edge sliver + standard interactive sidebar window) if single-window panel + composer IME proves incompatible.

### 4. Kernel-Verified Companion Authentication (`OperatorSurface::Companion`) & Enrollment Contract

**Amends `ADR-0004`, `ADR-0007`, and `AGENTS.md` Rule 4 explicitly:**
`verify_peer_pid_operator_terminal` remains untouched (continuing to reject detached `ppid <= 1`, TTY-less, and agent processes). Companion uses a separate, explicitly bounded `OperatorSurface::Companion` authority representing **an enrolled, validly signed running application identity operating through its interactive UI** (never overclaiming `LOCAL_PEERTOKEN` or `ppid == 1` as cryptographic proof of Finder/human click provenance; like `OutsideTerminal`, this defends against confused, prompt-injected, or sandboxed agents, NOT hostile unsandboxed code running as the same OS user).

1. **Static Enrollment Contract (`callyard companion trust [--revoke]`):**
   - Resolves the canonical installation path from the daemon owner's home (`~/.local/share/callyard/CallyardCompanion.app`), verifying directory/file ownership, symlink absence (`O_NOFOLLOW`), and non-`/tmp`/non-`/var/folders` path.
   - Evaluates a `SecStaticCode` reference with strict flags (nested code, strict bundle structure, sealed resources, applicable architecture).
   - Inspects signing identifier (`dev.callyard.companion`), executable name (`callyard-companion`), permitted entitlements (zero restricted entitlements), signing policy (**unsigned: reject**; **ad-hoc: permit explicit exact-build enrollment**; **local self-signed cert: permit when configured and validated, NEVER silently falling back to ad-hoc if an explicit identity fails**; **hardened runtime: require for enrolled builds if `M4.5a-01` spike succeeds**).
   - Extracts architecture-specific `cdhash` via Security.framework signing info, binds enrollment atomically to `(canonical_path, signing_id, cdhash, signing_policy)`, and revalidates immediately before SQLite commit.
2. **Dynamic Peer Verification & Live Stream Revocation (Kernel Calls Only — Zero `ps`/`lsof`):**
   - On connection, read peer UID/PID and macOS `LOCAL_PEERTOKEN` audit token (fail closed if unavailable or UID/login-session mismatches daemon authority).
   - Obtain dynamic `SecCode` via `SecCodeCopyGuestWithAttributes` on the audit token, run `SecCodeCheckValidity` (dynamic validity!), verify running executable path matches enrolled path, verify running `cdhash` matches enrolled `cdhash`, and apply eligibility checks (`ppid == 1`, zero agent ancestor/env markers).
   - **Immediate Revocation:** Running `callyard companion trust --revoke` (or enrolling a replacement build) immediately invalidates and disconnects all active `OperatorSurface::Companion` streams and rejects subsequent privileged RPCs on existing connections.
3. **Explicit RPC & Parameter Allowlist (NEVER Mapped to `OutsideTerminal`):**
   - **Permitted for `OperatorSurface::Companion`:** `Ping` (with protocol capability handshake), `WatchSnapshot`, `StreamEvents`, `Show`, `List`, `ListOwed`, `OpLookup` (scoped to `"operator:companion"`), `PreviewRecipients`, `GetConfirmationDetail`, `FocusMember`, `FocusAlert`, `DismissAlert`, `MarkOperatorReplyRead`, `Send` (operator mailbox), `Reply` (operator mailbox), `Pause`, `Resume` (`drop_held == false` by default; `drop_held == true` allowed only with explicit UI confirm, never silent), `SetDnd`, `SetMute`, `SetQuietHours`, `SetAlertConfig` (`urgent_sound` / `paired_audio_fallback` / `owed_reminder_secs`), `ConfirmDecision` (only when `initiator_surface != Companion`), `RevokeConfirmation`, `BrbCancel` (only non-`--then` runs, matching `brb_store.rs` restriction), and group CRUD (`CreateGroup`, `UpdateGroup`, `DeleteGroup`, `SetGroupMembers`, `ReorderGroups`).
   - **Strictly Forbidden for `OperatorSurface::Companion` (Outside Terminal ONLY):** `guardrails_mode`, daemon `event-command`s, `install`/`dev-install`/`uninstall`, `purge`, `brb --then`, and `companion trust`.
   - **Surface-Scoped `op_id` Namespace:** Companion uses `"operator:companion"` while outside terminals use `"operator:terminal"`, preventing cross-surface `OpLookup` leakage of cached `OutsideTerminal` results while sharing one `"operator"` rate-limit budget and one durable operator mailbox.
   - **Protocol Compatibility:** `Ping` / handshake advertises `protocol_capabilities` so mixed-version CLI/Companion/daemon upgrades fail clearly instead of misinterpreting fields.

### 5. Complete Approval Surface Matrix & Hardened `ConfirmDecision`

Resolves first-enrollment bootstrap cleanly without deadlocking fresh installs or breaking `M3`/`M4` tests:

| Initiator Surface | Eligible Approval Surface(s) in `standard` Mode |
|---|---|
| Unjoined authenticated root proposing membership | `OutsideTerminal`, enrolled `Companion`, or `CallyardNotifier` |
| `OutsideTerminal` high-impact action (`--then`, `purge`, `event-command`, urgent ACL, `guardrails`) | Enrolled `Companion`, `CallyardNotifier`, or (when neither is available / in headless CLI fallback) explicit interactive outside-terminal confirmation displaying the full binding summary |
| `OutsideTerminal` first `companion trust` enrollment | `CallyardNotifier` if authorized/available, OR explicit interactive outside-terminal bootstrap ceremony displaying `(bundle_path, signing_id, cdhash)` + typed confirmation phrase (never silent); `companion trust --revoke` works directly from `OutsideTerminal` without needing Companion |
| `Companion` (for any future confirmable action) | `OutsideTerminal` or `CallyardNotifier` (**NEVER `Companion` itself**) |
| Lifecycle hook | No independent operator authority |

**Confirmation State Machine & Display Contract:**
1. **Single Converged Path:** CLI, `CallyardNotifier`, and `Companion` all converge on one SQLite decision engine checking `(confirmation_id, binding_sha256, approver_surface_eligibility, broker_sleep_reconciled_expiry)`.
2. **Explicit Transitions:** `pending → confirmed | denied | expired`; `confirmed → consumed | revoked | expired`. `RevokeConfirmation` revokes live unconsumed `confirmed` grants.
3. **Full Structured Display Payload (Zero Blind Approvals):** Store full structured action details (`display_json` + untruncated `display_summary` — e.g. complete `--then` command; structured `event-command` executable, argv array, cwd, timeout, policy with explicit control/whitespace escaping) in `pending_confirmations`, retrieved on-demand via `GetConfirmationDetail` (kept OUT of general `event_log` payloads!). Companion refuses inline approval if payload is missing/truncated.
4. **Atomic `RecordExternalIntent` & Migration:** Consume confirmation and record external intent in ONE SQLite tx; expire legacy V4 pending grants lacking the new mandatory metadata during V5 migration; deduplicate proposals by `(origin, binding_sha256)` and bind membership-specific approvals to immutable `(conversation_id, membership_epoch)`.
5. **Best-Effort Notifier Withdrawal:** On resolution, emit `confirmation_resolved` and invoke `CallyardNotifier.app withdraw --id <id>` asynchronously (best-effort; DB state is authoritative; late notifier callbacks return obsolete without mutating outcome). High-impact notifier banners offer `Review` / `Deny` when Companion is enrolled; menu bar `Attention` items always open full details in the sidebar rather than 1-click approving blindly.

### 6. First-Class Operator Mailbox & Typed `SenderPrincipal` SQL

1. **Reserved Names:** Reserve `operator` and `callyard` (case-insensitive) against `joinas`/`rename`. V5 migration checks any preexisting active/offline rows cleanly before enforcing reservation while preserving historical message sender attribution.
2. **Durable `operator_mailbox` Table:** `operator_mailbox (msg_id TEXT PRIMARY KEY REFERENCES messages(msg_id) ON DELETE CASCADE, parent_msg_id TEXT NULL, sender_conv_id TEXT NULL, sender_epoch INTEGER NULL, sender_name TEXT NOT NULL, received_at INTEGER NOT NULL, read_at INTEGER NULL, dismissed_at INTEGER NULL)` — survives restarts, stream gaps, and retention sweeps cleanly (`MarkOperatorReplyRead` / dismiss RPCs).
3. **Canonical Machine-Readable Header Preserved:** Operator-sent messages render with **`callyard operator #k7q type 2: ...`** (preserving Claude's `callyard operator #` envelope extractor and exact rendered-envelope SHA-256 correlation across dispatch & observation!). Arrows (`→`) appear only in Companion UI presentation.
4. **Typed `SenderPrincipal` SQL (Eliminating SQLite `NULL` Comparison Bugs):** Replace nullable `sender_conv_id` comparisons in recipient resolution and rate limiting with explicit `SenderPrincipal::Member { conv_id, epoch }` vs `SenderPrincipal::Operator` queries (one shared operator rate-limit bucket across Companion + CLI; pair limits track operator→member; member→operator replies bounded by dedicated budget & mailbox cap). Operator Type 1–3 mail uses the ordinary peer lane respecting `pause` & `dnd`.
5. **Reply Routing & Authorization:** Member replies to operator messages execute atomically in one idempotent tx + reply barrier: validate frozen participant & parent → register `short_id` & store reply → insert `operator_mailbox` row → update parent delivery → close only that member's `request_obligations` row → append events (never misrouting group replies to sibling peers unless extra recipients are explicitly requested & validated). Operator reply participation is authorized explicitly (separate from read-only inspection).

### 7. SQLite Schema `V5` Hierarchical Groups, Broadcast Parity & In-Tx Ordered Event Publication

1. **Schema `V5` (`groups`, `group_members`, `memberships.display_order`, `alerts.dismissed_at`):**
   - `groups (group_id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, parent_group_id TEXT NULL REFERENCES groups(group_id), display_order INTEGER NOT NULL DEFAULT 0, revision INTEGER NOT NULL DEFAULT 1, description TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)` + explicit index on `(parent_group_id, display_order)`.
   - `group_members (group_id TEXT NOT NULL REFERENCES groups(group_id), conversation_id TEXT NOT NULL, membership_epoch INTEGER NOT NULL, display_order INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (conversation_id, membership_epoch), FOREIGN KEY (conversation_id, membership_epoch) REFERENCES memberships(conversation_id, epoch))` — composite FK matching `memberships(conversation_id, epoch)` cleanly and enforcing at most one group per membership!
   - `memberships.display_order INTEGER NOT NULL DEFAULT 0` (persisting ungrouped session order across reclaims).
   - `alerts.dismissed_at INTEGER NULL` (durable `Attention` alert dismissal separate from historical `recent_alerts`, with coalescing rules clearing/re-opening cleanly).
2. **Lifecycle & Routing Invariants:**
   - Unified `@target` namespace (`all`/`operator`/`callyard` reserved; zero collision with active/offline member names); acyclic nesting depth ≤ `8` validated in `Immediate` tx.
   - **Group delete:** Transactionally reparent child groups (`UPDATE groups SET parent_group_id = ?`) and move `group_members` to `parent_group_id` (or delete `group_members` rows if top-level, returning members to ungrouped) BEFORE deleting the parent group row.
   - **`/clear` reclaim:** Capture predecessor's `(group_id, display_order)` and ungrouped `display_order` BEFORE `leave_conversation_tx`, then insert/restore onto the newly created successor `(new_conv_id, new_epoch)` inside the same reclaim transaction!
   - **`leave` & `sweep_gone_members`:** Delete `group_members` rows on `leave` and `gone`; retain on `offline` (matching UI chip `→ @backend (2 active, 1 offline)`).
   - **Post-Resolution Broadcast Parity & Staleness Guard:** Evaluate broadcast classification AFTER resolving the full deduplicated target set (including nested groups, mixed explicit targets, reply extras): `is_broadcast = true` whenever `@all` is used OR a group resolves to ≥ `2` targets covering all eligible yard members (single-member group in a 1-member yard does NOT falsely trigger broadcast). Provide broker **`PreviewRecipients`** RPC returning exact active/offline counts, broadcast flag, and canonical `(conv_id, epoch)` `recipient_digest`; re-verify inside the Send tx (after idempotency lookup so cached retries succeed) for groups, direct, and multi-select sends! Group edits also accept `expected_revision`.
   - **ACLs & Federation:** Group mutations require operator (`standard`/`relaxed`) or **joined** local root via `YardControl` in bounded `yolo`. Groups are strictly local-only (`@group@machine` explicit error; remote `M7` peers denied). Groups do not allocate unified short IDs.
3. **Committed-`event_log` Ordered Publication Architecture (Zero Out-of-Order Drops, Zero Deadlocks):**
   - All state-changing transactions (`create_message_tx`, `worker.rs` attempting/accepted/unknown/retry, replies, obligations, confirmations, groups, alerts, startup recovery) append their events to `event_log` **inside the same SQLite transaction** (zero extra `fsync`s), carrying `(conversation_id, epoch, target_expr, group_name)` while **preserving all canonical existing event names** (`message_sent`, `message_replied`, `alert_sent`, `alert_delivery_completed`) alongside new `delivery_attempting`, `delivery_accepted`, `delivery_unknown`, `obligation_owed`, `group_changed`, `confirmation_created`, `confirmation_resolved`, `operator_reply_received`.
   - After commit (NEVER while holding SQLite lock!), transactions trigger a lightweight wakeup to a **single ordered `EventLogPublisher`** that reads committed rows strictly in ascending `seq` order, advances `published_seq` monotonically, broadcasts to live subscribers (subscriber ring raised to `512` entries to survive max 64-recipient fan-out bursts without false gaps), and dispatches external `execve` event commands asynchronously off the publisher path — with a periodic fallback tick recovering any missed wakeup.
   - `WatchSnapshot` enforces a **total serialized response budget (`<= 768 KiB`, safely below the 1 MiB wire cap)** alongside authoritative totals (`attention_total_count`, `total_members`, `total_groups`, `total_pending_confirmations`) and truncation flags so the `Attention` badge can never lie as `0` when rows are omitted.

### 8. Canonical Lock Ordering, Stale-Safe `FocusMember` & Deferring `SendTerminalInput`

1. **Canonical Lock Order:** `per_surface_locks (sorted by (host_kind, host_instance, host_surface), map mutex released before acquiring entry lock) → global_pause → conversation_barriers (sorted by conv_id) → store`. Every ownership-changing path (normal registration, same-PID plugin registration, async host enrichment with stale-`attachment_gen` guard, session end, host quit, focus) participates and re-reads ownership after acquiring locks.
2. **Stale-Safe `FocusMember` & Host Outcomes:** Upgrade `FocusMember` to require active-attachment lookup, accept expected `(conversation_id, membership_epoch, attachment_gen)` from Companion (rejecting mid-flight name swaps), execute 3-phase `FocusAlert` validation, implement genuine `focus_validated` in `tmux` (explicitly handling 0 / 1 / multiple attached clients instead of discarding `switch-client`) and `rex`, and separate **`HostSelection`** from **`OsWindowActivation`** (`Focused`, `SelectedWindowNotRaised`, `Refused { resume_cmd }`).
3. **`SendTerminalInput` Deferred:** Cut from `M4.5a` into its own dedicated future ADR (`ADR-0013` if pursued later); 1-click `FocusMember` covers manual typing safely.

### 9. Cross-Platform Platform-Adapter Traits (`SystemTrayBackend` & `WindowDockingBackend`)

- `SystemTrayBackend`: macOS `tray-icon` (`M4.5a`), Linux `tray-icon` + `ksni` (`M7a`), Windows `tray-icon` (`M7c`).
- `WindowDockingBackend`: `FloatingNoopBackend` (`M4.5a` & permission-denied fallback), macOS `AXUIElement` + `AXObserver` (dedicated `CFRunLoop` worker thread, coalesced async resize requests, self-induced event suppression, post-snap frame readback, ownership-aware crash-safe original-frame restoration including app ID + PID start time + window ID + display ID + applied frame + docking gen) in `M4.5b`, Linux X11/compositor IPC (+ floating fallback) in `M7a`, Windows Win32 in `M7c`.

## Consequences

- **Positive:** Every blocker raised by both `claude-opus-5-6` (`xhigh`) and `gpt-6.3-astra` (`xhigh`) is resolved cleanly before implementation; SQLite FK/null/upgrade traps, event ordering races, enrollment bootstrap deadlocks, header-grammar correlation, and release security gates are locked in upfront.
- **Trade-offs:** `M4.5a` starts with a concrete vertical signing/auth/tray/panel spike (`M4.5a-01`) before full UI implementation so real macOS platform behavior is verified with evidence first.
