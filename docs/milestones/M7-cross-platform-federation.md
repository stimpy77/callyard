# Milestone M7 — Cross-Platform (Linux, Windows) & Federation (LAN + A2A Bridges)

- **Status:** `NOT_STARTED`
- **Spec Step:** Build Order Step 7 (updated per `ADR-0004`, `Codex #9`, `Claude smaller points`)
- **Predecessor Tag:** `milestone/m6`
- **Target Tags:** `milestone/m7a`, `milestone/m7b`, `milestone/m7c`, `milestone/m7d`

## Cross-Cutting Federation Security Invariants (`ADR-0004` & `Codex #9`)
- **Remote peers NEVER inherit local `yolo` privileges** and can **never** mint local operator notices (type 5), operator approvals, or `brb` restart grants.
- Preserve explicit separation between **remote broker durable receipt** and **remote harness acceptance**.
- Enforce machine-scoped recipient identity (`@name@machine`), authenticated origin, revocation of queued work for revoked peers, bounded remote retry scope, and an explicit allowlist of metadata permitted to leave the machine.
- Requalify the operator authority & isolation boundary **independently** on Linux (`M7a`) and Windows (`M7c`).

## Scope IN
Delivered as four independently reviewable, separately tagged sub-milestones:

### M7a — Linux Support (`milestone/m7a`)
- `systemd --user` service unit in `callyard install`/`uninstall`.
- Linux peer credentials (`SO_PEERCRED`) + `/proc/<pid>/stat` process inspection + independent requalification of the operator authority & sandbox boundary on Linux.
- Boot ID via `/proc/sys/kernel/random/boot_id`.
- Freedesktop D-Bus desktop notifications (`callyard-notify` Linux backend) with action capability discovery and DND tolerance.
- Verified live on `mercury` / `saturn` (Ubuntu) or Kiri Linux VM.

### M7b — LAN Encrypted Paired Bridge (`milestone/m7b`)
- `callyard-bridge` LAN transport: mutually authenticated encrypted connections with pinned Ed25519 node keys, explicit pairing, revocation (including revoking queued outbound/inbound work), and per-machine ACLs.
- Remote addressing `@name@machine` integrated cleanly into `list`, `find`, `send`, and `reply`, preserving **recipient-level deduplication** (or atomic frozen remote recipient-set deduplication) keyed by `(origin_machine_id, msg_id, recipient_conv_id, recipient_epoch)` so a partial transfer followed by a retry delivers exactly one copy to each of two recipients on the same remote machine (`Codex M5–M7`).
- Remote enrollment and cross-machine broadcasts disabled by default.
- Tests explicitly cover two recipients on one remote machine with partial transfer + retry, duplicate receipt, revoked peer rejection & queue revocation, and denial of remote operator notices/approvals in every local mode (including local `yolo`).
- Verified live Mac (`tardis`) ↔ Linux (`mercury`/`saturn`).

### M7c — Windows Support (`milestone/m7c`)
- Named pipe IPC with user-specific DACLs and peer process verification + independent requalification of the Windows operator authority & isolation boundary.
- Windows user startup registration (`install`/`uninstall`), Windows boot/uptime cause detection, and Windows Toast notifications.
- Cross-compilation & Windows CI/VM verification.

### M7d — A2A Internet Bridge (`milestone/m7d`)
- **Pre-implementation check (`Claude smaller points`):** Re-evaluate the maturity and current specification of Linux Foundation **Agent2Agent (A2A)** and AgentBridge immediately before freezing the `M7d` design (`ADR`).
- Explicitly opted-in local members publish A2A Agent Cards (name, description, skills, outbound metadata allowlist); external A2A agents appear as remote peers in the yard directory while local IPC remains Callyard-native.
- Credentials stay strictly inside the daemon/bridge (never exposed to agent sandboxes); hop limits and import/export loop tests prevent cross-network amplification; remote A2A agents can never mint local operator controls.

## Scope OUT (Post-M7 Backlog)
- Groups (`@reviewers`), file attachments by reference, multiple Claude config profiles (from `docs/SPEC.md` L111 — track as `M8+` once `M7` completes).

## Task Checklist
- [ ] `M7a-01`: Implement Linux `SO_PEERCRED` + `/proc` operator gate (independently requalified), `/proc/sys/kernel/random/boot_id`, `systemd --user` installer, and freedesktop notifications; verify on Linux & tag `milestone/m7a`.
- [ ] `M7b-01`: Implement LAN encrypted paired bridge (`@name@machine`, pinned Ed25519 keys, pairing/revocation/ACLs, dedup, duplicate-receipt & revoked-peer tests, remote-operator-denial tests); verify Mac↔Linux & tag `milestone/m7b`.
- [ ] `M7c-01`: Implement Windows named pipes + DACLs (independently requalified), startup service, and Toast notifications; verify & tag `milestone/m7c`.
- [ ] `M7d-01`: Re-evaluate A2A/AgentBridge maturity, implement A2A Internet bridge (Agent Card export + external A2A peer directory + task routing + hop/loop/revocation tests); verify interop & tag `milestone/m7d`.

## Hard Exit Gate
Each sub-milestone (`m7a`..`m7d`) runs `./scripts/verify-milestone.sh m7<x>` (which runs platform-native checks on the target OS without requiring a macOS Swift build on Linux/Windows, while validating previously recorded macOS evidence and structured `docs/evidence/M7/m7<x>.result.json` verdicts), updates `docs/STATUS.md`, fills its sub-section in the Review Packet below, tags `milestone/m7<x>`, and pauses for operator review.

## Review Packet
*(Populated per sub-milestone `M7a`..`M7d`.)*

- **M7a (`milestone/m7a`):** `git diff milestone/m6..milestone/m7a` — `PENDING`
- **M7b (`milestone/m7b`):** `git diff milestone/m7a..milestone/m7b` — `PENDING`
- **M7c (`milestone/m7c`):** `git diff milestone/m7b..milestone/m7c` — `PENDING`
- **M7d (`milestone/m7d`):** `git diff milestone/m7c..milestone/m7d` — `PENDING`
