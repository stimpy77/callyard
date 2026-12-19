# Milestone M7 — Cross-Platform (Linux, Windows) & Federation (LAN + A2A Bridges)

- **Status:** `NOT_STARTED`
- **Spec Step:** Build Order Step 7
- **Predecessor Tag:** `milestone/m6`
- **Target Tags:** `milestone/m7a`, `milestone/m7b`, `milestone/m7c`, `milestone/m7d`

## Scope IN
Delivered as four independently reviewable, separately tagged sub-milestones:

### M7a — Linux Support (`milestone/m7a`)
- `systemd --user` service unit in `callyard install`/`uninstall`.
- Linux peer credentials (`SO_PEERCRED`) + `/proc/<pid>/stat` process-tree ancestry check for Operator Authority Gate.
- Boot ID via `/proc/sys/kernel/random/boot_id`.
- Freedesktop D-Bus desktop notifications (`callyard-notify` Linux backend) with action capability discovery and DND tolerance.
- Verified live on `mercury` / `saturn` (Ubuntu) or Kiri Linux VM.

### M7b — LAN Encrypted Paired Bridge (`milestone/m7b`)
- `callyard-bridge` LAN transport: mutually authenticated encrypted connections with pinned Ed25519 node keys, explicit pairing, revocation, and per-machine ACLs.
- Remote addressing `@name@machine` integrated cleanly into `list`, `find`, `send`, and `reply`.
- Deduplication by `(origin_machine_id, msg_id)` and explicit separation of remote broker receipt vs remote harness acceptance.
- Remote enrollment and cross-machine broadcasts disabled by default.
- Verified live Mac (`tardis`) ↔ Linux (`mercury`/`saturn`).

### M7c — Windows Support (`milestone/m7c`)
- Named pipe IPC with user-specific DACLs and peer process verification.
- Windows user startup registration (`install`/`uninstall`), Windows boot/uptime cause detection, and Windows Toast notifications.
- Cross-compilation & Windows CI/VM verification.

### M7d — A2A Internet Bridge (`milestone/m7d`)
- Linux Foundation **Agent2Agent (A2A)** protocol adapter in `callyard-bridge`.
- Explicitly opted-in local members publish A2A Agent Cards (name, description, skills); external A2A agents appear as remote peers in the yard directory while local IPC remains Callyard-native.
- Credentials stay strictly inside the daemon/bridge (never exposed to agent sandboxes); hop limits prevent cross-network loops.

## Scope OUT (Post-M7 Backlog)
- Groups (`@reviewers`), file attachments by reference, multiple Claude config profiles (from `docs/SPEC.md` L111 — track as `M8+` once `M7` completes).

## Task Checklist
- [ ] `M7a-01`: Implement Linux `SO_PEERCRED` + `/proc` operator gate, `/proc/sys/kernel/random/boot_id`, `systemd --user` installer, and freedesktop notifications; verify on Linux & tag `milestone/m7a`.
- [ ] `M7b-01`: Implement LAN encrypted paired bridge (`@name@machine`, pinned Ed25519 keys, pairing/revocation/ACLs, dedup); verify Mac↔Linux & tag `milestone/m7b`.
- [ ] `M7c-01`: Implement Windows named pipes + DACLs, startup service, and Toast notifications; verify & tag `milestone/m7c`.
- [ ] `M7d-01`: Implement A2A Internet bridge (Agent Card export + external A2A peer directory + task routing + hop limits); verify interop & tag `milestone/m7d`.

## Hard Exit Gate
Each sub-milestone (`m7a`..`m7d`) runs `./scripts/verify-milestone.sh m7<x>`, records evidence under `docs/evidence/M7/`, updates `docs/STATUS.md`, fills its sub-section in the Review Packet below, tags `milestone/m7<x>`, and pauses for operator review.

## Review Packet
*(Populated per sub-milestone `M7a`..`M7d`.)*

- **M7a (`milestone/m7a`):** `git diff milestone/m6..milestone/m7a` — `PENDING`
- **M7b (`milestone/m7b`):** `git diff milestone/m7a..milestone/m7b` — `PENDING`
- **M7c (`milestone/m7c`):** `git diff milestone/m7b..milestone/m7c` — `PENDING`
- **M7d (`milestone/m7d`):** `git diff milestone/m7c..milestone/m7d` — `PENDING`
