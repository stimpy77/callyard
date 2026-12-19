# Callyard — Agent & Harness Operating Guide

> This repository is designed so **any coding agent or harness** (Claude Code, Codex, Antigravity CLI `agy`, pi, omp, OpenCode) can resume implementation seamlessly and **any reviewer** can audit every completed milestone independently.

## 1. Mandatory First Reads When Starting or Resuming

Before editing any file or running implementation commands, read these three files in order:

1. [`docs/STATUS.md`](docs/STATUS.md) — active milestone, task progress, git tags, open operator items, blockers, and exact resume pointer.
2. Active milestone dossier in [`docs/milestones/`](docs/milestones/) — Scope IN/OUT, task IDs, exit gates, and Review Packet.
3. Relevant Architecture Decision Records in [`docs/adr/`](docs/adr/) — locked scope & empirical probe decisions that supersede or refine [`docs/SPEC.md`](docs/SPEC.md).

Reference documents (read as needed):
- [`docs/SPEC.md`](docs/SPEC.md) — verbatim locked specification imported from `plan-for-review.md`.
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — crate boundaries, SQLite schema, wire protocol, security & delivery invariants.
- [`docs/RESEARCH_NOTES.md`](docs/RESEARCH_NOTES.md) — prior-review notes and harness assumptions awaiting empirical verification in `M1`.

## 2. Hard Non-Negotiable Rules

1. **No `session-link` code copied:** Never copy code from `session-link` (or any employer-owned repository). `session-link` supplies behavior and test ideas via `docs/SPEC.md` only; implement exclusively from `docs/SPEC.md`, `docs/adr/`, public harness documentation, and live empirical probes recorded under `docs/evidence/`. (Operator employment-terms verification remains tracked as an open operator item in `docs/STATUS.md`.)
2. **One milestone at a time; pause for human review between milestones:**
   - Complete all checklist tasks in the active milestone dossier.
   - Run `./scripts/verify-milestone.sh <mN>` and save durable verification output under `docs/evidence/<MN>/`.
   - Update `docs/STATUS.md` and populate the **Review Packet** section of `docs/milestones/<MN>-*.md`.
   - Commit cleanly and create annotated git tag `milestone/<mN>` (e.g., `milestone/m0.1`).
   - **STOP and present the Review Packet for operator sign-off** before starting milestone `N+1`.
3. **Never weaken invariants to make tests pass:**
   - Only the human operator — via **positive proof of an operator terminal** (never a weak "no agent ancestor" check that detached `ppid 1` processes defeat), a verified human-input hook pass, or out-of-band confirmation — may mutate yard membership, subscriptions, `brb`, `pause`/`resume`, mute/urgent ACLs, `dnd`/`quiet-hours`, or `purge`.
   - Commit delivery status `attempting` to SQLite (`WAL`, `synchronous=FULL`) **before** any native harness I/O. Never auto-replay `unknown` deliveries.
   - Message bodies must NEVER be able to forge a `callyard ...` header or operator notice (normalize Unicode line breaks, strip bidi & control chars without dropping text after unterminated CSI/OSC, and mark/indent every continuation line).
   - Never inject peer messages by typing into terminals (`send-keys`) or mutating harness transcript files.
   - Never alter a session's system prompt, conversation prefix, or tool schema for Callyard guidance (preserve prompt caches; unjoined sessions pay near-zero tokens).
   - Version 1 (`M0`–`M6`) opens **zero network ports**.
4. **Evidence-first discipline (especially M1+):**
   - `[VERIFIED]` is allowed **only** when backed by a recorded file under `docs/evidence/` containing exact harness versions and command output.
   - Claims carried over from pre-M0 reviews without an in-repo evidence file MUST be labeled `[PRIOR-REVIEW]` (and re-verified in `M1`).
   - Use `[DOCUMENTED]` for upstream documentation claims and `[ASSUMPTION]` for untested hypotheses. Never leave an `[ASSUMPTION]` or `[PRIOR-REVIEW]` claim unverified past its milestone gate.
5. **Respect locked ADRs:** Check `docs/adr/` before proposing changes (e.g., `ADR-0001`: `cmux classic` abandoned, short alias `cyrd`, `list`/`who`/`ls` kept, DND and open Type-2 tracking in `M4`; `ADR-0003`: bare short IDs in commands while keeping `#` for display).

## 3. Repository Layout

| Path | Purpose |
|---|---|
| `docs/SPEC.md` | Verbatim baseline specification |
| `docs/STATUS.md` | Live milestone dashboard, open operator items, and resume pointer |
| `docs/ARCHITECTURE.md` | System topology, state machines, SQLite schema, crate contracts |
| `docs/milestones/M0..M7.md` | Per-milestone scope, checklist IDs, exit gates, Review Packets |
| `docs/adr/` | Numbered Architecture Decision Records |
| `docs/evidence/M*/` | Durable probe outputs, version stamps, test run logs |
| `crates/` | Rust Cargo workspace compiling into the single `callyard` binary |
| `adapters/` | `swift-notifier`, `agy-plugin`, `pi-extension`, `omp-extension`, `opencode-plugin` |
| `probes/` | Reproducible empirical qualification scripts (`M1`+) |
| `scripts/verify-milestone.sh` | Uniform verification gate runnable from any harness |

## 4. Reviewing Prior Milestones

To review any completed milestone `mN` independently:

```sh
git log --stat milestone/m<N-1>..milestone/m<N>
git diff milestone/m<N-1>..milestone/m<N>
# And read docs/milestones/M<N>-*.md (Scope IN/OUT + Review Packet)
```

For `m0.1`: `git diff milestone/m0..milestone/m0.1` and `git show --stat milestone/m0.1`.

## 5. Toolchain Baseline (`tardis.local`, macOS ARM64)

- Rust: `rustc 1.100.1` / `cargo 1.100.1` (edition `2024`)
- Swift: `swiftc 6.4.4`
- JS/TS: `node v26.13.1`, `bun 1.4.5`
- Installed harnesses/hosts at project start: `claude 2.1.352`, `codex-cli 0.179.0`, `agy 1.6.1`, `cmux 2.0.0`, `pi 1.10.0`, `omp 19.8.1`, `opencode 2.6.3`
