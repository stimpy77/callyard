# Callyard — Agent & Harness Operating Guide

> This repository's `docs/` directory is the **sole authoritative implementation plan** for Callyard (superseding any harness-private plan artifacts). It is designed so **any coding agent or harness** (Claude Code, Codex, Antigravity CLI `agy`, pi, omp, OpenCode) can resume implementation seamlessly and **any reviewer** can audit every completed milestone independently.

## 1. Mandatory First Reads When Starting or Resuming

Before editing any file or running implementation commands, read these four files in order:

1. [`docs/STATUS.md`](docs/STATUS.md) — active milestone, task progress, git tags, open operator items, blockers, and exact resume pointer.
2. [`docs/adr/README.md`](docs/adr/README.md) — index of accepted ADRs that supersede or refine [`docs/SPEC.md`](docs/SPEC.md). **Where an accepted ADR conflicts with `docs/SPEC.md`, the ADR wins.**
3. Active milestone dossier in [`docs/milestones/`](docs/milestones/) — Scope IN/OUT, task IDs, exit gates, and Review Packet.
4. Relevant ADRs in [`docs/adr/`](docs/adr/) — locked scope, broker contracts, and empirical probe verdicts.

Reference documents (read as needed):
- [`docs/SPEC.md`](docs/SPEC.md) — verbatim locked baseline specification imported from `plan-for-review.md`.
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — crate boundaries, SQLite schema, wire protocol, security & delivery invariants.
- [`docs/RESEARCH_NOTES.md`](docs/RESEARCH_NOTES.md) — empirical verification log (`[VERIFIED]` backed by `docs/evidence/`) and remaining assumptions awaiting `M1b`.
- [`docs/PROBE_PLAYBOOK.md`](docs/PROBE_PLAYBOOK.md) — empirical probe methodology, 2–3 month / upgrade re-qualification cadence, and repeatable 5-step checklist for onboarding new harnesses.
- [`docs/IMPLEMENTATION_PLAN_REVIEW.md`](docs/IMPLEMENTATION_PLAN_REVIEW.md), [`docs/PLAN_REVIEW_CLAUDE.md`](docs/PLAN_REVIEW_CLAUDE.md), [`docs/M0_2_REVIEW.md`](docs/M0_2_REVIEW.md), & [`docs/M0_2_REVIEW_CLAUDE.md`](docs/M0_2_REVIEW_CLAUDE.md) — archived independent plan & `M0.2` reviews integrated in `M0.2`/`M0.3` (`ADR-0004`).

## 2. Hard Non-Negotiable Rules

1. **No `session-link` code copied:** Never copy code from `session-link` (or any employer-owned repository). `session-link` supplies behavior and test ideas via `docs/SPEC.md` only; implement exclusively from `docs/SPEC.md`, `docs/adr/`, public harness documentation, and live empirical probes recorded under `docs/evidence/`. (Operator employment-terms verification remains tracked as an open operator item in `docs/STATUS.md`.)
2. **One milestone at a time; pause for human review between milestones:**
   - Complete all checklist tasks in the active milestone dossier (`M0` → `M1a` → `M1b` → `M2a` → `M2b` → `M3` → `M4` → `M5` → `M6` → `M7a..d`).
   - Run `./scripts/verify-milestone.sh <mN>` and save durable verification output under `docs/evidence/<MN>/`.
   - Update `docs/STATUS.md` and populate the **Review Packet** section of `docs/milestones/<MN>-*.md`.
   - Commit cleanly and create annotated git tag `milestone/<mN>` (e.g., `milestone/m0.2`, `milestone/m1a`).
   - **STOP and present the Review Packet for operator sign-off** before starting the next milestone.
3. **Protect the operator's real machine & sessions:**
   - Use disposable harness profiles and disposable workspaces for all probes and live tests; never touch Jon's live sessions.
   - Where a harness cannot be fully isolated, back up its existing config first and show the exact diff before/after.
   - Redact credentials, real prompts, and personal paths before committing logs under `docs/evidence/`.
   - Never initiate a real reboot unattended; agree the time with the operator and have them trigger it.
4. **Never weaken invariants to make tests pass:**
   - **Hybrid operator authority & bounded `yolo` mode (`ADR-0004`):** Default `standard` mode defends against confused, over-eager, or prompt-injected agents (not hostile unsandboxed code running as the same OS user), drops bogus `0600` file-secret claims, rejects detached `ppid 1` processes, requires atomically bound OOB confirmation for high-impact actions (`purge`, `brb --then`, urgent ACLs, telemetry/event-command/install/guardrail edits), and labels unsandboxed modes transparently. Explicit operator-enabled bounded `yolo` mode (`--dangerously-skip-guardrails`, verified on cold start) lets authenticated local roots run membership/subscription/`dnd`/`mute`/`pause`/`resume`/ordinary `brb` (attributed to `@<agent>`, never `callyard operator`) without prompts, while keeping host-impacting controls (`--then`, `purge`, daemon event commands, telemetry, `install`/`uninstall`, guardrail switching) strictly operator-only, visibly badged, and never granted to remote `M7` peers.
   - **Speaking-session auth & per-principal ACLs (`ADR-0004`):** Broker derives sender identity from a verified caller↔attachment binding, never from CLI flags or env vars. Joined peers can only read authorized bodies (`show`) and never view `watch` or act for another session.
   - **Crash-safe delivery (`ADR-0004`):** Commit `attempting` to SQLite (`WAL`, `synchronous=FULL`) **before** any native harness I/O. One envelope per native submission in v1 (no batching). Never auto-replay `unknown` deliveries or fall back silently after an ambiguous push. Serialize `pause`/`leave`/`reclaim`/`dnd` through a dispatch barrier at native handoff.
   - **Anti-header-forgery:** Message bodies must NEVER forge a `callyard ...` header or operator notice (normalize Unicode line breaks, strip bidi & control chars without dropping text after unterminated CSI/OSC, and prefix every continuation line with `"  | "`).
   - **Safe external commands:** Never interpolate event data into shell strings (`execve` + fixed args + stdin JSON only). Bound the entire hook round-trip to 150 ms.
   - **No terminal typing / no transcript mutation / no prompt-cache busting:** Never use `send-keys` to deliver peer mail; never mutate harness transcripts; never alter system prompt prefixes or add MCP tool schemas.
   - **Zero listening network ports in v1 (`M0`–`M6`):** Optional `M6` OTel export is off by default and strictly opt-in outbound traffic with a field allowlist.
5. **Evidence-first discipline:**
   - `[VERIFIED]` is allowed **only** when backed by a recorded file under `docs/evidence/` containing exact harness versions and command output.
   - Pre-M0 claims without an in-repo evidence file MUST be labeled `[PRIOR-REVIEW]`.
   - `M1a`/`M1b` probes produce machine-readable JSON verdict files validated by `scripts/verify-milestone.sh`.
6. **Respect locked ADRs:** Check [`docs/adr/README.md`](docs/adr/README.md) before proposing changes (`ADR-0001` through `ADR-0004`, plus `ADR-0005`..`ADR-0011` as `M1` completes).

## 3. Repository Layout

| Path | Purpose |
|---|---|
| `docs/SPEC.md` | Verbatim baseline specification |
| `docs/adr/README.md` | Index of ADRs overriding/refining `docs/SPEC.md` |
| `docs/STATUS.md` | Live milestone dashboard, open operator items, and resume pointer |
| `docs/ARCHITECTURE.md` | System topology, state machines, SQLite schema, crate contracts |
| `docs/milestones/` | Per-milestone dossiers (`M0`, `M1a`, `M1b`, `M2a`, `M2b`, `M3`–`M7`) |
| `docs/adr/` | Numbered Architecture Decision Records |
| `docs/evidence/M*/` | Durable probe outputs, JSON verdicts, version stamps, test run logs |
| `crates/` | Rust Cargo workspace compiling into the single `callyard` binary |
| `adapters/` | `swift-notifier`, `agy-plugin`, `pi-extension`, `omp-extension`, `opencode-plugin` |
| `probes/` | Reproducible, rerunnable empirical qualification scripts (`M1a`+) |
| `scripts/verify-milestone.sh` | Uniform fail-closed verification gate runnable from any harness |

## 4. Reviewing Prior Milestones

To review any completed milestone independently:

```sh
git log --stat milestone/<prev>..milestone/<curr>
git diff milestone/<prev>..milestone/<curr>
# And read docs/milestones/<curr>-*.md (Scope IN/OUT + Review Packet)
```

For `m0.3`: `git diff milestone/m0.2..milestone/m0.3` and `git show --stat milestone/m0.3`.

## 5. Toolchain Baseline (`tardis.local`, macOS ARM64)

- Rust: `rustc 1.100.1` / `cargo 1.100.1` (edition `2024`)
- Swift: `swiftc 6.4.4`
- JS/TS: `node v26.13.1`, `bun 1.4.5`
- Installed harnesses/hosts at project start: `claude 2.1.352`, `codex-cli 0.179.0`, `agy 1.6.1`, `cmux 2.0.0`, `pi 1.10.0`, `omp 19.8.1`, `opencode 2.6.3`
