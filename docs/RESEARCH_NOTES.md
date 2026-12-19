# Research Notes (Distilled from Pre-Implementation Reviews)

> Summarizes findings carried forward from the pre-M0 reviews (Codex + Antigravity `agy`) and the M0.2 plan reviews ([`IMPLEMENTATION_PLAN_REVIEW.md`](IMPLEMENTATION_PLAN_REVIEW.md) + [`PLAN_REVIEW_CLAUDE.md`](PLAN_REVIEW_CLAUDE.md)).
>
> **Evidence discipline (per `AGENTS.md` Rule #5):** No claim in this file is labeled `[VERIFIED]` because none has a backing evidence file under `docs/evidence/` yet. Items reported from prior review sessions are labeled `[PRIOR-REVIEW → M1a/M1b]` and MUST be independently reproduced and logged under `docs/evidence/M1a/` or `docs/evidence/M1b/` before promotion to `[VERIFIED]`.

## 1. Sandbox & IPC Transport Constraints
- **[PRIOR-REVIEW → M1a-01]** `agy` 1.6.x's macOS sandbox blocked `~/.local/state`, `~/.config`, `~/Library/Application Support`, and localhost HTTP (`Operation not permitted`), while `/tmp` was reachable.
- **[PRIOR-REVIEW → M1a-01]** Claude's plan review tested `codex sandbox` on `0.179.0` and found that both default and `workspace-write` sandboxes refuse Unix socket `connect()` in BOTH `/tmp` and `$HOME` (`Operation not permitted`) unless `network_access=true` (which opens network access and should NOT be recommended), while `workspace-write` allowed writing files in `/tmp`. Because Jon's local Codex config uses `danger-full-access`, probing only Jon's local settings would hide the default-sandbox blocker!
- **Architectural consequence (`M1a-01` → `ADR-0005`):** Probe **transports** (not just socket paths) under BOTH default sandboxes and Jon's settings: narrow UDS allowance in harness config, outside-sandbox hook/helper, vs. file-drop fallback (documenting loss of peer PID). Verify `/tmp` socket-dir hygiene (`0700`, owner UID, `O_NOFOLLOW`/symlink refusal, cleanup recovery).

## 2. Operator Authority, Isolation & Speaking-Session Auth
- **[PRIOR-REVIEW → M1a-03]** Default Codex (`default`, `workspace-write`) and documented Claude sandboxes can read user-owned `0600` files in `$HOME` and `/tmp`, so a `0600` file is NOT secret from agents.
- **[DOCUMENTED]** Codex `UserPromptSubmit` also fires for queued/programmatic user-input turns and exposes no proof of human authorship.
- **[PRIOR-REVIEW → M1a-03]** Agents can run shell commands, unset env vars, detach processes (`setsid`/double-fork → `ppid 1`), invoke `launchctl`, or inject keystrokes via `tmux send-keys` / `cmux` terminal send into same-user terminals.
- **Architectural consequence (`ADR-0004`, `M1a-03` → `ADR-0007`, `M1a-04` → `ADR-0008`):** Adopt the hybrid same-user threat model + per-mode isolation audit + explicit operator-enabled `standard`/`relaxed`/`yolo` guardrail modes. Authenticate the **speaking session** via a broker-verified caller↔attachment binding (`ADR-0008`), never CLI flags or env vars.

## 3. Per-Harness Technical Notes

### Claude Code (`2.1.352`+)
- **[DOCUMENTED]** Raw session inbox socket delivery respects Claude's approval rules (bypass-permissions sessions hold outside messages unless approved). Never abuse a session-owned child relay token to grant outside peer messages bypass-permissions trust.
- **[PRIOR-REVIEW / DOCUMENTED → M1a-02, M1a-03]** Claude Code `2.1.353`'s shipped plugin type definitions describe in-session plugin modules exposing:
  - `prompt.submit` / `command.run` with an `origin` field (`composer` = human Enter vs. peer/schedule/plugin/`unclassified` same-user socket) — a strong candidate for human-input proof!
  - Custom `/callyard` command handling without a model turn.
  - `$.http.fetch` and `$.http.stream` with `socketPath` (HTTP-over-UDS directly to the daemon!).
  - `$.prompt.submit` delivering text labeled with the plugin name.
  `M1a-02` probes this plugin route head-to-head against the raw inbox socket before `M2a` freezes the wire protocol!
- **[PRIOR-REVIEW / DOCUMENTED → M1b-02]** On `/clear`, Claude's session-end event reports the reason and ending session ID while the same process continues under a new session ID. `M1b-02` pairs end+start events by process; `M2` judges predecessor liveness by active attachment, not PID!
- **[ASSUMPTION → M1b-01]** Subagent discrimination must positively identify top-level roots and reject `agent_id` / child workers (`agent_type` alone is insufficient).

### Codex (`0.179.0`)
- **[PRIOR-REVIEW → M1a-02]** Native `codex queue` accepts thread UUID or exact name; app-server exposes `thread/queue/add` RPC permitting stable client correlation IDs (`M1a-02` qualifies CLI vs. RPC and verifies what "accepted" actually means).
- **[DOCUMENTED]** `PreToolUse` matches tool name (`Bash`); hook inspects `tool_input.command`. `UserPromptSubmit` matcher is ignored; hook inspects prompt payload.
- **[ASSUMPTION → M1a-02]** Idle resumed sessions receiving mail without prior human input (and across daemon-only restarts) must be live-tested on `0.179.0`.

### Antigravity CLI (`agy 1.6.1`)
- **[DOCUMENTED]** `hooks.json` supports `SessionStart`, `PreToolUse`, `PostToolUse`, `PreInvocation`, `PostInvocation`, `Stop`. No `PostCompact` hook exists; standing guidance restoration runs via `PreInvocation`.
- **[DOCUMENTED]** `PreInvocation` supports `terminationBehavior: "terminate"` + `injectSteps`, enabling deterministic zero-token `/callyard joinas ...` interception.
- **[DOCUMENTED]** Top-level vs. subagent check: `conversationId == rootConversationId` (or `$ANTIGRAVITY_CONVERSATION_ID == $ANTIGRAVITY_ROOT_CONVERSATION_ID`).
- **[PRIOR-REVIEW / DOCUMENTED → M1b-01]** `PostToolUse` correlates via `toolCall.id` / `$ANTIGRAVITY_SOURCE_METADATA`.
- **[DOCUMENTED]** Plugin sidecars (`sidecar.json`) have `agentapi send-message` on `PATH` (omit `--as-user`); `agy 1.6.x` also has `agy server` (`M1a-02` tests both plus `PreInvocation` fallback).
- **[PRIOR-REVIEW / DOCUMENTED → M1b-02]** `/clear` creates an unlinked `conversationId`; `agy` gets no `/clear` reclaim offer.

### pi (`1.10.0`), omp (`19.8.1`), OpenCode (`2.6.3`)
- **[DOCUMENTED]** `pi 1.10.0` exposes `previousSessionFile` on session switch/clear and distinguishes new, resume, and fork; interactive `ctx.mode === "tui"` + root check gates membership.
- **[ASSUMPTION → M1b-01, M1b-02, M1b-04]** `pi`, `omp`, and `opencode` receive early live delivery smoke tests (`M1b-04`), root discrimination (`M1b-01`), and `/clear` lineage probes (`M1b-02`) before `M2a`.
- **No MCP tools for Callyard:** MCP tool schemas add fixed prompt token overhead on every turn including unjoined sessions.

## 4. Terminal Host (`cmux 2.0.0`) & Notifications
- **[PRIOR-REVIEW → M1b-03]** `cmux 2.0.0` `notify --help` had no per-notification sound or urgency flag. Urgent alerts use `CallyardNotifier.app` (`UNNotificationInterruptionLevel.timeSensitive` + `Sosumi`), or paired audio + banner per `ADR-0011`.
- **[DOCUMENTED]** `cmux 2` runs `cmux-tui` and `acpmux` daemons; right Dock (`⌥⌘B`) hosts persistent terminal panels for `callyard watch`.
- **[DECIDED — ADR-0001]** `cmux classic` is dropped from scope.

## 5. A2A & Federation Notes (M7)
- Version 1 (`M0`–`M6`) opens **zero listening network ports** (optional `M6` OTel is off by default and strictly opt-in outbound with a field allowlist).
- Internet federation (`M7d`) uses the Linux Foundation **Agent2Agent (A2A)** protocol; re-evaluate A2A / AgentBridge maturity right before `M7d`.
