# Research Notes (Distilled from Pre-Implementation Reviews)

> Summarizes findings carried forward from the two pre-M0 architecture review rounds (Codex + Antigravity `agy`).
>
> **Evidence discipline (per `AGENTS.md` Rule #4):** No claim in this file is labeled `[VERIFIED]` because none has a backing evidence file under `docs/evidence/` yet. Items reported from prior review sessions are labeled `[PRIOR-REVIEW → M1]` and MUST be independently reproduced and logged under `docs/evidence/M1/` before promotion to `[VERIFIED]`.

## 1. Sandbox & IPC Constraints
- **[PRIOR-REVIEW → M1-01]** `agy` 1.6.x's macOS sandbox blocked `~/.local/state`, `~/.config`, `~/Library/Application Support`, and localhost HTTP (`Operation not permitted`), while `/tmp` was reachable.
- **[ASSUMPTION → M1-01]** Codex Seatbelt and Claude Code sandboxes also restrict `$HOME` paths.
- **Architectural consequence:** Only `callyard daemon` (running unsandboxed under `launchd`) opens the SQLite database in private non-synced storage (`~/Library/Application Support/callyard/callyard.db`). Sandboxed CLI/hook invocations connect strictly over the per-user `0700` Unix domain socket located in a sandbox-reachable directory verified in `M1` (`ADR-0004`).

## 2. Operator Authority & Harness Prompt-Hook Limits
- **[DOCUMENTED]** Codex `UserPromptSubmit` also fires for queued/programmatic user-input turns and exposes no cryptographic proof of human authorship.
- **[PRIOR-REVIEW → M1-04]** Agents can run shell commands and unset harness environment variables (`CLAUDECODE`, `CODEX_THREAD_ID`, etc.). Env vars alone can never authenticate an operator.
- **[SECURITY CONSTRAINT → M1-04]** A negative-exclusion ancestry check ("no agent process in parent PID chain") is **insufficient** and trivially bypassed when an agent detaches a child via `setsid` / double-fork (`ppid == 1`), launches a job via `launchctl`, or injects commands into an operator terminal via `tmux send-keys` or `cmux` terminal send.
- **Architectural consequence:** Operator authority MUST require **positive proof of an operator terminal** (probed against all four bypass vectors in `M1-04` → `ADR-0006`), OR a verified human-input hook pass, OR out-of-band confirmation (`CallyardNotifier.app` button or `callyard confirm <id>`).

## 3. Per-Harness Technical Notes

### Claude Code (`2.1.352`)
- **[DOCUMENTED]** Session inbox socket delivery respects Claude's approval rules. **Never** abuse a session-owned child relay token to grant outside peer messages bypass-permissions trust.
- **[DOCUMENTED]** `SessionStart` identifies `clear` source, but documents no predecessor conversation ID (`M1-07` verifies live).
- **[ASSUMPTION → M1-05]** Subagent discrimination must positively identify top-level roots and reject `agent_id` / child workers (`agent_type` alone is insufficient).

### Codex (`0.179.0`)
- **[PRIOR-REVIEW → M1-02]** Native `codex queue` accepts thread UUID or exact name; app-server exposes `thread/queue/add` RPC which allows stable client correlation IDs (`M1-02` evaluates CLI vs direct RPC on `0.179.0`).
- **[DOCUMENTED]** `PreToolUse` matches tool name (`Bash`); hook must inspect `tool_input.command`. `UserPromptSubmit` matcher is ignored; hook inspects prompt payload.
- **[ASSUMPTION → M1-03]** Idle resumed sessions receiving mail without prior human input (and across daemon-only restarts) must be live-tested on `0.179.0`.

### Antigravity CLI (`agy 1.6.1`)
- **[DOCUMENTED]** `hooks.json` supports `SessionStart`, `PreToolUse`, `PostToolUse`, `PreInvocation`, `PostInvocation`, `Stop`. No `PostCompact` hook exists; standing guidance restoration must run via `PreInvocation`.
- **[DOCUMENTED]** `PreInvocation` supports `terminationBehavior: "terminate"` + `injectSteps` (`systemMessage` / `errorMessage`), enabling deterministic zero-token `/callyard joinas ...` interception while leaving `/callyard` (without args) to invoke the skill.
- **[DOCUMENTED]** Top-level vs subagent check: `conversationId == rootConversationId` in hook stdin JSON (or `$ANTIGRAVITY_CONVERSATION_ID == $ANTIGRAVITY_ROOT_CONVERSATION_ID` in shell).
- **[PRIOR-REVIEW / DOCUMENTED → M1-06]** `PostToolUse` on `run_command` may have empty or transformed stdout depending on version, while `toolCall.id` (and `$ANTIGRAVITY_SOURCE_METADATA` in shell) enables exact correlation with daemon records.
- **[DOCUMENTED]** Plugin sidecars (`sidecar.json`) have `agentapi send-message` on `PATH`; omit `--as-user` so peer messages are not misattributed as human input. `agy 1.6.x` also introduces `agy server` (`M1-02` tests both TUI sidecar auto-start and shared server delivery).
- **[PRIOR-REVIEW / DOCUMENTED → M1-07]** `/clear` creates an unlinked `conversationId` with no predecessor lineage; `agy` gets no `/clear` reclaim offer.

### pi (`1.10.0`), omp (`19.8.1`), OpenCode (`2.6.3`)
- **[DOCUMENTED]** `pi 1.10.0` exposes `previousSessionFile` on session switch/clear and distinguishes new, resume, and fork; interactive `ctx.mode === "tui"` + root check gates membership.
- **[ASSUMPTION → M1-05, M1-07]** `omp` and `opencode` root discrimination (e.g., OpenCode root session without `parentID`) and `/clear` lineage are qualified in `M1`.
- **No MCP tools for Callyard:** MCP tool schemas add fixed prompt token overhead on every turn including unjoined sessions, violating the few-tokens rule. All harnesses use CLI commands + thin hooks/extensions instead.

## 4. Terminal Host (`cmux 2.0.0`) & Notifications
- **[PRIOR-REVIEW → M1-08]** `cmux 2.0.0` `notify --help` had no per-notification sound or urgency flag. Urgent alerts must use `CallyardNotifier.app` (`UNNotificationInterruptionLevel.timeSensitive` + `Sosumi` sound), or pair audio with a banner if Focus policy blocks Time Sensitive.
- **[DOCUMENTED]** `cmux 2` runs `cmux-tui` and `acpmux` daemons; the right Dock (`⌥⌘B`) hosts persistent terminal panels ideal for `callyard watch`.
- **[DECIDED — ADR-0001]** `cmux classic` is dropped from scope.

## 5. A2A & Federation Notes (M7)
- Version 1 (`M0`–`M6`) opens **zero network ports**, while carrying full federation-ready envelope metadata (`origin_machine_id`, `conversation_id`, `membership_epoch`, `msg_id`, `expires_at`, `reply_to_msg_id`, `body_sha256`) from day one.
- Internet federation (`M7d`) uses the Linux Foundation **Agent2Agent (A2A)** protocol: explicitly shared local members publish A2A Agent Cards, and external A2A agents appear in the local directory, while local IPC stays Callyard-native.
