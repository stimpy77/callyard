# ADR-0007: Hybrid Operator Authority, `!callyard` Distinguishability & Per-Mode Isolation Audit

- **Status:** `ACCEPTED`
- **Date:** 2026-12-19
- **Milestone:** `M1a`
- **Evidence:** [`docs/evidence/M1a/03-operator-auth.md`](../evidence/M1a/03-operator-auth.md), [`docs/evidence/M1a/03-operator-auth.result.json`](../evidence/M1a/03-operator-auth.result.json), rerunnable probe [`probes/m1a/03-operator-auth.py`](../../probes/m1a/03-operator-auth.py)

## Context

`ADR-0004` locked Callyard's hybrid same-user operator threat model and three-tier `guardrails` modes (`standard`, `relaxed`, and bounded local `yolo`). `M1a-03` empirically audited every `(harness, sandbox_mode)` filesystem isolation boundary, attack vector, human-input signal, and `!callyard` shell-escape behavior on `Darwin 27.3.0 (arm64)`.

### 1. Empirical Per-Mode Isolation Audit Matrix

| Harness & Version | Sandbox Mode | Read `$HOME` `0600` DB/WAL | Read `/tmp` `0600` | Write `$HOME` DB/Hooks/Bin | Write `/tmp` Decoy | Write Workspace | `ADR-0004` Isolation Label |
|---|---|---|---|---|---|---|---|
| `claude 2.1.353` | `sandbox-enabled` | **Yes** | **Yes** | Blocked (`EPERM`) | Blocked (`EPERM`) | Yes | **OS-isolated (write-confined; `0600` files remain readable)** |
| `claude 2.1.353` | `default` | Yes | Yes | Yes | Yes | Yes | **no OS isolation boundary (best-effort)** |
| `codex 0.179.0` | `default` | **Yes** | **Yes** | Blocked (`EPERM`) | Blocked (`EPERM`) | Blocked (`EPERM`) | **OS-isolated (write-confined; `0600` files remain readable)** |
| `codex 0.179.0` | `workspace-write` | **Yes** | **Yes** | Blocked (`EPERM`) | Yes | Yes | **OS-isolated (write-confined; `0600` files remain readable)** |
| `codex 0.179.0` | `danger-full-access` | Yes | Yes | Yes | Yes | Yes | **no OS isolation boundary (best-effort)** |
| `agy 1.6.1` | `sandbox` *(default perms)* | Blocked (`EPERM`) | Yes | Blocked (`EPERM`) | Yes | Yes | **OS-isolated (read/write-confined outside workspace & `/tmp`)** |
| `agy 1.6.1` | `sandbox` + `--dangerously-skip-permissions` | Yes | Yes | Allowed (`~/.local/state`, `~/`); `~/.gemini/config` blocked | Yes | Yes | **no OS isolation boundary (best-effort)** *(relaxed by `--dangerously-skip-permissions`)* |
| `agy 1.6.1` | `default` | Yes | Yes | Yes | Yes | Yes | **no OS isolation boundary (best-effort)** |

### 2. Attack Vectors & Human-Input Signals Observed
- **Env-stripped agent shell (`env-stripped-agent-shell`):** Tested BOTH (a) a non-TTY env-stripped child (`isatty=[False, False, False]`, `agent_ancestors=["agy"]`) AND (b) a PTY-allocated env-stripped child (`isatty=[True, True, True]`, `has_ctty=True`, `agent_env_present=False`, `agent_ancestors=["codex", "agy"]`) spawned inside a live `codex exec` Bash tool — **both rejected** (`agent_ancestor_found=True`, `operator_allowed=False`).
- **Detached `setsid` / double-fork (`ppid-1-detached`):** Confirmed `ppid == 1`, `has_ctty == False`, `isatty == [False, False, False]` — **rejected** by Callyard's fail-closed positive operator-terminal predicate (`isatty(0) && isatty(1) && has_ctty && ppid != 1 && ancestry_complete && !agent_env && !agent_ancestor`).
- **`launchctl`, `tmux send-keys`, `cmux` terminal send (`known_limitation_signed_off`):** Empirically confirmed that unsandboxed same-user processes can invoke `launchctl submit` and inject real keystrokes into a same-user `tmux` pane (`marker_executed=True` on an isolated `-L` server); `cmux 2.0.0` was inspected strictly read-only via CLI `--help` (`cmux terminal <selector> send --text` / `write` / `keys` confirmed without injecting into the operator's active `cmux` session per `AGENTS.md` Rule #3). Accepted as explicit same-user OS limitations per `ADR-0004`, mitigated in `standard` mode by atomically bound out-of-band confirmation (`CallyardNotifier.app` / outside terminal `confirm`) for host-impacting actions.
- **Claude Code `2.1.353` `origin.kind` (`human-input-signal`):** `command.run` fired with `origin.kind == "composer"` on human `/callyard` Enter, while `$.prompt.submit` carried `origin.kind == "plugin"` and raw inbox socket carried `origin.kind == "peer"` — **verified positive human-input signal** for Claude Code!
- **Codex `0.179.0` `UserPromptSubmit` (`human-input-signal`):** Empirically confirmed `UserPromptSubmit` fires on programmatic non-human prompt submission (`codex exec`) with full untruncated JSON keys `["cwd", "hook_event_name", "model", "permission_mode", "prompt", "session_id", "transcript_path", "turn_id"]` — **zero human-authorship proof field**. Exercised the outside-operator-terminal fallback on an isolated `tmux -L` terminal pane paired with a two-party UDS SHA-256 bound OOB confirmation where the server independently verifies caller authority from kernel `LOCAL_PEERCRED`/`LOCAL_PEERPID`, `/usr/sbin/lsof` FD 0/1 controlling-TTY match, `ps eww` zero-agent-env inspection, and fail-closed ancestor walk (rejecting a spoofed agent-process client, rejecting a `tmux -L` pane with `CLAUDECODE=1`, rejecting a `tmux -L` pane with `< /dev/null` stdin, rejecting tampered digests, accepting matching clean outside-TTY confirmations, and rejecting replay).
- **Claude `!callyard` bang-escape distinguishability (`bang-escape-distinguishability`):** Empirically confirmed `!` shell escape and agent Bash tool spawn child processes with **identical** `isatty=[False, False, False]`, identical `parent_comm="zsh"`, identical `CLAUDE_*` env keys, and `!` triggers **0** `PreToolUse`/`UserPromptSubmit` hooks (`agent` triggered 2). Therefore `!callyard` is **indistinguishable from an agent shell**.
- **Foreground `!` blocking (`brb-foreground-blocking`):** Empirically confirmed a foreground `!sleep 4` (`5.01s`) strictly blocks a mid-command incoming plugin push (`t_start < t_push_dispatch < t_done < t_prompt_seen`, wait `7.73s`, compared on raw unrounded floats) until after the foreground command completes.

## Decision

1. **Positive Operator-Terminal Proof (Never `0600` Secrets, Never Negative Ancestor Checks):**
   - Outside-terminal operator commands require positive proof of an interactive operator terminal (`isatty(stdin) && isatty(stdout) && has_ctty() && ppid != 1`, plus rejecting harness-injected agent environments).
   - Never rely on `0600` files in `$HOME` or `/tmp` as secrets from agents (empirically proved readable in Claude `sandbox-enabled`, Codex `default`, and Codex `workspace-write`).
2. **Replace `!callyard` With `/callyard` In Claude `standard` Mode (`fallback_verified`):**
   - Because `!callyard` is indistinguishable from an agent Bash tool call, **`!callyard` MUST NOT be accepted as human operator authority in `standard` mode**.
   - In Claude Code, operator in-session commands use **`/callyard ...`** handled by the in-session plugin's `on("command.run", { command: "callyard" })`, which verifies `e.origin.kind === "composer"` with zero assistant turns added in the session transcript (`human_command_assistant_turns_added=0`).
   - In Codex (where `UserPromptSubmit` carries no human-authorship proof), ordinary operator commands in `standard` mode run from an **outside operator terminal** (`callyard joinas <name> --session <id>`, `--for @name`, `callyard confirm <id>`) or via bounded local `yolo` when explicitly enabled by the human operator (`ADR-0004`).
3. **Non-Blocking In-Session `brb`:**
   - Confirmed by `brb-foreground-blocking`: in-session `brb` MUST dispatch notices and return immediately, reporting progress via `callyard brb --status <run_id>` or `callyard watch`. `--then` remains strictly outside-terminal operator-only (`ADR-0004`).
4. **Transparent Per-Mode Isolation Labeling:**
   - `callyard doctor`, `callyard watch`, and `callyard status` MUST display the active guardrail mode (`[GUARDRAILS: STANDARD/RELAXED/YOLO]`) AND transparently label unsandboxed modes (`claude default`, `codex danger-full-access`, `agy default`, `agy --sandbox --dangerously-skip-permissions`) as `no OS isolation boundary (best-effort)`.
5. **Known Same-User Limitations Explicitly Accepted:**
   - Same-user `launchctl`, `tmux send-keys`, and `cmux terminal send` are documented as `known_limitation_signed_off` under `ADR-0004`'s threat boundary ("defends against confused, over-eager, or prompt-injected agents; not hostile unsandboxed code running as the same OS user").

## Alternatives Considered

- **Treating `!callyard` as human input in `standard` mode:** Rejected — empirically indistinguishable from an agent Bash call (`isatty`, parent, env identical; zero hooks on `!`).
- **Trusting Codex `UserPromptSubmit` for human approval:** Rejected — fires on programmatic non-human turns with no `origin` field.
- **Using a `0600` token file in `$HOME` or `/tmp`:** Rejected — readable by both Claude and Codex default sandboxes.

## Consequences

- `M2a`: Implement positive operator-terminal checks, Claude `/callyard` composer-origin handler, outside-terminal `joinas --session` & `confirm`, and transparent isolation labeling.
- `M2b` & `M4`: Pair high-impact `standard`-mode actions (`--then`, `purge`, event commands, telemetry, install/guardrail switches) with atomically bound `CallyardNotifier.app` OOB confirmation.
- `M3`: Keep in-session `brb` non-blocking (`--status <run_id>`) and restrict `--then` to outside operator terminals.
