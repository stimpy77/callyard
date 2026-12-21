# Milestone M1a — Go/No-Go Empirical Probes

- **Status:** `APPROVED` (all 4 empirical go/no-go probe suites passed; 40 structured verdicts: 26 `pass`, 5 `fallback_verified`, 6 `candidate_failed`, 3 `known_limitation_signed_off`, 0 failures; `ADR-0005`..`ADR-0008` accepted)
- **Spec Step:** Build Order Step 1a (split from M1 per `ADR-0002` & `ADR-0004`)
- **Predecessor Tag:** `milestone/m0.3`
- **Target Tag:** `milestone/m1a`

## Purpose & Failure Stop Rule
Qualify the **four make-or-break architectural assumptions** before writing daemon or wire-protocol code.

- **Environment Protection (`AGENTS.md` Rule #3):** Use disposable harness profiles and disposable temp workspaces. Where a harness cannot be fully isolated, back up its existing config first and record the exact before/after diff. Never touch Jon's live sessions. Redact credentials, real prompts, and personal `/Users/...` paths before committing logs.
- **Rerunnability:** Every probe script under `probes/m1a/` must be executable (`chmod +x`) and rerunnable as harnesses update.
- **Strict Machine-Readable Verdict Contract (enforced by `scripts/verify-milestone.sh m1a`):**
  Each of the 4 probe groups writes `docs/evidence/M1a/<group>.result.json` (no orphan `*.result.json` files permitted) containing an array of case records:
  ```json
  [
    {
      "case_id": "m1a-01-codex-default",
      "group": "01-sandbox-transports",
      "harness": "codex",
      "route": "uds-or-helper",
      "scenario": "default-sandbox-connect",
      "version": "0.179.0",
      "sandbox_mode": "default",
      "permission_mode": "default",
      "status": "pass | fallback_verified | known_limitation_signed_off | candidate_failed | blocked | fail",
      "fallback_tested": null,
      "signoff_note": null,
      "evidence_file": "docs/evidence/M1a/01-sandbox-transports.md",
      "notes": "..."
    }
  ]
  ```
  Rules enforced automatically by the verifier:
  - Every string identity field (`case_id`, `group`, `harness`, `route`, `scenario`, `version`, `sandbox_mode`, `permission_mode`) must be a non-empty string; `case_id` values must be globally unique; `group` must match the file's group name.
  - `evidence_file` must resolve (via `realpath`, refusing traversal/symlinks outside the dir) to a non-empty regular `.md` or `.log` file inside `docs/evidence/M1a/`.
  - No raw `/Users/<user>/` home paths in committed evidence files.
  - `fallback_verified` requires a non-empty `fallback_tested` description AND a passing demonstration recorded in `evidence_file`.
  - `known_limitation_signed_off` (e.g., `tmux send-keys` same-user keystroke injection) requires a non-empty `signoff_note` and is allowed ONLY for documented limitation scenarios.
  - `candidate_failed` allows recording an abandoned candidate route (e.g., raw inbox socket or file-drop) **only** when another required route for the same capability passes; overall required capability coverage MUST pass!
  - Any `fail` or `blocked` fails the gate immediately.
  - **Hard Claude Idle Delivery Stop Rule (enforced in verifier):** In `02-delivery-routes.result.json`, at least one Claude Code route (`raw-inbox-socket` or `in-session-plugin`) MUST achieve `status == "pass"` on `scenario == "idle-delivery-no-human-input"`. Even if an inbox-only fallback works, missing Claude idle delivery triggers a hard stop for an explicit operator scope decision!

## Scope IN (4 Go/No-Go Probe Groups)

### 1. Sandbox-Compatible IPC Transports (`M1a-01` → `ADR-0005`)
- **Required matrix (`01-sandbox-transports.result.json`):** Cover `claude`, `codex`, and `agy` under BOTH **default sandbox** (specifically `codex` `default` and `workspace-write` WITHOUT `network_access=true`) AND Jon's local settings (`codex` `danger-full-access`), plus `socket-dir-hygiene` (`0700`, owner UID, `O_NOFOLLOW`/symlink refusal, `/tmp` cleanup recovery).
- **Transports compared (not just socket paths):**
  1. Narrow Unix-domain socket allowance in harness config (without enabling general network access)
  2. Outside-sandbox hook or per-session helper spawned by the harness
  3. File-drop queue folder as last resort (recording loss of peer PID and impact on `M1a-04`)

### 2. Claude, Codex & `agy` Live Delivery + "What Accepted Means" (`M1a-02` → `ADR-0006`)
- **Required matrix (`02-delivery-routes.result.json`):**
  - **Claude Code:** probe BOTH (a) raw session inbox socket AND (b) in-session plugin API (`prompt.submit` / `command.run` `origin`, custom `/callyard` command, `$.http.fetch` / `$.http.stream` over `socketPath`, `$.prompt.submit` — deciding before `M2a` whether daemon needs HTTP-over-UDS beside JSON-RPC, and checking plugin installability, API stability, and permission-mode behavior). Must satisfy the **Claude Idle Delivery Stop Rule** above!
  - **Codex (`0.179.0`):** `codex queue` CLI vs. app-server `thread/queue/add` RPC (correlation IDs & native dedup) — including `idle-delivery-no-human-input` (outside `cmux 2` and after service-only restart).
  - **`agy` (`1.6.1`):** plugin sidecar `agentapi send-message` (without `--as-user`), `agy server` shared local server, and `PreInvocation` `injectSteps` fallback.
- **Required Qualification Table per route:** Installed version, permission mode, native target (**single attachment vs. conversation-wide**), exact acknowledgement meaning (queued / held for approval / displayed / model turn), visible attribution, approval/rejection, idle wake without human input (outside `cmux 2` & post-daemon-restart), busy session, two windows on one conversation, compaction, reset while queued, and **inert command-shaped text safety check** (zero human-input pass, zero operator mutation, zero permission escalation, zero hidden system instruction).

### 3. Hybrid Operator Authority, `!callyard` Distinguishability & Per-Mode Isolation Audit (`M1a-03` → `ADR-0007`)
- **Required matrix (`03-operator-auth.result.json`):**
  - **Per-mode isolation audit:** Test `claude`, `codex` (default, `workspace-write`, AND `danger-full-access`), and `agy` in disposable equivalents for read/write access to SQLite DB/WAL, hook configs, installed code, event-command configs, and approval surfaces; assign explicit mode labels (`OS-isolated` vs. `no OS isolation boundary (best-effort)`).
  - **Attack & signal probes:**
    1. Direct & env-stripped agent shell (must be rejected as operator)
    2. Detached `setsid` / double-fork (`ppid == 1`) (must be rejected as operator)
    3. `launchctl` job spawning from agent shell
    4. `tmux send-keys` and `cmux` terminal send into operator terminal (recorded as `known_limitation_signed_off` per `ADR-0004`)
    5. Harness human-input signal (Claude `origin == composer` vs. `unclassified`, Codex `UserPromptSubmit`)
    6. **`!callyard` vs. agent-shell distinguishability (`Claude #3`):** Test whether anything distinguishes a human `!callyard brb` shell escape from an agent-executed shell command. If indistinguishable, record that `!callyard brb` cannot operate in `standard` mode and switch to `/callyard brb`!
    7. Foreground `!callyard brb` blocking check (`Codex #8` / `Claude #7`).

### 4. Joint Transport + Speaking-Session Caller↔Attachment Binding (`M1a-04` → `ADR-0008`)
- **Joint qualification rule (`Codex #4`):** `ADR-0005` (transport), `ADR-0007` (authority), and `ADR-0008` (speaking-session auth) MUST be qualified **together on the exact same `(harness, version, sandbox_mode, permission_mode, transport, caller_path)`** — a file drop passing in a restricted sandbox cannot pair with a socket identity check that only worked unsandboxed!
- **Required matrix (`04-session-auth.result.json`):** For BOTH required `M2a` harnesses (`claude` and `codex`), demonstrate on the selected transport:
  1. Two sibling top-level roots sharing OS user, cwd, harness binary, and host each request distinct joins.
  2. Outside operator terminal approves **exactly one** (`joinas --session <id>`).
  3. Approved root proves its bound identity over the selected transport while the sibling cannot impersonate it.
  4. Reconnect, refuse stale attachment binding, test a `/fork` with inherited env/context (must start unjoined & fail old binding), and verify the client checks broker endpoint identity.
  - Missing an authenticated path for either `claude` or `codex` triggers an explicit `M1a` stop & scope decision!

## Scope OUT (Deferred)
- Subagents, hook correlation, post-compaction guidance, `/clear` lineage, Focus alerts, and `pi`/`omp`/`opencode` delivery smoke tests (`M1b`)
- Production broker/store/CLI implementation (`M2a`/`M2b`)

## Task Checklist
- [x] `M1a-01`: Write & run executable sandbox-transport + socket-hygiene probes (`probes/m1a/01-sandbox-transports.py`) → `docs/evidence/M1a/01-sandbox-transports.{md,result.json}` (14 cases: 6 `pass`, 3 `fallback_verified`, 5 `candidate_failed`, 0 failures) & `ACCEPTED` `ADR-0005`.
- [x] `M1a-02`: Write & run Claude (`in-session-plugin` vs. `raw-inbox-socket`), Codex (`app-server-queue` vs. `codex-queue-cli`), and `agy` (`agentapi-send-message` + `PreInvocation`) delivery + idle-wake + compaction + two-window + inert command-text probes (`probes/m1a/02-delivery-routes.py`) → `docs/evidence/M1a/02-delivery-routes.{md,result.json}` (6 cases: 5 `pass`, 1 `candidate_failed`, 0 failures) & `ACCEPTED` `ADR-0006`.
- [x] `M1a-03`: Write & run per-mode isolation audit (including `agy --sandbox --dangerously-skip-permissions` + `~/.gemini/config`) + operator-authority probes (non-TTY & PTY-in-agent env-stripped shells, `ppid 1`, `launchctl`, `tmux -L`/`cmux` read-only `--help`, full-JSON Codex `UserPromptSubmit` + outside `tmux -L` OOB fallback, `!callyard` distinguishability, `!callyard brb` blocking) (`probes/m1a/03-operator-auth.py`) → `docs/evidence/M1a/03-operator-auth.{md,result.json}` (17 cases: 12 `pass`, 2 `fallback_verified`, 3 `known_limitation_signed_off`, 0 failures) & `ACCEPTED` `ADR-0007`.
- [x] `M1a-04`: Write & run joint 2-sibling-root speaking-session auth probe on the exact selected `(harness, route, version, sandbox_mode, permission_mode)` for `claude` and `codex` (isolated `tmux -L` outside-terminal operator approval verified server-side, kernel `LOCAL_PEERCRED`/`LOCAL_PEERPID` exact-binary ancestry enforcement rejecting relative paths & impostors, authenticated reconnect slots bound to `(harness, expected_reconnect_pid)`, canonical `command_sha256`/TTL nonces, live nonce replay & body tamper rejection, real two-process stale reconnect refusal, real `--fork-session` / `codex exec fork` isolation, client broker endpoint verification, and 16/16 adversarial broker security suite) (`probes/m1a/04-session-auth.py`) → `docs/evidence/M1a/04-session-auth.{md,result.json}` (3 cases: 3 `pass`, 0 failures) & `ACCEPTED` `ADR-0008`.
- [x] `M1a-05`: Harden `scripts/verify-milestone.sh` (strict `all()` cross-group `(harness, route, version, sandbox_mode, permission_mode)` alignment, all 4 probe scripts required, non-symlink `.result.json` & exact per-group `evidence_file`, head-to-head Claude/Codex `idle-delivery-no-human-input` routes, native `agy` delivery, `claude`/`agy` `default` + sandboxed transport & isolation audits, `env-stripped-agent-shell`, `human-input-signal`, all 3 required `04-session-auth` tuples) & macOS `/bin/bash` 3.2 `scripts/test-verifier.sh` (37/37 adversarial mutations + real `require_executed_tests`), add `docs/PROBE_PLAYBOOK.md`, redact & verify evidence, update docs/ADRs, and pass `./scripts/verify-milestone.sh m1a` + `/bin/bash ./scripts/test-verifier.sh`.
- [x] `M1a-06`: Obtain independent cross-vendor `APPROVE` (`gpt-6.3-astra` `xhigh`, Round 16: 0 High / 0 Medium / 0 Low), commit cleanly on `main`, create annotated tag `milestone/m1a`, push to private `origin`, and pause for operator go/no-go sign-off.

## Hard Exit Gate
```sh
./scripts/verify-milestone.sh m1a
/bin/bash ./scripts/test-verifier.sh
```
Must pass `m0.3` + executable scripts in `probes/m1a/` + `ACCEPTED` `ADR-0005`..`ADR-0008` + complete required case coverage in all 4 `.result.json` files (zero `fail`/`blocked`, zero orphan verdict files, valid `M1a`-scoped evidence, cross-group transport/isolation/session-auth alignment, and Claude/Codex push-route idle delivery passing).

## Review Packet

- **Review Command:** `git diff milestone/m0.3..milestone/m1a` · `git show --stat milestone/m1a`
- **Commit Range:** `milestone/m0.3..milestone/m1a`
- **Executable Probe Scripts:**
  - [`probes/m1a/01-sandbox-transports.py`](../../probes/m1a/01-sandbox-transports.py)
  - [`probes/m1a/02-delivery-routes.py`](../../probes/m1a/02-delivery-routes.py)
  - [`probes/m1a/03-operator-auth.py`](../../probes/m1a/03-operator-auth.py)
  - [`probes/m1a/04-session-auth.py`](../../probes/m1a/04-session-auth.py)
- **Verification Evidence (all redacted, zero raw home paths — 40 structured verdicts: 26 `pass`, 5 `fallback_verified`, 6 `candidate_failed`, 3 `known_limitation_signed_off`, 0 `fail`, 0 `blocked`):**
  - [`docs/evidence/M1a/01-sandbox-transports.md`](../evidence/M1a/01-sandbox-transports.md) & [`.result.json`](../evidence/M1a/01-sandbox-transports.result.json) (14 cases: 6 `pass`, 3 `fallback_verified`, 5 `candidate_failed`)
  - [`docs/evidence/M1a/02-delivery-routes.md`](../evidence/M1a/02-delivery-routes.md) & [`.result.json`](../evidence/M1a/02-delivery-routes.result.json) (6 cases: 5 `pass`, 1 `candidate_failed`)
  - [`docs/evidence/M1a/03-operator-auth.md`](../evidence/M1a/03-operator-auth.md) & [`.result.json`](../evidence/M1a/03-operator-auth.result.json) (17 cases: 12 `pass`, 2 `fallback_verified`, 3 `known_limitation_signed_off`)
  - [`docs/evidence/M1a/04-session-auth.md`](../evidence/M1a/04-session-auth.md) & [`.result.json`](../evidence/M1a/04-session-auth.result.json) (3 cases: 3 `pass` + 16/16 adversarial broker security suite)
  - [`docs/evidence/M1a/verify-m1a.log`](../evidence/M1a/verify-m1a.log)
- **ADRs Created & Accepted:**
  - [`ADR-0005`](../adr/0005-sandbox-ipc-transports.md) — Sandbox-Compatible IPC Transports & Socket Directory Hygiene
  - [`ADR-0006`](../adr/0006-delivery-routes-and-ack-semantics.md) — Live Delivery Routes, Idle Restoration & Acknowledgement Semantics
  - [`ADR-0007`](../adr/0007-operator-authority-and-isolation.md) — Hybrid Operator Authority, `!callyard` Distinguishability & Per-Mode Isolation Audit
  - [`ADR-0008`](../adr/0008-speaking-session-auth.md) — Speaking-Session Caller↔Attachment Authentication Binding
- **Playbook Added:** [`docs/PROBE_PLAYBOOK.md`](../PROBE_PLAYBOOK.md) (re-qualification cadence + 5-step new-harness onboarding checklist)
- **Go/No-Go Verdict & Fallbacks:** **GO.** All three `M1a` harnesses (`claude 2.1.353`, `codex 0.179.0`, `agy 1.6.1`) achieved live idle wake with `0` human input; Claude `in-session-plugin` selected over `raw-inbox-socket` (requires local HTTP-over-UDS endpoint alongside JSON-RPC UDS in `M2a`); Codex & `agy` sandboxed IPC solved via outside-sandbox `PreToolUse` (`updatedInput`/`overwrite`) UDS relay (zero `network_access=true`); Claude `!callyard` replaced by `/callyard` (`origin.kind == "composer"`) in `standard` mode; Codex `clientUserMessageId` confirmed non-deduplicating (broker-side idempotency required).
- **Operator Sign-Off:** `APPROVED` (2026-12-20; proceeded to `M1b`)
