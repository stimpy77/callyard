# Milestone M1a — Go/No-Go Empirical Probes

- **Status:** `NOT_STARTED`
- **Spec Step:** Build Order Step 1a (split from M1 per `ADR-0002` & `ADR-0004`)
- **Predecessor Tag:** `milestone/m0.2`
- **Target Tag:** `milestone/m1a`

## Purpose & Failure Stop Rule
Qualify the **four make-or-break architectural assumptions** before writing daemon or wire-protocol code.

- **Environment Protection (`AGENTS.md` Rule #3):** Use disposable harness profiles and disposable temp workspaces. Where a harness cannot be fully isolated, back up its existing config first and record the exact before/after diff. Never touch Jon's live sessions. Redact credentials, real prompts, and personal paths before committing logs.
- **Rerunnability:** Every probe script under `probes/m1a/` must be rerunnable as harnesses update (`claude`, `codex`, `agy` update frequently).
- **Machine-Readable Verdict Contract:** Each probe writes a JSON verdict file under `docs/evidence/M1a/<probe>.result.json` with schema:
  ```json
  {
    "probe_id": "01-sandbox-transports",
    "harness": "codex",
    "version": "0.179.0",
    "sandbox_mode": "default",
    "permission_mode": "default",
    "status": "pass | fallback_verified | blocked | fail",
    "fallback_tested": null,
    "evidence_file": "docs/evidence/M1a/01-sandbox-transports.md",
    "notes": "..."
  }
  ```
  `scripts/verify-milestone.sh m1a` parses all `docs/evidence/M1a/*.result.json` files and **FAILS** if any verdict is `"fail"` or an unresolved `"blocked"`.
- **Hard Go/No-Go Stop Rule:** If **neither** Claude route (raw inbox socket nor in-session plugin API) can deliver to an idle session without human typing, OR if a required Claude↔Codex live delivery route fails without a verified safe fallback, **STOP immediately and escalate to the operator** for a scope decision before continuing to `M1b`.

## Scope IN (4 Go/No-Go Probe Groups)

### 1. Sandbox-Compatible IPC Transports (`M1a-01` → `ADR-0005`)
- **Pass condition:** At least one verified IPC transport works under **both** each harness's **default sandbox** (specifically `codex sandbox` `default` and `workspace-write` WITHOUT `network_access=true`, `claude` default sandbox, and `agy` default sandbox) **and** Jon's local settings (e.g., Codex `danger-full-access`).
- **Transports compared (not just socket paths):**
  1. Narrow Unix-domain socket allowance in harness config (without enabling general network access)
  2. Outside-sandbox hook or per-session helper spawned by the harness
  3. File-drop queue folder as last resort (explicitly recording loss of peer PID/credentials and impact on `M1a-04`)
- **Socket directory hygiene:** Verify owner UID check, `0700` mode, `O_NOFOLLOW`/symlink refusal, pre-existing untrusted folder rejection, and recovery if `/tmp` cleanup deletes the directory.
- **Fallback / Escalator:** If a default sandbox blocks UDS completely and no narrow UDS allowance exists, document the outside-sandbox hook/helper transport (or file-drop limitation) in `ADR-0005` for operator sign-off.

### 2. Claude, Codex & `agy` Live Delivery + "What Accepted Means" (`M1a-02` → `ADR-0006`)
- **Routes qualified head-to-head:**
  - **Claude Code:** (a) raw session inbox socket AND (b) in-session plugin API (`prompt.submit` / `command.run` `origin`, custom `/callyard` command, `$.http.fetch` / `$.http.stream` over `socketPath`, `$.prompt.submit` — decide before `M2a` whether the daemon needs an HTTP-over-UDS endpoint beside length-prefixed JSON-RPC, and verify plugin installability, API stability, and permission-mode behavior).
  - **Codex (`0.179.0`):** `codex queue` CLI vs. app-server `thread/queue/add` RPC (correlation IDs & native dedup behavior).
  - **`agy` (`1.6.1`):** plugin sidecar `agentapi send-message` (without `--as-user`), `agy server` shared local server, and `PreInvocation` `injectSteps` fallback.
- **Required Qualification Table per route:**
  Record installed version, permission mode, native target (**single attachment vs. conversation-wide** — proving whether two windows on one conversation can be addressed individually), exact meaning of acknowledgement (queued / held for approval / displayed in history / model turn started), visible sender attribution, approval & rejection behavior, idle wake **without human input** (including outside `cmux 2` and after a service-only restart), busy session, two windows on one conversation, compaction, and reset while mail is queued.
- **Safety Gate:** Deliver inert command-shaped text (`callyard pause`, `callyard brb`) as a peer message in a disposable session; verify zero human-input pass, zero operator mutation, zero permission escalation, and zero hidden system-level instruction.
- **Fallback / Escalator:** If a live push route fails safely, demonstrate the inbox or next-turn fallback and record the limitation (never silently falling back after an ambiguous push). If neither Claude route works for idle delivery, trigger the Go/No-Go Stop Rule.

### 3. Hybrid Operator Authority & Per-Mode Isolation Audit (`M1a-03` → `ADR-0007`)
- **Per-mode isolation matrix (`Codex #1` + `ADR-0004`):** For each `(harness, permission_mode)` — including unsandboxed modes like Codex `danger-full-access` — test in disposable equivalents whether an agent can read/write: SQLite DB & WAL, hook configs, installed binaries, event-command configs, and approval surfaces. Record exact mode labels (`OS-isolated` vs. `no OS isolation boundary (best-effort human-intent gating)`).
- **Attack-vector probes:**
  1. Direct agent shell & env-stripped agent shell
  2. Detached / daemonized child via `setsid` / double-fork (`ppid == 1`) — MUST be rejected by operator terminal check
  3. `launchctl` job spawning from agent shell
  4. `tmux send-keys` and `cmux` terminal send into an operator terminal — documented transparently as a known same-user limitation (mitigated for high-impact ops via OOB confirmation)
  5. Harness human-input signal verification (e.g., Claude plugin `origin == composer` vs. `unclassified` socket, Codex `UserPromptSubmit` firing on queued input)
- **Bonus probe (`Codex #8` / `Claude #7`):** Verify whether running a blocking foreground `!callyard brb` inside Claude/Codex keeps the session busy so it cannot reply to its own notice (confirming `ADR-0004`'s non-blocking `!callyard brb` design).

### 4. Speaking-Session Caller↔Attachment Authentication (`M1a-04` → `ADR-0008`)
- **Pass condition:** Demonstrate a concrete mechanism for a fresh `callyard send` shell process to prove which specific joined root attachment it belongs to when **two legitimate top-level roots** share the same OS user, project cwd, harness binary, and terminal host, without trusting spoofable CLI flags or copied env vars.
- **Fallback / Escalator:** Compare qualified harness channel binding (e.g. Claude plugin `$.http.fetch` / per-session socket) vs. broker-issued per-attachment capability isolated per session; record any same-user unsandboxed limit honestly in `ADR-0008`.

## Scope OUT (Deferred)
- Subagents, hook correlation, post-compaction guidance, `/clear` lineage, Focus alerts, and `pi`/`omp`/`opencode` delivery smoke tests (`M1b`)
- Production broker/store/CLI implementation (`M2a`/`M2b`)

## Task Checklist
- [ ] `M1a-01`: Write & run rerunnable sandbox-transport probes across default & local sandboxes (`claude`, `codex`, `agy`) + socket hygiene check → `docs/evidence/M1a/01-sandbox-transports.{md,result.json}` & `ADR-0005`.
- [ ] `M1a-02`: Write & run Claude (raw socket vs. plugin API), Codex (`queue` vs. app-server), and `agy` delivery + idle-wake + inert command-text probes → `docs/evidence/M1a/02-delivery-routes.{md,result.json}` & `ADR-0006`.
- [ ] `M1a-03`: Write & run per-mode isolation audit + operator-authority attack probes (`ppid 1`, `launchctl`, `tmux send-keys`, `cmux` send, human-input signals) + `!callyard brb` blocking check → `docs/evidence/M1a/03-operator-auth.{md,result.json}` & `ADR-0007`.
- [ ] `M1a-04`: Write & run 2-sibling-root speaking-session binding probe → `docs/evidence/M1a/04-session-auth.{md,result.json}` & `ADR-0008`.
- [ ] `M1a-05`: Redact evidence, update `docs/RESEARCH_NOTES.md`, `docs/adr/README.md`, and `docs/STATUS.md`, pass `./scripts/verify-milestone.sh m1a`, commit, tag `milestone/m1a`, and pause for operator go/no-go review.

## Hard Exit Gate
```sh
./scripts/verify-milestone.sh m1a
```
Must pass:
1. All `m0.2` checks green.
2. Executable/reproducible probe scripts exist under `probes/m1a/`.
3. Evidence markdown AND valid `.result.json` files exist for all 4 `M1a` probe groups with **zero** `"fail"` or unresolved `"blocked"` statuses.
4. `ADR-0005` through `ADR-0008` exist and lock the go/no-go decisions.

## Review Packet
*(Populated upon completion before tagging `milestone/m1a`.)*

- **Review Command:** `git diff milestone/m0.2..milestone/m1a`
- **Commit Range:** *(pending)*
- **Verification Evidence:** *(pending)*
- **ADRs Created:** `ADR-0005`..`ADR-0008`
- **Go/No-Go Verdict & Fallbacks:** *(pending)*
- **Operator Sign-Off:** `PENDING`
