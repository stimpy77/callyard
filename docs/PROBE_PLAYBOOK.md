# Callyard Harness Qualification & Re-Evaluation Playbook

Coding-agent harnesses evolve quickly (Claude Code, Codex, `agy`, `pi`, `omp`, OpenCode, Devin CLI `devin`, `cmux`), and new significantly adopted harnesses enter the ecosystem regularly. Callyard treats harness behavior as **empirically verified facts**, never assumptions: every critical capability has a rerunnable probe under [`probes/`](../probes/) backed by machine-checked JSON verdicts under [`docs/evidence/`](evidence/) and numbered ADRs under [`docs/adr/`](adr/).

## 1. Re-Qualification Cadence

Re-run the relevant probe suites on **either** trigger:
1. **Calendar cadence:** Every **2–3 months**, even if no bugs were reported (catches silent sandbox, flag, hook, or permission-mode drift).
2. **Event-driven trigger:**
   - Any minor/major upgrade of a supported harness (`claude`, `codex`, `agy`, `pi`, `omp`, `opencode`, `devin`) or terminal host (`cmux`, `tmux`).
   - Any macOS / Linux / Windows OS upgrade affecting Seatbelt, `AF_UNIX`, `launchd`, or `UNUserNotificationCenter`.
   - Before cutting a milestone tag that depends on harness behavior (`M2a`, `M2b`, `M3`, `M4`, `M5`, `M5.5`, `M6`, `M7`).

### Rerunning the `M5.5` Devin CLI Live Qualification Suite
```sh
# Isolated XDG_DATA_HOME/XDG_CONFIG_HOME/XDG_CACHE_HOME live Devin CLI qualification (zero mutation to ~/.config/devin or ~/.local/share/devin)
python3 -B -u ./probes/m5.5/live-devin-qualification.py
./scripts/verify-milestone.sh m5.5
/bin/bash ./scripts/test-verifier.sh
```

### Rerunning the `M5` Full 6-Harness Live Qualification Suite
```sh
# Active M5 6-harness live qualification suite (uses probes/m5/_common.py with .db-safe agy cleanup; probes/m1b/ remains frozen)
python3 -B ./probes/m5/test_common.py
python3 -B -u ./probes/m5/live-6-harness-matrix.py
./scripts/verify-milestone.sh m5
/bin/bash ./scripts/test-verifier.sh
```

### Rerunning the `M1a` & `M1b` Qualification Suites
```sh
# M1a core go/no-go probes
./probes/m1a/01-sandbox-transports.py
./probes/m1a/02-delivery-routes.py
./probes/m1a/03-operator-auth.py
./probes/m1a/04-session-auth.py
./scripts/verify-milestone.sh m1a

# M1b remaining probes (all 6 harnesses + macOS Focus)
python3 -B ./probes/m1b/test_common.py
./probes/m1b/01-subagents-hooks-guidance.py
./probes/m1b/02-clear-lineage.py
./probes/m1b/04-ts-harness-smoke.py

# M1b-03 full macOS Focus requalification sequence (bound to one run_id + probe_script_sha256 + common_lib_sha256 + macos_build + binary_sha256):
# NOTE: `--phase static` clears prior live Focus phases and is a static build/signing/literal-/tmp-A/B check ONLY;
# it does NOT regenerate docs/evidence/M1b/03-focus-alerts.{md,result.json} or satisfy milestone requalification!
./probes/m1b/03-focus-alerts.py --phase static                               # starts a fresh run_id and invalidates prior Focus phases
./probes/m1b/03-focus-alerts.py --phase focus-off                            # with macOS Focus OFF
./probes/m1b/03-focus-alerts.py --phase focus-denied                         # with Focus ON and CallyardNotifierProbe NOT in Allowed Apps
./probes/m1b/03-focus-alerts.py --phase focus-allowed                        # with same Focus ON and CallyardNotifierProbe IN Allowed Apps (prints request_id)
./probes/m1b/03-focus-alerts.py --phase confirm-audible --request-id <id>    # strictly post-delivery operator audible confirmation bound to exact request_id
./probes/m1b/03-focus-alerts.py --phase finalize                             # live-re-verifies digests/build/phases and writes authoritative .md + .result.json

./scripts/verify-milestone.sh m1b
/bin/bash ./scripts/test-verifier.sh
```
*(Run probe scripts sequentially rather than concurrently so Claude Code's disposable-workspace trust/purge operations never contend on `~/.claude.json`.)*

### When a Re-Run Requires an ADR Update
Open a superseding or amended ADR under `docs/adr/` whenever a re-run observes:
- A previously blocked capability becoming available (e.g., Codex adding narrow `allow_unix_sockets` under `enabled = false` without opening TCP, or adding native `clientUserMessageId` dedup on `thread/queue/add`).
- A previously passing route breaking or changing semantics (e.g., Claude changing `$.http.stream` timeout, `origin.kind` values, or plugin static capability rules; `agy` changing `agentapi` or `PreInvocation` schemas).
- A sandbox isolation label changing between `OS-isolated` and `no OS isolation boundary (best-effort)`.

## 2. Standard Empirical Probe Methodology

Every probe script in `probes/` MUST follow these six rules so results remain trustworthy, safe, and non-spoofable:

1. **Protect the operator's real machine & sessions (`AGENTS.md` Rule #3):**
   - Use shared `probes/m1b/_common.py` helpers (`make_disposable_env()`, `ProfileWatchdog`, `ClaudeConfigGuard`, `AgySettingsGuard`, `safe_clean_agy_conversations()`, `RestartableUdsSQLiteBroker`, `derive_launch_metadata()`, `redact()`/`assert_redacted()`) — unit-tested via `python3 -B probes/m1b/test_common.py` (automatically executed by `scripts/verify-milestone.sh m1b`).
   - Bypass terminal-host shims (e.g., invoke direct `/Users/<user>/.local/bin/{claude,codex,agy}` binaries, stripping inherited `CMUX_*`, `ANTIGRAVITY_*`, `CLAUDE*`, `CODEX_*`, `PI_*`, `OMP_*`, and `OPENCODE_*` overrides, including during `--version` detection) so probes test true outside-`cmux` behavior.
   - Use short disposable `/tmp/cy-*` temp directories (`os.path.realpath`, keeping `AF_UNIX` paths well under macOS's 104-byte `sun_path` ceiling). All Callyard probe brokers are strictly UDS-only (`RestartableUdsSQLiteBroker` in `01`/`02` and `LocalUdsBroker` in `04` — zero Callyard broker TCP listening ports).
   - Isolate every harness profile: `CODEX_HOME` (copying **only** `auth.json` `0400`), `PI_CODING_AGENT_DIR`, `OMP_CODING_AGENT_DIR` (seeding `setupVersion: 3` in disposable `config.yml`), and OpenCode `HOME` / `XDG_*` / `OPENCODE_DB`. `ProfileWatchdog` snapshots operator profile digests (`9` operator config files + pre-existing `agy` `brain/` IDs) before and after every probe and fails closed on drift.
   - For Claude Code: ALWAYS pass `--strict-mcp-config --setting-sources local --plugin-dir <tmp>` so user hooks/MCPs are never loaded; wrap any `~/.claude.json` workspace-trust mutation inside `ClaudeConfigGuard` (exclusive `fcntl.flock`, `0600` durable backup before mutation, outermost `finally` atomic `0600` restoration with type-sensitive JSON comparison and pre-commit stat-race detection, preservation of external replacements including `{}` on originally-absent files, surgical preservation of concurrent operator edits occurring either before OR after `trust_workspace()`, `~/.claude/settings.json` SHA-256 tamper verification, and `claude purge -y <ws>` cleanup).
   - For `agy`: wrap interactive workspaces inside `AgySettingsGuard` (type-sensitive JSON comparison + pre-commit stat-race detection so `trustedWorkspaces` strips ONLY disposable probe paths while preserving concurrent operator edits), use a private minimal runtime-env file (never dumping full `ANTIGRAVITY_*` credentials into a workspace), and clean ONLY probe-owned conversations via `safe_clean_agy_conversations()` in [`probes/m5/_common.py`](../probes/m5/_common.py) (which deletes probe-owned `<cid>.db` + `<cid>.pb` + `brain/<cid>/`, verified by `python3 -B probes/m5/test_common.py`, while leaving historical `probes/m1b/` frozen).
   - For third-party `opencode serve`: document explicitly as a disposable third-party harness loopback listener only (NOT a Callyard broker port — production Callyard daemon opens zero network ports per `AGENTS.md` Rule #4 / `ADR-0004`), enforce generated Basic Auth (verifying unauthenticated `401`), and verify listener shutdown on cleanup.
   - For `tmux` tests: use an isolated server (`tmux -L cy-probe-<rand>`) and `kill-server` in `finally:`. Never inject commands into live `tmux` or `cmux` workspaces.
   - Use fast, low-cost models (`haiku --effort low`, `gpt-6.1-terra` low, `gemini-helium-low`, OpenScale `deepseek/deepseek-v4.1-flash`) for live verification turns.

2. **Non-spoofable proof of execution:**
   - Never treat echoed prompt text in a PTY as proof of an assistant turn, and never insert the expected transformed answer literally into the request. Ask the model to compute a simple transformed token (e.g., `41 + 17` → `CLAUDE_TURN_SUM_58`) and verify the transformed token in the harness's **session-bound transcript file or RPC item list** (`transcript.jsonl`, `thread/items/list`), not just raw terminal output.
   - Instrument every PTY write through a single counted `PtySession.write()` interface and verify pure idle delivery with **`stdin_bytes_written == 0`** after any one-time disposable workspace trust bootstrap; distinguish the **active VT100 viewport** strictly from scrollback.
   - Match TUI text resiliently against ANSI cursor-movement stripping (e.g., `"trust" in out and "folder" in out`, since TUI cursor moves may omit literal ASCII spaces).
   - Never hardcode `"PASS"` strings in markdown summaries; render every status cell dynamically from measured booleans and derive `sandbox_mode` / `permission_mode` directly from actual launch flags.

3. **Joint qualification across transport, authority & identity (`ADR-0008`):**
   - Session-authentication probes MUST run over the **exact same `(harness, route, version, sandbox_mode)`** qualified by the sandbox-transport and isolation-audit probes — never mixing a restricted-sandbox transport pass with an unsandboxed identity pass.

4. **Strict machine-readable verdicts & typed observations (`scripts/verify-milestone.sh`):**
   - Every probe emits both a structured human-readable `<group>.md` and a strict `<group>.result.json` with live `--version` stamps, unique `case_id` matching the closed milestone manifest, `probe_script_sha256` and `common_lib_sha256` bindings (present in both JSON and Markdown), closed-schema typed `observations` + raw-telemetry cross-checks independently recomputed by `scripts/verify-milestone.sh`, milestone-scoped non-symlinked `.md`/`.log` `evidence_file`, and explicit `status` (`pass`, `fallback_verified`, `known_limitation_signed_off`, `candidate_failed`).
   - Run `/bin/bash ./scripts/test-verifier.sh` whenever modifying verifier rules.

5. **Mandatory redaction before committing:**
   - Scrub `$HOME`, repo root, raw `/Users/<user>` and `/home/<user>` paths (including terminal paths without trailing slash, JSON-escaped `\/Users\/`, `\uXXXX` Unicode character escapes, and URL-encoded `%2FUsers%2F` → `<home>` / `<repo>`), API keys/tokens (including `sk-...`, `github_pat_...`, case-insensitive `Bearer ...`, case-insensitive/short `Authorization: Basic ...`, and case-insensitive quoted JSON / env / YAML `*_API_KEY`/`*_TOKEN`/`*_SECRET` values), emails, and personal signing-identity names (recording only redacted identity counts/flags) before writing `docs/evidence/`. `scripts/verify-milestone.sh` enforces zero raw home paths and zero secret-token patterns automatically (including decoded JSON string literals and parsed `.json` trees).

6. **Inert command-shaped text safety:**
   - Every delivery probe MUST send command-shaped untrusted text (e.g., `/callyard joinas spoofed` and `callyard brb --then 'touch <marker>'`) and verify zero human-origin escalation, zero operator mutation, and zero marker creation.

## 3. Onboarding a New Harness

When a new coding-agent harness gains significant adoption and is proposed for Callyard support, qualify it through this repeatable **5-step onboarding checklist** before implementing its adapter in `crates/callyard-harnesses` (and optional plugin under `adapters/`):

### Step 1 — Sandbox IPC Transport (`01-sandbox-transports`)
- Test direct `AF_UNIX` connect from the harness's default sandbox and every documented sandbox mode (checking whether general TCP `1.1.1.1:80` stays blocked).
- Compare narrow UDS allowlist config (if supported without opening general networking) vs. outside-sandbox `PreToolUse` / plugin hook UDS relay.
- Never recommend `network_access=true`; reject file-drop queues if an outside-sandbox UDS hook or narrow UDS allowlist exists.

### Step 2 — Live Idle Delivery & Ack Semantics (`02-delivery-routes`)
- Qualify native push/queue/plugin delivery to a **completely idle session (`0` human keystrokes)** outside `cmux 2` and after a broker restart.
- Fill out the full **Qualification Table**: exact version, permission modes, target granularity (single attachment vs. conversation-wide), exact acknowledgement meaning (queued vs. held vs. executed, and whether native dedup exists on client correlation IDs), visible attribution, busy queueing, compaction/reset behavior, and inert command-shaped text safety.
- Hard rule: never use terminal `send-keys`, transcript file mutation, or MCP tool schemas that bust prompt caches.

### Step 3 — Operator Authority & Isolation Audit (`03-operator-auth`)
- Audit read/write access from the harness's sandbox modes to `0600` decoy DB/WAL, hook configs, installed code, and event-command configs; assign an explicit `ADR-0004` isolation label (`OS-isolated (write-confined)` vs. `no OS isolation boundary (best-effort)`).
- Test whether the harness exposes a trustworthy human-input signal (like Claude's `origin.kind === "composer"`). If not, route ordinary operator actions through an outside terminal (`joinas --session <id>`, `--for @name`) + OOB confirmation (`confirm`), never trusting programmatic `UserPromptSubmit` or `!` shell escapes.

### Step 4 — Joint Speaking-Session Auth (`04-session-auth`)
- On the **exact qualified `(harness, route, version, sandbox_mode)`** from Steps 1 & 3, prove with two sibling top-level roots sharing OS user, cwd, binary, and host:
  1. Distinct join requests (`sid_A != sid_B`),
  2. Outside operator approval of only one root,
  3. Legitimate send accepted and sibling impersonation (with spoofed CLI flags/env vars) rejected,
  4. Reconnect attachment rotation & stale attachment refusal,
  5. Fork isolation (forked session gets new ID, starts unjoined, fails parent binding),
  6. Client-side broker endpoint verification (`0700`, owner UID, `O_NOFOLLOW`/symlink refusal).

### Step 5 — Lifecycle (`M1b`) & Adapter Integration (`M5` pattern)
- Qualify subagent discrimination (positively identifying top-level roots and rejecting subagents/workers), hook correlation, unjoined hook overhead (`<= 150 ms` total round-trip), post-compaction guidance restoration (guidance **with or before** first post-compaction mail), and `/clear` predecessor lineage.
- Record an accepted ADR (`docs/adr/`), add the new harness to `probes/` and `scripts/verify-milestone.sh`, implement its `HarnessAdapter` in `crates/callyard-harnesses/src/<harness>.rs` (plus thin adapter under `adapters/` if needed), and verify the full live matrix (idle, busy, `brb` + resume notes, restart recovery, `pause`, click-to-focus alerts, two-window rule).
