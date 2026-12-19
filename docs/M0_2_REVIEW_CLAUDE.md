# M0.2 review: plan docs and M0 code (Claude)

- **Date:** 2026-12-19
- **Reviewed:** `milestone/m0.2` (`f4d6576`): every dossier and ADR, `ARCHITECTURE.md`, `RESEARCH_NOTES.md`, all Rust source, the embedded docs and the gate script
- **Method:** a separate clone of the tag. **[tested]** means I ran it there; **[read]** means it follows from the text or code.

## Verdict: approve with changes
The plan is much stronger, and M0 is a good foundation. Do items 1–3 before M1a, 4–7 as a small M0.3 (they're cheap now), and 8–12 before M2a starts.

**What holds up [tested]:** the M0.2 gate passes with 20 of 20 tests. All 12 later gates fail, as they should. `SPEC.md` is unchanged. The earlier M0 fixes work: bare IDs, forged headers across every line separator, unterminated escapes, `--note`, and `--type` limited to 1–3.

---

## Before M1a

### 1. An agent can switch on yolo by itself
`ADR-0004` says yolo is never agent-enableable, but `callyard daemon --dangerously-skip-guardrails` is an ordinary command. **[read]** No document says how the daemon checks who started it. An over-eager agent that finds the daemon down could restart it with that flag, and that's the kind of mistake `standard` mode exists to stop.

**Change:** the flag must pass the same operator check as `config set guardrails yolo`. If it can't be proved, start in `standard` and say so. Add a test.

### 2. Yolo's scope isn't defined, and one reading breaks sandboxes
Yolo turns off "operator-only guardrails", and editing event commands is one of those. **[read]** The daemon runs outside any sandbox and runs event commands. So in yolo, a sandboxed agent could register a command and have the daemon run it unsandboxed.

**Change:** write a table of every control against the three modes. I suggest:
- **Yolo allows without prompts:** join, leave, rename, describe, subscribe, pause, resume, mute, DND, and `brb` without `--then`.
- **Still needs Jon in every mode:** event commands, telemetry, install, guardrail mode, `purge` and `--then`.
- **Never changes:** subagents can't join, and peer messages don't become operator commands.
- If an agent starts a `brb` in yolo, the notice must name that agent. It must not say `callyard operator`.

### 3. The M1a gate passes on incomplete evidence
**[tested]** The verdict checker accepts:
- one Codex record for delivery, with no Claude or agy record
- `fallback_verified` with `fallback_tested: null` and an empty version
- `AGENTS.md` as the evidence file

**Change:**
- List the required harness, sandbox mode and route combinations for each probe, and fail if any is missing.
- Require a non-empty version, and evidence inside that milestone's folder.
- Require `fallback_tested` whenever the status is `fallback_verified`.
- Add a `known_limitation` status that needs Jon's sign-off. The `tmux send-keys` probe is expected to succeed as an attack, so neither `pass` nor `fail` describes it.

Also add one probe to `M1a-03`: **can anything tell a command Jon types with `!` from one the agent runs?** Both may look like children of the harness. If nothing can, `!callyard brb` can't work in `standard` mode and should become `/callyard brb`.

---

## Code fixes for M0.3

### 4. Messages that start with a dash are rejected
**[tested]** These all fail with "unexpected argument":
- `callyard send @a "- fixed the bug"`
- `callyard reply k7q "- done: tests pass"`
- `callyard reply r2m ready --note "- stopped dev server"`
- `callyard alert "- need you"`

Agents write bullet lists constantly. Accept a leading hyphen in bodies and notes, and test it without breaking `--type` after the recipients.

### 5. Message type goes over the wire as a word
**[tested]** `MessageType::Request` serializes as `"Request"`, and `2` is refused. Everything else calls it type 2. I found this in the first M0 audit but left it off the list I gave Jon. Serialize the number before M2a freezes the protocol.

### 6. The 2 KiB preview limit can be bypassed
**[tested]** The limit is applied before the `  | ` prefixes are added:

| Input | Rendered size | Truncated? |
|---|---|---|
| 2,048 newlines | 10,265 bytes | no |
| 50,000-byte join description | 50,029 bytes | no |
| 200 recipients, body "hi" | 3,728 bytes | no |

Limit the final rendered text. Cap descriptions, and shorten long recipient lists to a few names and a count.

### 7. Invisible characters get through
**[tested]** Zero-width characters and Unicode tag characters survive cleaning. A model can read text that Jon can't see in the history, which breaks "messages you can see". Strip tag characters and zero-width controls, but keep the joiners that emoji and some languages need.

---

## Before M2a

### 8. Codex has no clear way to join in M2a
**[read]** Codex's hook doesn't prove a person typed the command, so joining needs an outside terminal or a confirmation.
- `callyard confirm` and the notifier arrive in M2b.
- **[tested]** `joinas`, `leave`, `rename` and `describe` have no option to name a target session, so an outside terminal can't say which one it means.

**Change:** add a target option to those four commands, and move `callyard confirm` from an outside terminal into M2a. Changing the guardrail mode and `dev-install` need a confirmation path there too.

### 9. Later gates still accept any non-empty file
**[tested]** An M2a evidence file reading "LIVE TEST FAILED: duplicate delivery" passes the evidence check. Use the verdict format from item 3 for live tests in M2a and later.

### 10. Two gaps in the delivery states
- **`unknown → accepted` isn't allowed.** Callyard's own hooks can see a message arrive, with its ID. Today only a reply clears `unknown`, so an FYI could stay `unknown` forever even after the recipient's hook saw it. Allow the change on that evidence.
- **Holds are recorded twice:** as flags and as `held_paused` / `held_dnd` statuses, which can disagree. With both holds active, clearing one has to pass through `stored`, where a worker could claim the message. Keep the flags, and derive what's displayed.

### 11. A sender can't look up what happened
**[tested]** There's no command for delivery status. The plan also gives each command an operation ID for safe retries, but an agent that simply runs the command again gets a new ID, and so a duplicate.

**Change:** have `show <id>` list status per recipient for the sender. Have the CLI retry with the same ID itself. If the result is still uncertain, print the ID and a way to check it.

### 12. Operator notices need their own lane
**[read]** Mail waits behind a failed retry to the same recipient, in order. A `brb` notice must not wait behind it. Say that type 5 skips the peer queue.

---

## Small fixes
- **Retention:** `ADR-0004` enforces 30 days from M2, but M2a only adds the setting, and the sweep is first listed in M6. Add a sweep task to M2.
- **Stale references:** `ADR-0001` still points to "M1 probe #8 (`ADR-0009`)", now `M1b-03` / `ADR-0011`. `ADR-0003` still gives the old range, and three crate comments say "Milestone M2".
- **Evidence rule:** `verify-m0.log` contains `/Users/jon/...` paths, which `AGENTS.md` says to redact.
- **Rust version:** `Cargo.toml` claims 1.85, but `format.rs` uses `if let … && …`, which I believe needs 1.88. I only had the current toolchain, so I didn't test it.
- **Conflicting flags [tested]:** `brb --cancel --then "sudo reboot"` and `brb --status --cancel` both parse. Make them conflict.
- **Missing pieces [tested]:** `resume --include-dnd` is in `ADR-0004` but not the CLI. `alert` and `describe` accept no text.
- **Crash on a closed pipe [tested]:** `callyard --doc` panics if its reader exits first. Exit quietly instead.
