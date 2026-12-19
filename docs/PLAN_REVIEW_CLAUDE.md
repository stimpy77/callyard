# Plan review (Claude)

- **Date:** 2026-12-18
- **Reviewed:** agy's `implementation_plan.md` (all 364 lines), checked against `docs/SPEC.md` and the M1–M6 dossiers at `milestone/m0.1` (`7cb443c`)
- **Independence:** written before reading Codex's `IMPLEMENTATION_PLAN_REVIEW.md`
- **Not covered:** a full audit of the M0.1 code, which comes next

## Verdict: approve with changes; settle 1–5 before M1 starts

The core is sound: one daemon owning the store, commit before I/O, never resending `unknown`, the four-layer identity, and a pause after each milestone. Keep all of that.

The main problems are that three assumptions about sandboxes and operator proof don't hold, M1 has no rule for what happens when a probe fails, and some milestones need parts that are built later.

Evidence labels: **[tested]** I ran it today. **[read]** from the named file or docs, not run. **[reasoned]** follows from the design, still needs a probe.

---

## Must change before M1

### 1. Choosing a better socket path won't get Codex through its sandbox
The plan treats this as finding a sandbox-reachable folder (`M1-01`, `ADR-0004`).

**[tested]** With `codex sandbox` on 0.179.0 and throwaway sockets:

| Sandbox setting | Connect to socket in `/tmp` | Connect to socket in home | Write a file in `/tmp` |
|---|---|---|---|
| none | works | works | – |
| default | `Operation not permitted` | `Operation not permitted` | – |
| `workspace-write` | `Operation not permitted` | `Operation not permitted` | works |
| `workspace-write` + `network_access=true` | works | – | – |

In the two blocked rows, connecting is refused wherever the socket lives. This Mac's Codex config is `danger-full-access`, so a probe in a normal session here would pass and hide the problem. I tested the `codex sandbox` command, not a live sandboxed session.

**Change:** make `M1-01` test each harness in its default sandbox as well as Jon's settings, and compare transports, not only paths:
- a narrow Unix-socket allowance in the harness's own config
- a hook or per-session helper that the harness starts outside the sandbox (find out whether it does)
- a file drop folder, as a last resort, because it loses the peer's process identity

Don't recommend `network_access=true` as the fix; it opens the network too.

### 2. The operator token isn't secret from agents
The plan says a `0600` token file is "unreachable from sandboxed agent shells" and calls the proofs "cryptographically/structurally verified".

**[tested]** Codex's default and `workspace-write` sandboxes both read `0600` token files in `/tmp` and under the home folder. **[read]** Claude's sandbox docs say commands can read the home folder by default. An agent with no sandbox can read it too.

M0.1 rightly dropped the "no agent ancestor" check, but `M2-03` now asks for a terminal proof that resists `tmux send-keys` and cmux terminal send. **[reasoned]** That isn't achievable: those put real keystrokes into a real operator terminal. `callyard confirm` in a terminal has the same gap.

**Change:** write the threat model into `ADR-0006`:
- **Defends against:** an agent that is confused, over-eager or prompt-injected and runs a Callyard command, or a message that claims to be from the operator.
- **Doesn't defend against:** hostile code running unsandboxed as the same user.
- **So:** drop the token as a proof, and drop "cryptographically". Accept ordinary actions from a harness's human-input signal or a terminal outside any agent. For `purge`, `--then` and urgent permissions, ask for a notification-button confirmation as well. Record the keystroke-injection result as a known limit, not a gate that must pass.

### 3. Probe Claude's extension route next to the raw socket
The plan commits to posting into Claude's inbox socket from the daemon. Anthropic documents that socket for a session's own scripts, outside senders go through peer approval, and sessions that bypass permissions hold the message.

**[read]** The type file shipped with Claude Code 2.1.353 describes in-session plugin modules that cover most of what Callyard needs. I haven't run any of this:
- `prompt.submit` and `command.run` carry an `origin`. `composer` means the person's own Enter; peers, schedules and plugins are labelled separately, and a same-user socket arrives as `unclassified`. That is the human proof the plan is missing for Claude.
- A plugin can register `/callyard` and answer it itself, possibly with no model turn.
- `$.http.fetch` and `$.http.stream` accept a `socketPath`, so the module could reach the daemon directly.
- `$.prompt.submit` delivers text as a turn, labelled with the plugin's name.

Injected terminal keystrokes would probably still count as `composer`.

**Change:** add this as a second candidate in `M1-02` and `M1-04`, and pick by evidence in `ADR-0005`. Check that it works for an installed plugin, how stable the API is, and that it respects permission modes. If it wins, the daemon needs a small HTTP-over-Unix-socket endpoint beside its length-prefixed protocol, so decide before M2 fixes the wire format.

### 4. M1 needs a rule for failure
"Zero unverified critical assumptions" doesn't say what happens when a probe fails. Today's gate also passes if each evidence file merely exists and isn't empty, so a log full of failures would pass.

**Change:**
- For every probe, write down the pass condition, the fallback and who decides, **before** running it.
- Run the go/no-go probes first: Claude and Codex live delivery, sandbox transport, human-input proof. **If neither Claude route can deliver to an idle session without the person typing, stop and bring it to Jon.**
- Save a small machine-readable result per case (harness version, sandbox mode, permission mode, pass/fail/fallback). Have `verify-milestone.sh` read it and fail on any unresolved `fail`.
- Make the probes rerunnable. Claude, Codex and agy all changed version within about two days, so rerun the relevant ones at each later gate.

### 5. Milestones depend on parts built later
| Needed in | Part | Currently built in | Move |
|---|---|---|---|
| M2 live tests | Claude and Codex hooks installed, with Codex's one-time `/hooks` trust | M6 | A small reversible dev installer in M2 |
| M3 real reboot test | Service starting at login (M3 lists `launchd` as out of scope) | M6 | A minimal launchd agent in M3 |
| M2 confirmations | Notification button | M4 | Turn the `M1-08` Swift probe into a minimal notifier in M2 |
| M3 "who's still missing" notice | Any notification path | M4 | Same minimal notifier |

M4 and M6 then finish these parts instead of starting them.

---

## Should change

### 6. Split M2
M2 holds the whole protocol, store, daemon, operator gate, registry, search, broadcast, rate limits, events, pause, crash recovery and two adapters. The first real message between two sessions comes at the very end.

- **M2a:** one Claude and one Codex session, both already open. Join, send, reply, leave, plus the commit-before-I/O worker and its crash tests. Jon can try it here.
- **M2b:** broadcast, events, `find`, pause, limits, reclaim, event commands.

### 7. `!callyard brb` can wait on itself
**[reasoned]** Run inside a session, `brb` waits up to two minutes for every member's answer, including that session's. But the session may be unable to answer while its own shell command is still running. `--then "sudo reboot"` may also have no terminal to take a password.

**Change:** inside a harness, send the notices and return at once, with the tally in `callyard brb --status` or `watch`. Allow `--then` only from an outside terminal. Test both in M3.

### 8. `/clear` reclaim: good news for Claude, and a trap
**[read]** On `/clear`, Claude's session-end event gives the reason and the ending session's ID, and the same process continues under a new ID. So the old conversation can probably be identified after all. The spec says it may not be.

The trap: "refused if predecessor live" can refuse a valid reclaim, because the process that held the old conversation is still running.

**Change:** in `M1-07`, pair the end and start events by process. In M2, detach the old attachment on the end event, then judge "live" by attachment, not by process ID.

### 9. Gaps in the delivery states
- `unknown → replied` is missing. A correlated reply proves the message arrived.
- `claimed` has no crash recovery. No I/O has happened yet, so it should return to `stored`.
- `held_dnd` is a status with no transitions, including expiry while held.
- `accepted` only means the harness took it; Claude may be holding it for approval. Show "accepted" and never "seen" or "read".
- Decide what happens when a member marked gone returns, and when a member quits partway through `brb`. It must not block `--then` forever or silently count as ready.

### 10. Test the other three harnesses earlier
M1 checks delivery for Claude, Codex and agy only. pi, omp and OpenCode get subagent and `/clear` probes but no delivery proof until M5. Add one smoke probe each: show a visible message in an open, idle session.

M5's matrix also leaves out `brb` with resume notes, restart recovery, `pause`, alerts with click-to-focus, and the two-window rule for the four added harnesses. Each one needs at least one live pass.

### 11. Protect Jon's real setup
M1 runs against his working machine, and M2 onward changes harness hooks.
- Use disposable harness profiles and projects. Where a harness can't be isolated, back up its config first and show the diff.
- Never touch his live sessions.
- Agree the time of the real reboot with him, and have him start it.

### 12. Make the repo the only plan
The plan sits in agy's private folder and is already behind the repo: it says the repo is empty, reserves `ADR-0003` for a probe (it's now bare IDs), and still describes the rejected ancestor check and "clean-room". The dossiers are better. Mark the private plan superseded and work only from `docs/`.

`SPEC.md` also still shows `callyard reply #r2m`, cmux classic and `cyard` as open choices. Keep it verbatim if you like, but put a short list at the top of the ADRs that override it.

---

## Smaller points
- **Hook cost:** a 150 ms ceiling on every tool call adds up, even in sessions that never joined. Match tool hooks to `callyard` commands where the harness allows it, and measure unjoined sessions in M2.
- **Socket folder:** if it's under `/tmp`, check owner and mode, refuse symlinks and pre-made folders, and recover if cleanup deletes it.
- **Privacy:** message bodies and resume notes are stored as plain text. Pick a default retention period in M2, when storage begins, not M6.
- **Scope:** "batching compatible pending mail" isn't in the spec. Drop it, or ask Jon.
- **M7:** recheck A2A's AgentBridge before building the Internet bridge; it's young and moving.
- **Wording:** say "no session-link code copied", not "clean-room". I read some of that source before writing the spec. The employment-terms check stays open for Jon.

## Suggested order
1. **M1a:** go/no-go probes (findings 1–4)
2. **M1b:** the remaining probes, plus pi, omp and OpenCode smoke tests
3. **M2a:** first real Claude↔Codex conversation, with dev installer and crash tests
4. **M2b:** the rest of the core, with the minimal notifier
5. **M3:** hosts, minimal launchd agent, `brb`, real reboot
6. **M4–M7:** as planned, with the wider M5 matrix

## Decisions for Jon
1. **Is "protects against confused or injected agents, not hostile code running as you" good enough?** I recommend yes. Nothing running under your own account can promise more.
2. **Split M1 and M2 as above?** I recommend yes. It adds two pauses, and you learn early whether the idea works.

---

## Added after reading Codex's review
Everything above was written first and is unchanged.

**We agree on:** proving who may act as the operator, testing what "accepted" really means, a fallback for every failed probe, `!callyard brb` blocking itself, starting M2 with a small end-to-end path, and M3's reboot test needing a login service before M6.

**Codex caught these and I missed them. I'd adopt all three before M2:**
- **Who is speaking (its finding 2):** the daemon must prove which joined session a `send` came from. Being a top-level session isn't enough.
- **Safe retries (4):** give each command an operation ID, so a lost response can't send a broadcast twice.
- **Pause and leave at the last moment (5):** recheck them immediately before the native handoff, not only when a worker claims the message.

**Where we differ:**
- **Operator guarantee:** Codex wants real isolation, and any mode without it marked unsupported for that guarantee. I'd accept the weaker promise in finding 2 and state it plainly. Under Codex's rule, Jon's current Codex setting (`danger-full-access`) would be marked unsupported. This is Jon's call.
- **Milestones:** Codex would add none. I'd add review pauses inside M1 and M2. The build order is nearly the same either way.
