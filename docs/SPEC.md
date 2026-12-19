# Plan: Callyard, a local message runtime for agent sessions

**Goal:** top-level agent sessions in any harness, terminal host or workspace find each other by name, exchange messages you can see, survive restarts, and can raise a priority alert for you.

**Reviews:** two rounds each from Codex and agy (Gemini 4 Neon, high). Both rounds ended "approve with changes", and every round-2 finding is worked in below. Installed now: Claude Code 2.1.352, Codex 0.179.0, agy 1.6.0, cmux 2.0.0.

## Shape
- **One small background service per user**, kept alive by launchd (later systemd, then Windows). It alone owns the SQLite store, delivery, recovery and notifications.
- Its socket lives in a private per-user folder that sandboxed agents can reach. agy's sandbox blocks `~/.local`, `~/.config` and Application Support, so the location is a step 1 test.
- **Rust, one binary** for service, command line and hooks. Thin TypeScript extensions cover pi, omp and OpenCode, a plugin covers agy, and a tiny Swift app covers macOS notifications. `--doc` text is built into the binary.
- If the service is down, hooks give up quickly and the session carries on.
- New repo. session-link supplies behavior and test ideas only; no code is copied.

## You, not agents, control the yard
- **Only you can:** join, leave, rename, describe, subscribe, unsubscribe, prepare a restart or cancel it, pause, resume and purge.
- The service accepts these only from a terminal outside any agent, or with a short-lived pass that a hook issues when you type the command into the harness. A shell command, or a message claiming to come from you, isn't enough.
- Where a harness can't show the command came from you, the service asks you to confirm outside the agent, such as with a notification button or a command in another terminal. Step 1 tests this in each harness.
- Agents can suggest changes; you apply them.

## Joining
- **Nothing joins by itself.** You join each session: `/callyard joinas security-watcher -- reviews auth changes` (alias `iam`). `leave` (alias `cya`) ends it. Two names per action at most.
- Leave out the name or description and the agent suggests them. It joins only after you confirm or edit them.
- Until joined, a session isn't listed, gets no mail, and costs only a tiny slash-command entry.
- A name stays reserved while its session is offline. `all` is reserved and can never be a member name.
- Resuming or compacting keeps membership, so a reboot doesn't ask you again. A fork or new conversation starts unjoined. Subagents can never join.
- **After `/clear`:** where the harness says which conversation was cleared, you're offered the old name back. Claude Code's start hook knows it was a clear but may not know which one, and pi gives the previous session. agy gives neither, so it gets no offer. Step 1 checks Codex, omp and OpenCode.
- **Taking a name back** moves it, with its description, from the old conversation to the new one in one step, ending the old membership and its subscriptions. No mail, replies or resume notes carry over, and no join event fires. It's refused if the old conversation is running again.

## Sending
- **One or several:** `callyard send @agent1 @agent2 @agent3 "…"`. Names are checked and duplicates removed; if any name is wrong, nothing is sent.
- **Everyone:** `callyard send @all "…"` reaches every member except the sender and members marked gone. Offline members get it when they resume, unless it has expired.
- The recipient list is fixed when sending. Each recipient has its own delivery status. Replies stay tied to the original members, even after a rename or a name passes to someone else.
- Recipients see who else got it. Replies go only to the sender unless the replier names others.
- Broadcasts are FYI by default, expire sooner and have a tighter rate limit.

## Registry events (new; session-link had none)
- A member can subscribe to registry events: joins now, other events later. Any number of members can subscribe.
- `callyard subscribe join` (alias `on join`) and `unsubscribe join` (alias `off join`). From an outside terminal you name the member: `callyard subscribe join --for @coordinator`.
- A join and its events are saved together, each event numbered, so a repeated join causes no duplicate. A subscriber receives this in its history (a message, not a command): `callyard event join @spelunker #e4f: here to spelunk`.
- The newcomer can be messaged as soon as the event arrives. Example: a coordinator receives the join and sends an onboarding message, which becomes the newcomer's first mail.
- A reply to an event goes to the membership it named. If that member has left or the name has passed to someone else, the reply is refused.
- Subscriptions survive resume and end when the member leaves. A member never gets events about itself. Events expire quickly, and replies to them count under the usual limits.

## Delivery
- **Claude Code:** the service posts to the session's own inbox and respects Claude's approval rules. Sessions that bypass permissions hold messages for approval unless you set them to accept.
- **Codex:** its native queue. Mail waits until the session can accept it.
- **pi, omp, OpenCode:** an extension adds a visible message.
- **agy:** a plugin background process uses agy's own `send-message` command, unproven in the CLI. agy 1.6.0 also has a shared local server that may deliver with no window open; step 1 tests both. Otherwise mail shows at your next turn there, clearly marked as from Callyard and the sender. If it can't be shown safely, it stays in the inbox.
- Messages are never typed into a terminal. If no visible route works, mail waits in an inbox and the sender is told.
- Delivery status is honest: stored, accepted, replied, expired or unknown. Unknown is never resent automatically.

## Few tokens
- **Sending (a command the agent runs):** `callyard send @frontend-dev --type 2 "Found flaw in frontend.js"`
- **Receiving (what appears in the recipient's history, not a command):** `callyard @security-watcher #k7q type 2: Found flaw in frontend.js`. Here `@security-watcher` is the sender, `#k7q` the message ID and `type 2` a request.
- A short standing instruction says to read `callyard --doc type:2` once per context. Hooks put it back on the next turn after compaction or a reset, with or before any new mail. agy has no after-compaction hook, so step 1 checks how it can be restored there.
- Types: 1 FYI, 2 request, 3 reply, 4 alert, 5 operator, 6 event. Long bodies arrive as a preview plus `callyard show k7q`.
- Standing guidance is added at the end of a conversation, never by changing its start, instructions or tools, which would throw its prompt cache away.
- No automatic acknowledgements. Reply loops and bursts are capped. Messages from other agents never grant new permissions, and each harness's own permissions stay in charge.

## Getting your attention (alerts, not messages)
- Callyard is agent to agent. You talk to agents in their harness, and you aren't a member. There's no `@human`.
- An agent that needs you runs `callyard alert "migration needs your decision"`, normal or `--urgent`. That sends a notification, not a message.
- **Urgent** plays a distinct sound (Sosumi by default) and asks macOS to break through Focus, where your settings allow it. cmux 2's `notify` has no sound or urgency option, so urgent uses our notifier, or plays the sound alongside cmux's banner.
- Normal alerts use the host's own notification when it has one, then our notifier, then a plain system notification.
- **Clicking an alert takes you to that session** in its harness and host. The service checks that the session is still there first; if not, it shows the resume command.
- You can mute alerts, and limit which members may send urgent ones. Alerts and restart notices still go out during `pause`.

## Tracking
- Each harness gets tested hooks that see sends, replies and incoming messages, matched to the service's records by message ID or, in agy, by tool-call ID. agy's after-tool hook doesn't see the command's output.
- The service keeps one local event stream, and can run your own commands on chosen events.
- **Panel:** `callyard watch` shows live traffic in any terminal, including the Dock in both cmux generations.
- **Cloud telemetry:** a separate OpenTelemetry exporter, off by default, with no message text unless you allow it.

## Terminal hosts
- Hosts are optional adapters that locate, focus, wake and watch a session. The core works without any.
- cmux 2 is tested live on this Mac. cmux classic is tested at the same stage, with the same tests. tmux and plain terminals follow.

## Restarts
- The service and sessions reconnect in either order. A resumed conversation reclaims its name and gets waiting mail in order.
- Sessions not yet resumed show as offline, with their resume command. We don't launch them ourselves.
- **What happened is worked out, not guessed:** machine reboot (from the boot ID), host quit, one session replaced, or only the service restarted. Only affected conversations get a notice, and an uncertain cause is reported as uncertain. Service updates, compaction and sleep produce no notice.

## Planned restarts: `callyard prepare-restart` (alias `brb`)
- Run it before you quit cmux, reboot or update, from any terminal or as `!callyard brb` in a session. An optional reason goes into the notice: `callyard brb "gotta install OS update and reboot" --then "sudo reboot"`.
- Every live member receives this operator notice (type 5) in its history, in your words:
  `callyard operator #r2m type 5: Shutting down/rebooting (gotta install OS update and reboot)! Please save your work, stop background tasks cleanly, then reply with either ready, whatever, or wait pls. If ready, you will get messaged when back up.`
- Agents reply with `callyard reply #r2m ready --note "…"` (or `whatever`, or `wait pls "finishing the migration"`). `callyard brb --help` explains each reply, resume notes and what happens on return.
- **Each run has an ID.** Running `brb` again refreshes the same run. Replies, notes and later notices are checked against it, so a notice still queued after a cancel or reboot is ignored. A session that joins during the countdown is notified at once.
- **Kept from session-link:** a live tally, a 2-minute default wait, and you decide when to go. The session you run `!callyard brb` from is notified like the rest.
- **Resume note:** with its ready reply, each agent says what it was doing, which background tasks it stopped, and how to restart them. The service hands it back after the restart.
- **Welcome back:** each restored session from the run gets one notice with its resume note, and a reminder if it was still waiting. Whatever means no notice; no answer gets one check. The 10-minute clock for "who's still missing" starts when the machine is back up, and you get one notification either way.
- **Cancel and `--then`:** `brb --cancel` tells everyone to carry on. `--then` runs your command in the terminal you ran `brb` from, exactly once, only after every live member has answered ready or whatever. On a timeout or `wait pls` it asks you instead. A cancel and the go-ahead can't both happen; if the cancel comes too late, you're told. An uncertain command is never rerun.
- **Later, with other events:** `restart-planned` and `back-online` events, without duplicate notices for subscribed coordinators.

## Ready for other machines
- From day one, messages carry machine, conversation and message IDs, an expiry and a reply link. Remote members will appear in the same registry as `@name@machine`.
- A later bridge adds encrypted, revocable pairing with per-machine permissions. Version 1 opens no network port.
- **The Internet bridge uses A2A** (the Linux Foundation's Agent2Agent protocol) instead of a protocol of our own. A member you choose to share appears to outsiders as an A2A agent, and outside A2A agents can be listed in the yard. The local side stays Callyard's own.

## Additions (each marked agreed or not yet)
- **Directory (agreed):** `callyard list` (aliases `who`, `ls`) shows every member: name, description, harness, model, project folder, git branch, machine, state (working, idle, waiting for approval, offline), member since and last seen.
- **Search (agreed):** `callyard find <term>` (alias `whois`) matches the term, with wildcards, against names and descriptions. Name matches come first. An exact name match is the only result. Results show the same details as `list`.
- **Emergency stop (agreed):** `callyard pause` stops new agent-to-agent mail, events and reminders at once, and stays on through service restarts. Mail already handed to a harness may still run. `callyard resume` rechecks expiry and membership, then releases held mail at normal rates. `resume --drop-held` discards it instead.
- **Self-check (agreed):** when a harness version changes, and on the first session start after a restart, the service checks the binary, socket, hooks and extensions locally, with no model turns and no messages to real members. It alerts you if something broke, and reports "not yet tested" separately from "broken". `callyard doctor` runs the full live checks.
- **Do not disturb:** a member can be set to hold mail during focused work; you get quiet hours.
- **Open requests:** type 2 requests are tracked until a reply comes, with one reminder and a list of what's still owed.
- **Two windows on one conversation:** only the live one receives mail; a second can't take over while the first still runs.
- **Sleep and wake:** a sleeping laptop isn't a restart. Expiry and timers allow for it.
- **Callyard's own updates:** the service upgrades without losing mail, and older hooks or extensions keep working until they're updated.
- **Housekeeping:** members gone 30 days are marked gone, not deleted. History has a retention setting and `callyard purge`.
- **Later:** groups such as `@reviewers`, file attachments by reference, and Claude profiles (more than one Claude config folder).

## Build order, each step tested before the next
1. **Test the risky assumptions:** Claude, Codex and agy delivery (fresh, idle, busy, resumed); restoring idle sessions with no input, including service-only restarts and hosts other than cmux; reaching the service from each harness's sandbox; your-hand-only controls; telling subagents apart; hook tracking; `/clear` lineage; notifications through Focus.
2. **Core:** registry, mail, docs, event stream and join events, with Claude and Codex talking outside cmux: one to one, to several, to everyone, and a coordinator onboarding a newcomer.
3. **Both cmux generations and restarts:** across workspaces, host quit and a real reboot, each with and without `brb`. Kill the service just before and after a delivery; untouched mail must arrive and uncertain mail must not repeat.
4. **Notifications and the `watch` panel.**
5. **agy, pi, omp and OpenCode.**
6. **Installer, `doctor`, clean uninstall, telemetry exporter.**
7. **Linux, then LAN bridge, Windows and the A2A Internet bridge.**

## Name and command
- **Callyard** (decided). `callyard` is the real binary; the installer adds the short form as a symlink, and uninstall removes it.
- **Short form, `cyard` or `cyrd`:** both unused everywhere I looked: no package on Homebrew, npm, crates.io or PyPI, nothing in Linux distros or the AUR, no shell alias in GitHub code.
- **Not `cy`:** a common alias for running Claude or Codex without permission prompts, and a terminal multiplexer's name. **Not `cya` alone:** most often aliased to `reboot`, which an agent could set off; as a subcommand it's safe.
- callyard.dev, .app, .io, .sh and .net are free; .com is registered but shows no site. Trademarks are unchecked.

## Your decisions
- **Short form?** `cyard` (my pick: you can say it, "c-yard") or `cyrd` (one letter shorter).
- **Where do we test cmux classic?** I suggest a macOS virtual machine, so this Mac stays on cmux 2 and your work machine isn't involved.
- **Apple Developer membership (paid)?** This Mac has no signing identity. Only needed if step 1 shows urgent alerts require one.
- **Ownership:** session-link came from work, so please check that your employment terms allow a personal successor.
