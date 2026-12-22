# Milestone M2b Live Interactive >=3-Root + 1-Subagent Qualification

- **Run UTC:** `2026-12-22T06:01:59Z`
- **Binary:** `callyard 0.1.0-dev`
- **Claude Code:** `2.1.355 (Claude Code)`
- **Codex:** `codex-cli 0.179.0`
- **Operator `~/.codex` SHA-256 unchanged:** `True`
- **Operator `~/.claude/settings.json` SHA-256 unchanged:** `True` (prefix `a2bea42cf589`)
- **Operator `~/.claude.json` guard:** `verified_clean=True`, `mode=surgical_concurrent_preserved`, `exact_snapshot_restored=False`

### 1. Minimal Swift Notifier (`CallyardNotifier.app`, `ADR-0011`)
- Bundle build rc=`0`, `codesign --verify` rc=`0`
- Dry-run confirm JSON: `{'actionKind': 'join_proposal', 'bindingSha256': 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'body': 'M2b live dry-run confirmation', 'bundlePath': '<repo>/target/m2b-notifier/CallyardNotifier.app', 'dryRun': True, 'id': 'cfm-m2b-live', 'level': 'active', 'mode': 'confirm', 'sound': 'default', 'tempPathViolation': False, 'title': 'Callyard'}`
- `/tmp` bundle refusal rc=`2` (``)

### 2. Three Live Joined Roots + Atomic `join` Event Onboarding + Live Subagent Denial
- Roots registered: A=`96cd46bd-f07c-49ef-92fc-138409312ca2` (Claude), B=`01a29c57-b771-78c1-8f3e-de3d6cb467fa` (Codex #1, trust_seen=True), C=`01a29c57-b3d0-74c2-be97-81319f551ff5` (Codex #2, trust_seen=True)
- `subscribe join --for @alpha` (rc=0): `subscribed @alpha to `join``
- `joinas gamma` (rc=0): `joined as @gamma (epoch 1; OS-isolated (write-confined; 0600 files remain readable); join event #7qu)` -> join_event=`#7qu`, delivery=`{'delivery_id': 'dlv-01a29c57c1c572af9290c4572b7cdd68', 'status': 'accepted', 'msg_id': '01a29c57-c1c5-72af-9290-c4566299f5fa', 'short_id': '7qu'}`
- Onboarding reply delivered to `@gamma`: `{'delivery_id': 'dlv-01a29c57d62873e69506ad050a135ab5', 'status': 'accepted', 'recipient_conv_id': '01a29c57-ba2c-74b6-9c25-40f0e54b97e2', 'short_id': 'wwy', 'body': 'M2B_ONBOARD_WELCOME_GAMMA'}`
- Live native Claude subagent actively denied in `PreToolUse`: `True`; subagent messages in DB: `0`

### 3. 3-Root 1:1, 1:Many (`A -> B, C`), `@all`, Offline Catch-Up & `also to:` Summary
- 1:1 (`A -> B`): `[{'delivery_id': 'dlv-01a29c5809bc767383cb01756c504bd6', 'recipient_conv_id': '01a29c57-be89-710e-ae0d-7b01716d9a6f', 'status': 'accepted', 'short_id': '5e2'}]`
- 1:many (`A -> B, C`): `[{'delivery_id': 'dlv-01a29c5812b97531b9626d056f61ea79', 'recipient_conv_id': '01a29c57-ba2c-74b6-9c25-40f0e54b97e2', 'status': 'accepted', 'short_id': 'xd2'}, {'delivery_id': 'dlv-01a29c5812b97531b9626d04d2df2334', 'recipient_conv_id': '01a29c57-be89-710e-ae0d-7b01716d9a6f', 'status': 'accepted', 'short_id': 'xd2'}]`; `also to:` rendered on wire: `True`
- `@all` (online, excludes sender A): `[{'delivery_id': 'dlv-01a29c581cb772b4b6319129c185744f', 'recipient_conv_id': '01a29c57-ba2c-74b6-9c25-40f0e54b97e2', 'status': 'accepted', 'short_id': 'cxt'}, {'delivery_id': 'dlv-01a29c581cb772b4b6319128e5c7daed', 'recipient_conv_id': '01a29c57-be89-710e-ae0d-7b01716d9a6f', 'status': 'accepted', 'short_id': 'cxt'}]`
- `@all` (C offline -> reconnect): B_accepted=`True`, C_retryable_while_offline=`True`, after_reconnect=`[{'delivery_id': 'dlv-01a29c5826297053866189932129501f', 'recipient_conv_id': '01a29c57-ba2c-74b6-9c25-40f0e54b97e2', 'status': 'accepted', 'short_id': 'o7e'}, {'delivery_id': 'dlv-01a29c5826297053866189920064129e', 'recipient_conv_id': '01a29c57-be89-710e-ae0d-7b01716d9a6f', 'status': 'accepted', 'short_id': 'o7e'}]`

### 4. Live 3-Root ACL, Reconnect Stale-Attachment Fence & Name-Transfer Isolation (`A -> B` secret `#5e2`)
- Peer C `show` denied (hook relay_error=True, explicit Forbidden, secret absent): `True`
- Peer C `reply` denied (hook relay_error=True, forged rows in DB: `0`): `True`
- Peer C `events` denied (hook parse_rejected=True): `True`
- Live B reconnect & attachment fence (`codex resume`): gen-1 `att-01a29c57be89710eae0d7b0216e68cf8` (pid=53560) detached=`True`, gen-2=`{'attachment_id': 'att-01a29c587ca17583aac85955654f09ea', 'attachment_gen': 2, 'root_pid': 54166, 'active': 1, 'state': 'idle'}` (new_pid=`True`), gen-2 `show` relayed=`True` ok=`True`, non-descendant `callyard hook` with B's real `native_id` rejected across `show`/`reply`/`events` (`PeerPidMismatch`/0 forged rows)=`True` (`stale_attachment_fenced=True`)
- `leave --for @beta` (rc=0), `rename beta --for @gamma` (rc=0: `renamed @gamma -> @beta (epoch 1)`)
- New owner of `@beta` (C) STILL denied across all 3 controls: `show`=`True` (relay_error=True), `reply`=`True` (relay_error=True, forged_rows=0), `events`=`True` (parse_rejected=True) -> `True`

### 5. Approval Replay & Mutated-Target Invalidation, Peer-Text Inertness & Live Bounded `yolo`
- `event-cmd add` required OOB confirm (`cfm-ar7q02`), confirmed apply rc=`0` (`added event command ecmd-b82767c7f55a (event=message_sent, exe=<repo>/target/m2b-live-scripts-53448/record_event.py, policy=skip, timeout_ms=2000)`)
- Confirmation replay rejected: `True` (`callyard [ConfirmationInvalid]: confirmation `cfm-ar7q02` is missing, expired, unconfirmed, or mismatched`)
- Mutated target membership invalidated prior confirmed `join_proposal` (`cfm-gk6t9h` -> fresh `cfm-eyt8jk`, `@helper-c` not joined): `True`
- Queued peer text `callyard pause` remained inert: `True`
- Bounded `yolo` badge visible in `callyard list`: `True`
- Bounded `yolo` live agent self-join=`True`, self-subscribe=`True`, `pause`=`True`, `resume`=`True`
- Bounded `yolo` live agent `event-cmd add` & `purge` DENIED (hook parse_rejected>=2=True, 0 `/bin/echo` rows): `True`

### 6. Safe `execve` Literal Punctuation, Stalled Cmd/Subscriber, Authorized Operator Stream, Stalled 150ms Hook & Real `kill -9`
- `/tmp` event-cmd executable rejected (`M8`): `True`
- Safe `execve` captured literal `body_preview` (no raw `body`) with `CALLYARD_EVENT_RUNNER_DEPTH=1`: `True`; shell marker absent: `True`
- Live operator `callyard events --follow` monotonic seqs (181 events, burst_rc=0, saw live `event_cmd_skipped` timeout=`True`, paused subscriber overflowed & observed real `gap` packet=`True` dropped=`74` without blocking active stream): `True` (`[1, 2, 3, 4, 5, 6, 7, 8]...`)
- Stalled `hook.sock` fail-closed latency: internal=`120.18 ms` (<=150ms), wall=`124.19 ms` (<=150ms, ok=`True`)
- Real pre-submit `kill -9`: before=`0`, after=`1`, status=`accepted`
- Real mid-delivery `kill -9`: at_kill=`{'delivery_id': 'dlv-01a29c59323c73e4b271e973e6dbfc0c', 'status': 'attempting', 'attempt_id': 'atm-01a29c59325c709ba8c1d5b7d6a5bcf5'}`, after_recovery=`{'delivery_id': 'dlv-01a29c59323c73e4b271e973e6dbfc0c', 'status': 'unknown', 'uncertain_attempt_id': 'atm-01a29c59325c709ba8c1d5b7d6a5bcf5'}`, total_wire_forwards=`1`
