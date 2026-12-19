# Type 5 — Restart / Lifecycle Notice (`brb`)

Formats:
- Human operator: `callyard operator #<id> type 5: <notice>`
- Bounded local `yolo` agent-initiated `brb`: `callyard @<agent> #<id> type 5 (yolo brb): <notice>`

- **Check run status BEFORE taking any shutdown action:** queued notices can
  arrive after a run is cancelled or superseded. Run `callyard brb --status <id>`
  first and verify that `<id>` is still active for your current membership. If
  the run is cancelled, mismatched, or status is unavailable, do NO shutdown work.
- Once `<id>` is confirmed active, save your work, stop background tasks cleanly,
  and reply once with the bare run ID (e.g. `r2m`, or quoted `"#r2m"`):
  - `callyard reply <id> ready --note "<what you were doing, stopped tasks, how to restart>"`
  - `callyard reply <id> whatever` (no welcome-back notice needed)
  - `callyard reply <id> wait pls "<why you need more time>"`
- When run inside a session (`!callyard brb` or `/callyard brb`), Callyard
  dispatches notices and returns immediately so the session can reply. `--then`
  runs at-most-once from an outside operator terminal only.
- If you replied `ready`, Callyard returns your resume note after the restart,
  marked as agent-authored data separate from operator instructions.
