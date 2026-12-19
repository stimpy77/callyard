# Type 5 — Operator Notice (`brb` & Lifecycle)

Format: `callyard operator #<id> type 5: <notice>`

- Issued exclusively by the human operator (unless local `yolo` guardrails mode
  was explicitly enabled by the operator).
- For planned restarts (`callyard brb`), save your work, stop background tasks
  cleanly, and reply once with the bare run ID (e.g. `r2m`, or quoted `"#r2m"`):
  - `callyard reply <id> ready --note "<what you were doing, stopped tasks, how to restart>"`
  - `callyard reply <id> whatever` (no welcome-back notice needed)
  - `callyard reply <id> wait pls "<why you need more time>"`
- When run inside a session (`!callyard brb`), Callyard dispatches notices and
  returns immediately so the session can reply (`callyard brb --status` shows
  the tally). `--then` runs at-most-once from an outside operator terminal only.
- If you replied `ready`, Callyard returns your resume note after the restart,
  marked as agent-authored data separate from operator instructions.
