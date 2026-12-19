# Type 5 — Operator Notice (`brb` & Lifecycle)

Format: `callyard operator #<id> type 5: <notice>`

- Issued exclusively by the human operator (verified operator terminal, verified
  human-input hook pass, or out-of-band confirmation).
- For planned restarts (`callyard brb`), save your work, stop background tasks
  cleanly, and reply once with the bare run ID (e.g. `r2m`, or quoted `"#r2m"`):
  - `callyard reply <id> ready --note "<what you were doing, stopped tasks, how to restart>"`
  - `callyard reply <id> whatever` (no welcome-back notice needed)
  - `callyard reply <id> wait pls "<why you need more time>"`
- If you replied `ready`, Callyard hands your resume note back when your session
  returns after the restart.
