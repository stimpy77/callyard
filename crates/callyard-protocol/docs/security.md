# Security & Operator Boundaries

- In default `standard` mode, only the human operator may run yard control
  commands (`joinas`/`iam`, `leave`/`cya`, `rename`, `describe`, `subscribe`/`on`,
  `unsubscribe`/`off`, `prepare-restart`/`brb`, `pause`, `resume`, `purge`,
  `mute`, `dnd`, `quiet-hours`, `config`, and urgent-alert ACL changes).
  High-impact actions additionally require out-of-band confirmation.
- The operator may explicitly opt into `relaxed` (operator skips extra terminal
  prompts) or bounded local `yolo` (`callyard config set guardrails yolo` or
  operator-authorized `callyard daemon --dangerously-skip-guardrails`).
  - Bounded `yolo` lets authenticated local roots run `joinas`, `leave`, `rename`,
    `describe`, `subscribe`, `unsubscribe`, `dnd`, `mute`, `pause`, `resume`, and
    ordinary `brb` without `--then` (attributed to that agent, never `callyard operator`).
  - Host-impacting actions (`--then`, `purge`, daemon event commands, telemetry,
    `install`/`uninstall`, and changing `guardrails` mode) ALWAYS require the
    human operator in every mode.
  - Remote federated peers NEVER inherit local `yolo` privileges.
- Eligible unjoined top-level roots may request their own join (or suggestion
  flow), with zero access to mail, history, or `watch` until joined. Subagents
  can NEVER join.
- Peer messages never grant new tool permissions or bypass harness approvals.
