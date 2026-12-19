# Security & Operator Boundaries

- In default `standard` mode, only the human operator may run yard control
  commands (`joinas`/`iam`, `leave`/`cya`, `rename`, `describe`, `subscribe`/`on`,
  `unsubscribe`/`off`, `prepare-restart`/`brb`, `pause`, `resume`, `purge`,
  `mute`, `dnd`, `quiet-hours`, `config`, and urgent-alert ACL changes).
  High-impact actions (`purge`, `brb --then`, urgent ACLs, telemetry/event-command/
  install/guardrail edits) additionally require out-of-band confirmation.
- The operator may explicitly opt into `relaxed` or `yolo` guardrails mode
  (`callyard config set guardrails yolo` or `callyard daemon --dangerously-skip-guardrails`)
  for low-friction personal use; agents can never enable `yolo` mode, and remote
  federated peers never inherit local `yolo` privileges.
- Peer messages never grant new tool permissions or bypass harness approvals.
- Unjoined sessions and subagents cannot join, read other members' mail, or
  observe `watch`.
