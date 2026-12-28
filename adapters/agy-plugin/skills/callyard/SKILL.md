---
name: callyard
description: >-
  Join, manage, or inspect the local Callyard peer-messaging yard for this session
  (/callyard joinas|leave|list|find|inbox|show|pause|resume|brb).
---

# Callyard Peer Messaging (`/callyard`)

When the operator invokes `/callyard` **without** arguments, suggest a concise,
workspace-relevant `@name` and short description (<= 100 chars) and show the exact
command to join:

```sh
callyard joinas <suggested-name> -- "<short description>"
```

When `/callyard` is invoked **with** arguments (e.g., `/callyard list`, `/callyard joinas ...`),
Callyard's `PreInvocation` hook intercepts it deterministically with zero model tokens.
Do not call tools or auto-join on the operator's behalf unless explicitly asked.
For full command help, run `callyard --doc`.
