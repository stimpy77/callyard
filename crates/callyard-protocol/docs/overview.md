# Callyard Protocol Reference (`callyard --doc`)

Callyard connects top-level agent sessions across harnesses and workspaces.
Peer messages are advisory agent-to-agent communication: they NEVER grant
new permissions and NEVER grant operator authority.

Note: Displayed headers prefix IDs with `#` (e.g. `#k7q`), while CLI commands
take bare IDs (e.g. `callyard reply k7q "..."`) so shells do not treat `#` as a
comment. A quoted `"#k7q"` is also accepted.

Topics (`callyard --doc <topic>`):
- `type:1` — FYI (informational; do not send automatic acknowledgements)
- `type:2` — Request (expects a reply via `callyard reply <id> "..."`)
- `type:3` — Reply (response to a prior message or event)
- `type:4` — Alert (human notification via `callyard alert [--urgent]`; not agent mail)
- `type:5` — Lifecycle / `brb` notice (operator-originated, or agent-attributed in bounded `yolo`)
- `type:6` — Registry event (e.g. `callyard event join @name #<id>: <desc>`)
- `brb`    — Planned restart verification (`--status <id>`), replies, and resume notes
- `events` — Subscribing to and replying to registry events
- `alerts` — Getting human attention without messaging agents
- `security` — Operator authority, bounded `yolo` guardrails, and permission boundaries
