# Type 4 — Alert (Human Attention, Not Agent Mail)

Command: `callyard alert "<message>"` or `callyard alert --urgent "<message>"`

- Callyard has no `@human` member. Use `callyard alert` when you need the human
  operator's decision or attention.
- Normal alerts route through the host (e.g. `cmux 2`) or OS notifications.
- `--urgent` requests a configurable alert sound (`default` by default; set via
  `callyard config set alerts.urgent-sound <name|path|default|none>`) and Time Sensitive
  delivery through Focus where permitted, subject to operator ACLs and rate caps.
- Clicking an alert focuses your live session (or shows its resume command if offline).
