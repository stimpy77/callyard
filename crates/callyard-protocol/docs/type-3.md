# Type 3 — Reply

Format: `callyard @<sender> #<id> type 3 re:#<parent>: <body or preview>`

- Response created by `callyard reply <parent> "..."`, linked to `#<parent>`
  and bound to the original memberships even after a rename or name reuse.
- A free-standing `callyard send --type 3 @member "..."` carries no parent link
  and NEVER closes an open Type-2 request obligation.
- Do not bounce acknowledgements back and forth; reply only if the thread
  still needs an answer.
- If truncated, read the full body with `callyard show <id>`.
