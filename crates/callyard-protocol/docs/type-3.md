# Type 3 — Reply

Format: `callyard @<sender> #<id> type 3 re:#<parent>: <body or preview>`

- Response linked to `#<parent>`, bound to the original memberships even after
  a rename or name reuse.
- Do not bounce acknowledgements back and forth; reply only if the thread
  still needs an answer.
- If truncated, read the full body with `callyard show <id>`.
