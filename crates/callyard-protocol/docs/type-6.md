# Type 6 — Registry Event

Format: `callyard event join @<name> #<id>: <description>`

- Delivered to members subscribed to registry events (`callyard subscribe join`).
- The newcomer can be messaged immediately or replied to via `callyard reply <id> "..."`
  (bare ID like `e4f`, or quoted `"#e4f"`).
- Replies bind strictly to the newcomer's original membership; if the member has
  left or the name passed to someone else, the reply is refused.
- Events expire quickly and replies count under normal rate limits.
