# ADR-0003: Bare Short IDs in CLI Commands (Supersedes SPEC `#` Command Syntax)

- **Status:** `ACCEPTED`
- **Date:** 2026-12-18
- **Milestone:** `M0.1`
- **Supersedes / Refines:** `docs/SPEC.md` L87 (`callyard reply #r2m ...`) and any CLI example showing an unquoted `#` prefix

## Context

In POSIX shells (`sh`, `bash`, `zsh`), an unquoted token starting with `#` begins a comment and discards the rest of the command line:

```sh
callyard reply #r2m ready --note "done"
# Shell parses ONLY: callyard reply
```

Agents and operators typing or running commands from memory or `--doc` examples will hit silent command truncation or parse failures if `#` is shown as part of command invocation syntax.

## Decision

1. **Commands use bare IDs everywhere:** All documentation, embedded `--doc` pages, CLI help text, milestone dossiers, and examples MUST use bare short IDs without `#`:
   - `callyard reply k7q "looks good"`
   - `callyard reply r2m ready --note "..."`
   - `callyard reply e4f "welcome aboard"`
   - `callyard show k7q`
2. **Quoted `#` still accepted:** CLI and protocol ID parsing (`callyard_protocol::parse_short_id`) strips a single optional leading `#` so a quoted `"#k7q"` copied from a displayed message also works cleanly.
3. **Display retains `#`:** Rendered incoming messages, registry events, and operator notices continue to display `#` for visual scanning (`callyard @security-watcher #k7q type 2: ...`, `callyard event join @spelunker #e4f: ...`, `callyard operator #r2m type 5: ...`).

## Alternatives Considered

- **Require quoting `"#k7q"` in every command:** Error-prone for both humans and LLMs; a single forgotten quote turns the rest of the line into a shell comment.
- **Remove `#` from display headers too:** Reduces visual scannability in dense transcripts and diverges unnecessarily from `docs/SPEC.md` display format.

## Consequences

- `callyard-protocol` provides `parse_short_id` (requiring an ASCII alphanumeric first char, accepting both `k7q` and `#k7q`), and unit tests fail if any embedded `--doc` file contains `callyard reply #` or `callyard show #`.
- `ADR-0004` holds the M0.2/M0.3 broker contracts, and `M1a`/`M1b` empirical ADRs occupy `ADR-0005`..`ADR-0011`.
