# ADR-0001: Rust Implementation & Locked Scope Decisions

- **Status:** `ACCEPTED`
- **Date:** 2026-12-18 (amended in `M0.1`)
- **Milestone:** `M0` / `M0.1`
- **Supersedes / Refines:** `docs/SPEC.md` ("Your decisions" & "Additions" sections)

## Context

Before creating the repository skeleton, two pre-implementation choices were evaluated:
1. Whether to build Callyard using `anthropics/rattle` instead of Rust.
2. Resolving the open decisions listed at the end of `docs/SPEC.md` (`plan-for-review.md`).

Inspection of `anthropics/rattle` verified that Rattle currently targets **x86-64 Linux only** (no macOS/ARM64 backend, no `std::process::Command`, and bootstrapping requires x86-64 Linux with AVX2 and 32 GiB RAM for 4–6 hours), whereas Callyard's primary development and v1 target is macOS ARM64 (`tardis.local`).

## Decision

The following scope and tooling decisions are locked:

1. **Language:** Implement Callyard in **Rust** (Cargo workspace compiling into one native `callyard` binary, Rust 2024 edition), with thin TypeScript extensions (`pi`, `omp`, `opencode`), an `agy` plugin, and a tiny Swift macOS notification helper (`CallyardNotifier.app`).
2. **Terminal hosts (`cmux classic` abandoned):** Support **`cmux 2`**, **`tmux`**, and **plain terminals**. `cmux classic` is explicitly dropped from scope; no macOS VM is required for `M3`.
3. **Short command alias:** **`cyrd`** (created as a symlink to `callyard` by `callyard install`, removed by `callyard uninstall`).
4. **Apple Developer membership:** **Deferred** until `M1` probe #8 (`ADR-0009`) empirically verifies whether an ad-hoc signed Swift `UNUserNotificationCenter` helper can break through macOS Focus (`timeSensitive`).
5. **Additions included in `M4`:** Include both **Do not disturb / quiet hours** (`dnd`, `quiet-hours`) and **Open Type-2 request tracking + single reminder** (`owed`) in `M4` alongside alerts and `callyard watch`.
6. **Core operational prerequisites retained:** Two-windows single-receiver fence (`M2`/`M3`), sleep/wake-aware timers (`M3`), `N-1` wire/hook upgrade compatibility (`M6`), and 30-day `gone` marking + history retention + `callyard purge` (`M6`).
7. **`list` aliases:** Keep all three explicitly listed in `docs/SPEC.md` L101: `list`, `who`, `ls`.
8. **No `session-link` code copied:** Zero source code is copied from `session-link`; `session-link` supplies behavior and test ideas via `docs/SPEC.md` only, and all code is written fresh from `docs/SPEC.md`, `docs/adr/`, public harness documentation, and live empirical probes.

## Open Operator Items

- **Employment-terms check (OPEN):** Per `docs/SPEC.md` L132, because `session-link` originated at work, the operator still needs to verify that employment terms allow a personal successor project before publishing or distributing Callyard externally.

## Consequences

- `M3` focuses on `cmux 2`, `tmux`, and plain terminals (faster, deeper qualification on this Mac).
- `M4` owns DND, quiet hours, and Type-2 request tracking (`owed` + single reminder), so `M2`'s SQLite schema reserves `dnd_until` on `memberships`, `held_dnd` status and `reminder_sent_at` on `deliveries`, and `quiet_hours_json` on `meta`.
- `M6`'s installer creates/removes the `cyrd` symlink.
