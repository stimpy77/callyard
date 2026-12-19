//! Live terminal panel (`callyard watch`) built with Ratatui in Milestone M4.
//!
//! Renders roster state, live traffic, open Type-2 requests, and pause/`brb` status
//! in standalone terminals, `tmux`, and the `cmux 2` right Dock.

/// Minimum supported column width for the `cmux 2` narrow Dock layout.
pub const MIN_DOCK_COLUMNS: u16 = 36;
