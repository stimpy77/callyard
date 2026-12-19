//! Optional terminal host adapters (`cmux 2`, `tmux`, and `plain`).
//!
//! Note: `cmux classic` is explicitly excluded per `docs/adr/0001-rust-and-locked-scope.md`.
//! Implemented in Milestone M3.

/// Supported optional terminal hosts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TerminalHostKind {
    Cmux2,
    Tmux,
    Plain,
}

impl TerminalHostKind {
    /// Canonical lowercase host identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cmux2 => "cmux2",
            Self::Tmux => "tmux",
            Self::Plain => "plain",
        }
    }
}
