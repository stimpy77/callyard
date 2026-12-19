//! Harness adapters and hook handlers (`claude`, `codex`, `agy`, `pi`, `omp`, `opencode`).
//!
//! `claude` and `codex` land in Milestone M2a/M2b; `agy`, `pi`, `omp`, and `opencode` land in M5.

/// Supported top-level coding agent harnesses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HarnessKind {
    Claude,
    Codex,
    Agy,
    Pi,
    Omp,
    OpenCode,
}

impl HarnessKind {
    /// Canonical lowercase identifier used in CLI, hooks, and SQLite rows.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Agy => "agy",
            Self::Pi => "pi",
            Self::Omp => "omp",
            Self::OpenCode => "opencode",
        }
    }
}
