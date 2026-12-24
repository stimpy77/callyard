//! Cross-platform window docking backend abstraction (`ADR-0012` §3).
//!
//! `M4.5a` ships [`FloatingNoopBackend`] (floating/pinned sidebar & spike sliver); `M4.5b`
//! plugs in macOS `AXUIElement` magnetic docking, edge sliver, lockstep split-divider, and
//! Vorssaint-plus layouts behind this exact trait; `M7a`/`M7c` add Linux/Windows backends.

/// Docking placement mode.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DockMode {
    #[default]
    Floating,
    DockedLeft,
    DockedRight,
}

/// Snapshot of current window docking status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DockStatus {
    pub mode: DockMode,
    pub attached_host_label: Option<String>,
    pub supports_magnetic_docking: bool,
}

impl Default for DockStatus {
    fn default() -> Self {
        Self {
            mode: DockMode::Floating,
            attached_host_label: None,
            supports_magnetic_docking: false,
        }
    }
}

/// Cross-platform window docking contract (`M4.5a` floating noop -> `M4.5b` macOS `AXUIElement`).
#[allow(dead_code)]
pub trait WindowDockingBackend: Send + Sync {
    fn status(&self) -> DockStatus;
    fn set_mode(&mut self, mode: DockMode) -> Result<DockStatus, String>;
    fn detach_and_restore(&mut self) -> Result<(), String>;
}

/// Phase A (`M4.5a`) cross-platform floating/pinned backend.
#[derive(Debug, Default)]
pub struct FloatingNoopBackend {
    mode: DockMode,
}

impl WindowDockingBackend for FloatingNoopBackend {
    fn status(&self) -> DockStatus {
        DockStatus {
            mode: self.mode,
            attached_host_label: None,
            supports_magnetic_docking: false,
        }
    }

    fn set_mode(&mut self, mode: DockMode) -> Result<DockStatus, String> {
        if mode != DockMode::Floating {
            return Err(
                "Magnetic host docking arrives in Milestone M4.5b; staying in Floating mode."
                    .to_string(),
            );
        }
        self.mode = mode;
        Ok(self.status())
    }

    fn detach_and_restore(&mut self) -> Result<(), String> {
        self.mode = DockMode::Floating;
        Ok(())
    }
}
