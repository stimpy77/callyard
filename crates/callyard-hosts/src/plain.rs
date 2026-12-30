//! Zero-capability `plain` terminal host adapter (`M3-01`).
//!
//! Ensures Callyard core works identically in plain terminals outside `cmux 2`, `rex`, and `tmux`.
//! Focus requests return structured location + resume hints cleanly without failing unexpectedly.

use std::collections::HashMap;
use std::sync::Arc;

use crate::{
    CommandRunner, FocusOutcome, HostError, HostLifecycleEvent, HostSurfaceLocation,
    NotifyNormalOutcome, OsCommandRunner, OsWindowMeta, SurfaceValidity, TerminalHost,
    TerminalHostKind,
};

/// Zero-capability fallback adapter for plain terminals (`Terminal.app`, Ghostty, iTerm2, PTYs).
pub struct PlainHost {
    runner: Arc<dyn CommandRunner>,
}

impl Default for PlainHost {
    fn default() -> Self {
        Self::new()
    }
}

impl PlainHost {
    pub fn new() -> Self {
        Self {
            runner: Arc::new(OsCommandRunner),
        }
    }

    pub fn with_runner(runner: Arc<dyn CommandRunner>) -> Self {
        Self { runner }
    }
}

pub(crate) fn fallback_location(
    root_pid: u32,
    tty: Option<&str>,
    cwd: Option<&str>,
    resume_cmd: Option<&str>,
) -> HostSurfaceLocation {
    let surface_id = tty
        .filter(|s| !s.trim().is_empty())
        .map_or_else(|| format!("pid:{root_pid}"), ToString::to_string);
    HostSurfaceLocation {
        host_kind: TerminalHostKind::Plain,
        host_instance: "plain".to_string(),
        surface_id,
        socket_path: None,
        workspace_id: None,
        pane_id: None,
        tab_id: None,
        tty: tty.map(ToString::to_string),
        cwd: cwd.map(ToString::to_string),
        resume_cmd: resume_cmd.map(ToString::to_string),
        os_window: OsWindowMeta {
            window_id: None,
            bundle_id: None,
            app_pid: (root_pid > 0).then_some(root_pid),
            title: None,
            tmux_client_pid: None,
        },
    }
}

impl TerminalHost for PlainHost {
    fn kind(&self) -> TerminalHostKind {
        TerminalHostKind::Plain
    }

    fn locate_from_env(
        &self,
        env: &HashMap<String, String>,
        root_pid: u32,
        tty: Option<&str>,
        cwd: Option<&str>,
        resume_cmd: Option<&str>,
    ) -> Result<Option<HostSurfaceLocation>, HostError> {
        let mut loc = fallback_location(root_pid, tty, cwd, resume_cmd);
        if let Some(tp) = env.get("TERM_PROGRAM").filter(|s| !s.trim().is_empty()) {
            loc.os_window.title = Some(tp.clone());
            loc.os_window.bundle_id = match tp.as_str() {
                "Apple_Terminal" => Some("com.apple.Terminal".to_string()),
                "iTerm.app" => Some("com.googlecode.iterm2".to_string()),
                "ghostty" => Some("com.mitchellh.ghostty".to_string()),
                "WezTerm" => Some("com.github.wez.wezterm".to_string()),
                _ => None,
            };
        }
        Ok(Some(loc))
    }

    fn validate(&self, surface: &HostSurfaceLocation) -> Result<SurfaceValidity, HostError> {
        if let Some(pid) = surface.os_window.app_pid {
            if self.runner.is_pid_alive(pid) {
                Ok(SurfaceValidity::Live(Box::new(surface.clone())))
            } else {
                Ok(SurfaceValidity::Stale {
                    reason: format!("plain terminal process pid {pid} has exited"),
                })
            }
        } else {
            Ok(SurfaceValidity::Live(Box::new(surface.clone())))
        }
    }

    fn focus(&self, surface: &HostSurfaceLocation) -> Result<FocusOutcome, HostError> {
        let mut parts = vec![format!("plain terminal ({})", surface.surface_id)];
        if let Some(ref cwd) = surface.cwd {
            parts.push(format!("cwd={cwd}"));
        }
        if let Some(ref term_prog) = surface.os_window.title {
            parts.push(format!("app={term_prog}"));
        }
        Ok(FocusOutcome::UnsupportedWithHint {
            location_summary: parts.join(", "),
            resume_cmd: surface.resume_cmd.clone(),
        })
    }

    fn notify_normal(
        &self,
        _surface: &HostSurfaceLocation,
        _title: &str,
        _body: &str,
    ) -> Result<NotifyNormalOutcome, HostError> {
        Ok(NotifyNormalOutcome::FallbackRequired {
            reason: "plain terminal has no native host notification; fall back to CallyardNotifier"
                .to_string(),
        })
    }

    fn probe_lifecycle(
        &self,
        host_instance: &str,
        surfaces: &[HostSurfaceLocation],
    ) -> Result<Vec<HostLifecycleEvent>, HostError> {
        let mut events = vec![HostLifecycleEvent::HostAlive {
            host_kind: TerminalHostKind::Plain,
            host_instance: host_instance.to_string(),
            host_pid: None,
        }];
        for surf in surfaces {
            if let Some(pid) = surf.os_window.app_pid
                && !self.runner.is_pid_alive(pid)
            {
                events.push(HostLifecycleEvent::SurfaceClosed {
                    host_kind: TerminalHostKind::Plain,
                    host_instance: host_instance.to_string(),
                    surface_id: surf.surface_id.clone(),
                    reason: format!("plain terminal process pid {pid} exited"),
                });
            }
        }
        Ok(events)
    }
}
