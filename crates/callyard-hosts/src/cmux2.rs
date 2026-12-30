//! `cmux 2` (`cmux-next`, `com.cmuxterm.app`) optional terminal host adapter (`M3-01`).
//!
//! `cmux classic` is explicitly excluded per `ADR-0001`.
//! NEVER uses `cmux terminal send` for peer mail!

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::Value;

use crate::{
    CommandRunner, DEFAULT_HOST_CMD_TIMEOUT, FocusOutcome, HostError, HostLifecycleEvent,
    HostSurfaceLocation, NotifyNormalOutcome, OsCommandRunner, OsWindowMeta, SurfaceValidity,
    TerminalHost, TerminalHostKind, find_on_path,
};

const DEFAULT_CMUX_CLI_PATH: &str = "/Applications/cmux.app/Contents/Resources/bin/cmux";
const CMUX_BUNDLE_ID: &str = "com.cmuxterm.app";

/// Optional host adapter for `cmux 2` (`cmux 2.0.0`).
pub struct Cmux2Host {
    runner: Arc<dyn CommandRunner>,
    bin_override: Option<PathBuf>,
}

impl Default for Cmux2Host {
    fn default() -> Self {
        Self::new()
    }
}

impl Cmux2Host {
    pub fn new() -> Self {
        Self {
            runner: Arc::new(OsCommandRunner),
            bin_override: None,
        }
    }

    pub fn with_runner(runner: Arc<dyn CommandRunner>) -> Self {
        Self {
            runner,
            bin_override: None,
        }
    }

    fn resolve_bin(&self) -> PathBuf {
        if let Some(ref p) = self.bin_override {
            return p.clone();
        }
        if let Ok(p) = std::env::var("CALLYARD_CMUX_BIN")
            && !p.trim().is_empty()
        {
            return PathBuf::from(p);
        }
        // NEVER read executable paths (`CMUX_BUNDLED_CLI_PATH` / `CMUX_TUI_CLI`) from
        // untrusted session metadata (`M1`). Search only fixed system/user app bundles and PATH.
        let bundled = PathBuf::from(DEFAULT_CMUX_CLI_PATH);
        if bundled.is_file() {
            return bundled;
        }
        if let Ok(home) = std::env::var("HOME") {
            let user_bundled =
                PathBuf::from(home).join("Applications/cmux.app/Contents/Resources/bin/cmux");
            if user_bundled.is_file() {
                return user_bundled;
            }
        }
        find_on_path("cmux").unwrap_or(bundled)
    }

    fn stderr_indicates_host_gone(stderr: &str) -> bool {
        let lower = stderr.to_ascii_lowercase();
        lower.contains("nothing is listening")
            || lower.contains("not running")
            || lower.contains("connection refused")
            || lower.contains("no such file")
            || lower.contains("unreachable")
    }

    fn base_args(socket_path: Option<&str>) -> Vec<String> {
        let mut args = Vec::new();
        if let Some(sock) = socket_path
            && !sock.trim().is_empty()
        {
            args.push("--app-socket".to_string());
            args.push(sock.to_string());
        }
        args
    }
}

impl TerminalHost for Cmux2Host {
    fn kind(&self) -> TerminalHostKind {
        TerminalHostKind::Cmux2
    }

    #[allow(clippy::too_many_lines)]
    fn locate_from_env(
        &self,
        env: &HashMap<String, String>,
        _root_pid: u32,
        tty: Option<&str>,
        cwd: Option<&str>,
        resume_cmd: Option<&str>,
    ) -> Result<Option<HostSurfaceLocation>, HostError> {
        let env_term = env
            .get("CMUX_TUI_TERMINAL_ID")
            .filter(|s| !s.trim().is_empty())
            .cloned();
        let env_surface = env
            .get("CMUX_SURFACE_ID")
            .filter(|s| !s.trim().is_empty())
            .cloned();
        let env_sock = env
            .get("CMUX_SOCKET_PATH")
            .filter(|s| !s.trim().is_empty())
            .cloned();
        let env_session = env
            .get("CMUX_TUI_SESSION_ID")
            .filter(|s| !s.trim().is_empty())
            .cloned();

        if env_term.is_none() && env_surface.is_none() && env_sock.is_none() {
            return Ok(None);
        }
        if let Some(ref sock) = env_sock
            && !self.runner.validate_socket_owner(Path::new(sock))
        {
            return Err(HostError::InvalidSurface(format!(
                "cmux2 socket `{sock}` is missing, symlinked, or not owned by current user"
            )));
        }

        let bin = self.resolve_bin();
        let mut id_args = Self::base_args(env_sock.as_deref());
        id_args.extend(["identify".to_string(), "--json".to_string()]);
        let mut env_overrides: Vec<(&str, &str)> = Vec::new();
        for key in [
            "CMUX_TUI_TERMINAL_ID",
            "CMUX_SURFACE_ID",
            "CMUX_TUI_SESSION_ID",
            "CMUX_WORKSPACE_ID",
            "CMUX_SOCKET_PATH",
        ] {
            if let Some(val) = env.get(key).filter(|s| !s.trim().is_empty()) {
                env_overrides.push((key, val.as_str()));
            }
        }
        let identified: Option<Value> = self
            .runner
            .run(&bin, &id_args, &env_overrides, DEFAULT_HOST_CMD_TIMEOUT)
            .ok()
            .filter(|o| o.exit_code == 0)
            .and_then(|o| serde_json::from_str::<Value>(&o.stdout).ok());

        let caller = identified.as_ref().and_then(|v| v.get("caller"));
        let surface_id = caller
            .and_then(|c| c.get("terminal_id"))
            .and_then(Value::as_str)
            .map(ToString::to_string)
            .or(env_term)
            .or(env_surface)
            .ok_or_else(|| {
                HostError::InvalidSurface("cmux2 env present without terminal/surface id".into())
            })?;
        let workspace_id = caller
            .and_then(|c| c.get("workspace"))
            .and_then(Value::as_str)
            .map(ToString::to_string)
            .or_else(|| {
                env.get("CMUX_WORKSPACE_ID")
                    .filter(|s| !s.trim().is_empty())
                    .cloned()
            });
        let pane_id = caller
            .and_then(|c| c.get("pane"))
            .and_then(Value::as_str)
            .map(ToString::to_string);
        let tab_id = caller
            .and_then(|c| c.get("tab"))
            .and_then(Value::as_str)
            .map(ToString::to_string);
        let socket_path = identified
            .as_ref()
            .and_then(|v| v.get("socket_path"))
            .and_then(Value::as_str)
            .map(ToString::to_string)
            .or(env_sock);
        let app_pid = identified
            .as_ref()
            .and_then(|v| v.get("pid"))
            .and_then(Value::as_u64)
            .and_then(|n| u32::try_from(n).ok());
        let bundle_id = identified
            .as_ref()
            .and_then(|v| v.get("bundle_id"))
            .and_then(Value::as_str)
            .map(ToString::to_string)
            .or_else(|| {
                env.get("CMUX_BUNDLE_ID")
                    .filter(|s| !s.trim().is_empty())
                    .cloned()
            })
            .or_else(|| Some(CMUX_BUNDLE_ID.to_string()));
        let host_instance = env_session
            .or_else(|| app_pid.map(|p| format!("cmux2-pid-{p}")))
            .unwrap_or_else(|| "cmux2-default".to_string());

        // Best-effort OS window ID lookup for companion sidebar docking (`M3-01`).
        let mut win_args = Self::base_args(socket_path.as_deref());
        win_args.extend([
            "window".to_string(),
            "list".to_string(),
            "--json".to_string(),
        ]);
        let window_id = self
            .runner
            .run(&bin, &win_args, &[], DEFAULT_HOST_CMD_TIMEOUT)
            .ok()
            .filter(|o| o.exit_code == 0)
            .and_then(|o| serde_json::from_str::<Value>(&o.stdout).ok())
            .and_then(|v| v.as_array().cloned())
            .and_then(|wins| {
                wins.into_iter()
                    .find(|w| {
                        workspace_id.as_deref().is_none_or(|ws| {
                            w.get("workspace").and_then(Value::as_str) == Some(ws)
                                || w.get("workspaces")
                                    .and_then(Value::as_array)
                                    .is_some_and(|arr| arr.iter().any(|x| x.as_str() == Some(ws)))
                        })
                    })
                    .and_then(|w| w.get("id").and_then(Value::as_str).map(ToString::to_string))
            });

        Ok(Some(HostSurfaceLocation {
            host_kind: TerminalHostKind::Cmux2,
            host_instance,
            surface_id,
            socket_path,
            workspace_id,
            pane_id,
            tab_id,
            tty: tty.map(ToString::to_string),
            cwd: cwd.map(ToString::to_string),
            resume_cmd: resume_cmd.map(ToString::to_string),
            os_window: OsWindowMeta {
                window_id,
                bundle_id,
                app_pid,
                title: None,
                tmux_client_pid: None,
            },
        }))
    }

    fn validate(&self, surface: &HostSurfaceLocation) -> Result<SurfaceValidity, HostError> {
        let bin = self.resolve_bin();
        let mut args = Self::base_args(surface.socket_path.as_deref());
        args.extend([
            "terminal".to_string(),
            "list".to_string(),
            "--json".to_string(),
        ]);
        let out = match self.runner.run(&bin, &args, &[], DEFAULT_HOST_CMD_TIMEOUT) {
            Ok(o) => o,
            Err(err) => {
                return Ok(SurfaceValidity::HostUnavailable {
                    reason: err.to_string(),
                });
            }
        };
        if out.exit_code != 0 {
            return Ok(SurfaceValidity::HostUnavailable {
                reason: format!(
                    "cmux terminal list exited {}: {}",
                    out.exit_code,
                    out.stderr.trim()
                ),
            });
        }
        let parsed: Value =
            serde_json::from_str(&out.stdout).map_err(|e| HostError::ParseError {
                program: bin.to_string_lossy().into_owned(),
                detail: e.to_string(),
            })?;
        let Some(arr) = parsed.as_array() else {
            return Err(HostError::ParseError {
                program: bin.to_string_lossy().into_owned(),
                detail: "expected JSON array from `cmux terminal list --json`".to_string(),
            });
        };
        if let Some(term) = arr
            .iter()
            .find(|t| t.get("id").and_then(Value::as_str) == Some(surface.surface_id.as_str()))
        {
            let running = term
                .get("running")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let lifecycle = term
                .get("lifecycle")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            if running && lifecycle == "running" {
                let mut refreshed = surface.clone();
                if let Some(tid) = term.get("tab_id").and_then(Value::as_str) {
                    refreshed.tab_id = Some(tid.to_string());
                }
                if let Some(title) = term.get("title").and_then(Value::as_str)
                    && !title.is_empty()
                {
                    refreshed.os_window.title = Some(title.to_string());
                }
                return Ok(SurfaceValidity::Live(Box::new(refreshed)));
            }
            return Ok(SurfaceValidity::Stale {
                reason: format!(
                    "cmux2 terminal `{}` is no longer running (lifecycle={lifecycle})",
                    surface.surface_id
                ),
            });
        }
        Ok(SurfaceValidity::Stale {
            reason: format!("cmux2 terminal `{}` not found", surface.surface_id),
        })
    }

    fn focus(&self, surface: &HostSurfaceLocation) -> Result<FocusOutcome, HostError> {
        let live = match self.validate(surface)? {
            SurfaceValidity::Live(loc) => *loc,
            SurfaceValidity::Stale { reason } | SurfaceValidity::HostUnavailable { reason } => {
                return Ok(FocusOutcome::StaleSurface {
                    reason,
                    resume_cmd: surface.resume_cmd.clone(),
                });
            }
        };
        self.focus_validated(&live)
    }

    fn focus_validated(&self, live: &HostSurfaceLocation) -> Result<FocusOutcome, HostError> {
        let bin = self.resolve_bin();
        let mut args = Self::base_args(live.socket_path.as_deref());
        if let Some(ref tab) = live.tab_id {
            args.extend(["tab".to_string(), tab.clone(), "focus".to_string()]);
        } else if let Some(ref pane) = live.pane_id {
            args.extend(["pane".to_string(), pane.clone(), "focus".to_string()]);
        } else if let Some(ref ws) = live.workspace_id {
            args.extend(["workspace".to_string(), ws.clone(), "focus".to_string()]);
        } else {
            return Ok(FocusOutcome::UnsupportedWithHint {
                location_summary: format!("cmux2 surface {}", live.surface_id),
                resume_cmd: live.resume_cmd.clone(),
            });
        }

        let out = self
            .runner
            .run(&bin, &args, &[], DEFAULT_HOST_CMD_TIMEOUT)?;
        if out.exit_code != 0 {
            return Ok(FocusOutcome::StaleSurface {
                reason: format!("cmux focus failed: {}", out.stderr.trim()),
                resume_cmd: live.resume_cmd.clone(),
            });
        }
        Ok(FocusOutcome::Focused)
    }

    fn notify_normal(
        &self,
        surface: &HostSurfaceLocation,
        title: &str,
        body: &str,
    ) -> Result<NotifyNormalOutcome, HostError> {
        let bin = self.resolve_bin();
        let mut args = Self::base_args(surface.socket_path.as_deref());
        args.extend([
            "notify".to_string(),
            "--title".to_string(),
            title.to_string(),
            "--body".to_string(),
            body.to_string(),
        ]);
        if !surface.surface_id.is_empty() {
            args.extend(["--surface".to_string(), surface.surface_id.clone()]);
        } else if let Some(ref ws) = surface.workspace_id {
            args.extend(["--workspace".to_string(), ws.clone()]);
        }
        match self.runner.run(&bin, &args, &[], DEFAULT_HOST_CMD_TIMEOUT) {
            Ok(out) if out.exit_code == 0 => Ok(NotifyNormalOutcome::Delivered),
            Ok(out) => Ok(NotifyNormalOutcome::FallbackRequired {
                reason: format!(
                    "cmux notify exited {}: {}",
                    out.exit_code,
                    out.stderr.trim()
                ),
            }),
            Err(err) => Ok(NotifyNormalOutcome::FallbackRequired {
                reason: err.to_string(),
            }),
        }
    }

    #[allow(clippy::too_many_lines)]
    fn probe_lifecycle(
        &self,
        host_instance: &str,
        surfaces: &[HostSurfaceLocation],
    ) -> Result<Vec<HostLifecycleEvent>, HostError> {
        let recorded_pid = surfaces.iter().find_map(|s| s.os_window.app_pid);
        if let Some(pid) = recorded_pid
            && !self.runner.is_pid_alive(pid)
        {
            return Ok(vec![HostLifecycleEvent::HostQuit {
                host_kind: TerminalHostKind::Cmux2,
                host_instance: host_instance.to_string(),
                reason: format!("cmux2 app pid {pid} exited"),
            }]);
        }

        let bin = self.resolve_bin();
        let sock = surfaces.iter().find_map(|s| s.socket_path.as_deref());
        let mut id_args = Self::base_args(sock);
        id_args.extend([
            "app".to_string(),
            "identify".to_string(),
            "--json".to_string(),
        ]);
        let id_out = match self
            .runner
            .run(&bin, &id_args, &[], DEFAULT_HOST_CMD_TIMEOUT)
        {
            Ok(o) if o.exit_code == 0 => o,
            Ok(o) => {
                // If the recorded host app PID is still alive, a non-zero CLI exit is transient /
                // unknown and MUST NOT falsely classify as `HostQuit` (`H3`).
                if let Some(pid) = recorded_pid
                    && self.runner.is_pid_alive(pid)
                {
                    return Ok(vec![HostLifecycleEvent::HostAlive {
                        host_kind: TerminalHostKind::Cmux2,
                        host_instance: host_instance.to_string(),
                        host_pid: Some(pid),
                    }]);
                }
                if Self::stderr_indicates_host_gone(&o.stderr) {
                    return Ok(vec![HostLifecycleEvent::HostQuit {
                        host_kind: TerminalHostKind::Cmux2,
                        host_instance: host_instance.to_string(),
                        reason: format!(
                            "cmux app unavailable (rc={}): {}",
                            o.exit_code,
                            o.stderr.trim()
                        ),
                    }]);
                }
                return Ok(Vec::new());
            }
            Err(_) => {
                // Spawn errors and timeouts are UNKNOWN — NEVER classify as `HostQuit` (`H3`)!
                if let Some(pid) = recorded_pid
                    && self.runner.is_pid_alive(pid)
                {
                    return Ok(vec![HostLifecycleEvent::HostAlive {
                        host_kind: TerminalHostKind::Cmux2,
                        host_instance: host_instance.to_string(),
                        host_pid: Some(pid),
                    }]);
                }
                return Ok(Vec::new());
            }
        };

        let host_pid = serde_json::from_str::<Value>(&id_out.stdout)
            .ok()
            .and_then(|v| v.get("pid").and_then(Value::as_u64))
            .and_then(|n| u32::try_from(n).ok());

        if let (Some(old_pid), Some(new_pid)) = (recorded_pid, host_pid)
            && old_pid != new_pid
        {
            return Ok(vec![HostLifecycleEvent::HostQuit {
                host_kind: TerminalHostKind::Cmux2,
                host_instance: host_instance.to_string(),
                reason: format!("cmux2 app restarted (pid {old_pid} -> {new_pid})"),
            }]);
        }

        let mut events = vec![HostLifecycleEvent::HostAlive {
            host_kind: TerminalHostKind::Cmux2,
            host_instance: host_instance.to_string(),
            host_pid,
        }];

        let mut list_args = Self::base_args(sock);
        list_args.extend([
            "terminal".to_string(),
            "list".to_string(),
            "--json".to_string(),
        ]);
        if let Ok(list_out) = self
            .runner
            .run(&bin, &list_args, &[], DEFAULT_HOST_CMD_TIMEOUT)
            && list_out.exit_code == 0
            && let Ok(Value::Array(terms)) = serde_json::from_str::<Value>(&list_out.stdout)
        {
            for surf in surfaces {
                let is_running = terms.iter().any(|t| {
                    t.get("id").and_then(Value::as_str) == Some(surf.surface_id.as_str())
                        && t.get("running").and_then(Value::as_bool) == Some(true)
                        && t.get("lifecycle").and_then(Value::as_str) == Some("running")
                });
                if !is_running {
                    events.push(HostLifecycleEvent::SurfaceClosed {
                        host_kind: TerminalHostKind::Cmux2,
                        host_instance: host_instance.to_string(),
                        surface_id: surf.surface_id.clone(),
                        reason: "cmux2 terminal exited or missing".to_string(),
                    });
                }
            }
        }
        Ok(events)
    }
}
