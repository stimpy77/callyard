//! `tmux` optional terminal host adapter (`M3-01`).
//!
//! NEVER uses `tmux send-keys` for peer mail!

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::{
    CommandRunner, DEFAULT_HOST_CMD_TIMEOUT, FocusOutcome, HostError, HostLifecycleEvent,
    HostSurfaceLocation, NotifyNormalOutcome, OsCommandRunner, OsWindowMeta, SurfaceValidity,
    TerminalHost, TerminalHostKind, find_on_path,
};

/// Optional host adapter for `tmux`.
pub struct TmuxHost {
    runner: Arc<dyn CommandRunner>,
    bin_override: Option<PathBuf>,
}

impl Default for TmuxHost {
    fn default() -> Self {
        Self::new()
    }
}

impl TmuxHost {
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
        if let Ok(p) = std::env::var("CALLYARD_TMUX_BIN")
            && !p.trim().is_empty()
        {
            return PathBuf::from(p);
        }
        if let Some(p) = find_on_path("tmux") {
            return p;
        }
        for candidate in [
            "/opt/homebrew/bin/tmux",
            "/usr/local/bin/tmux",
            "/usr/bin/tmux",
        ] {
            let p = PathBuf::from(candidate);
            if p.is_file() {
                return p;
            }
        }
        PathBuf::from("tmux")
    }

    fn parse_tmux_env(raw: &str) -> Option<(String, Option<u32>)> {
        let mut parts = raw.split(',');
        let sock = parts.next()?.trim();
        if sock.is_empty() {
            return None;
        }
        let pid = parts.next().and_then(|s| s.trim().parse::<u32>().ok());
        Some((sock.to_string(), pid))
    }

    fn stderr_indicates_server_gone(stderr: &str) -> bool {
        let lower = stderr.to_ascii_lowercase();
        lower.contains("no server running")
            || lower.contains("error connecting")
            || lower.contains("no such file")
            || lower.contains("connection refused")
    }

    fn base_args(socket_path: Option<&str>) -> Vec<String> {
        let mut args = Vec::new();
        if let Some(sock) = socket_path
            && !sock.trim().is_empty()
        {
            args.push("-S".to_string());
            args.push(sock.to_string());
        }
        args
    }
}

impl TerminalHost for TmuxHost {
    fn kind(&self) -> TerminalHostKind {
        TerminalHostKind::Tmux
    }

    fn locate_from_env(
        &self,
        env: &HashMap<String, String>,
        _root_pid: u32,
        tty: Option<&str>,
        cwd: Option<&str>,
        resume_cmd: Option<&str>,
    ) -> Result<Option<HostSurfaceLocation>, HostError> {
        let Some(tmux_raw) = env.get("TMUX").filter(|s| !s.trim().is_empty()) else {
            return Ok(None);
        };
        let Some((sock_path, server_pid)) = Self::parse_tmux_env(tmux_raw) else {
            return Ok(None);
        };
        if !self.runner.validate_socket_owner(Path::new(&sock_path)) {
            return Err(HostError::InvalidSurface(format!(
                "tmux socket `{sock_path}` is missing, symlinked, or not owned by current user"
            )));
        }
        let Some(pane_id) = env
            .get("TMUX_PANE")
            .filter(|s| !s.trim().is_empty())
            .cloned()
        else {
            return Ok(None);
        };

        let bin = self.resolve_bin();
        let mut args = Self::base_args(Some(&sock_path));
        args.extend([
            "display-message".to_string(),
            "-p".to_string(),
            "-t".to_string(),
            pane_id.clone(),
            "#{session_id}\t#{window_id}\t#{pane_id}\t#{pane_tty}\t#{window_name}".to_string(),
        ]);

        let (workspace_id, tab_id, resolved_tty, title) =
            match self.runner.run(&bin, &args, &[], DEFAULT_HOST_CMD_TIMEOUT) {
                Ok(out) if out.exit_code == 0 => {
                    let fields: Vec<&str> = out.stdout.trim().split('\t').collect();
                    let ws = fields
                        .first()
                        .filter(|s| !s.is_empty())
                        .map(|s| (*s).to_string());
                    let win = fields
                        .get(1)
                        .filter(|s| !s.is_empty())
                        .map(|s| (*s).to_string());
                    let ptty = fields
                        .get(3)
                        .filter(|s| !s.is_empty())
                        .map(|s| (*s).to_string());
                    let wname = fields
                        .get(4)
                        .filter(|s| !s.is_empty())
                        .map(|s| (*s).to_string());
                    (
                        ws,
                        win,
                        ptty.or_else(|| tty.map(ToString::to_string)),
                        wname,
                    )
                }
                _ => (None, None, tty.map(ToString::to_string), None),
            };

        let host_instance = match server_pid {
            Some(pid) => format!("{sock_path}:{pid}"),
            None => sock_path.clone(),
        };

        Ok(Some(HostSurfaceLocation {
            host_kind: TerminalHostKind::Tmux,
            host_instance,
            surface_id: pane_id.clone(),
            socket_path: Some(sock_path),
            workspace_id,
            pane_id: Some(pane_id),
            tab_id: tab_id.clone(),
            tty: resolved_tty,
            cwd: cwd.map(ToString::to_string),
            resume_cmd: resume_cmd.map(ToString::to_string),
            os_window: OsWindowMeta {
                window_id: tab_id,
                bundle_id: None,
                app_pid: server_pid,
                title,
            },
        }))
    }

    fn validate(&self, surface: &HostSurfaceLocation) -> Result<SurfaceValidity, HostError> {
        if let Some(pid) = surface.os_window.app_pid
            && !self.runner.is_pid_alive(pid)
        {
            return Ok(SurfaceValidity::HostUnavailable {
                reason: format!("tmux server pid {pid} is no longer running"),
            });
        }

        let bin = self.resolve_bin();
        let mut args = Self::base_args(surface.socket_path.as_deref());
        args.extend([
            "list-panes".to_string(),
            "-a".to_string(),
            "-F".to_string(),
            "#{pane_id}\t#{pane_dead}\t#{session_id}\t#{window_id}".to_string(),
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
                    "tmux server unavailable (rc={}): {}",
                    out.exit_code,
                    out.stderr.trim()
                ),
            });
        }
        for line in out.stdout.lines() {
            let cols: Vec<&str> = line.split('\t').collect();
            if cols.first().copied() == Some(surface.surface_id.as_str()) {
                let dead = cols.get(1).copied() == Some("1");
                if dead {
                    return Ok(SurfaceValidity::Stale {
                        reason: format!("tmux pane `{}` is dead", surface.surface_id),
                    });
                }
                let mut refreshed = surface.clone();
                if let Some(ws) = cols.get(2).filter(|s| !s.is_empty()) {
                    refreshed.workspace_id = Some((*ws).to_string());
                }
                if let Some(win) = cols.get(3).filter(|s| !s.is_empty()) {
                    refreshed.tab_id = Some((*win).to_string());
                    refreshed.os_window.window_id = Some((*win).to_string());
                }
                return Ok(SurfaceValidity::Live(Box::new(refreshed)));
            }
        }
        Ok(SurfaceValidity::Stale {
            reason: format!("tmux pane `{}` not found", surface.surface_id),
        })
    }

    fn focus(&self, surface: &HostSurfaceLocation) -> Result<FocusOutcome, HostError> {
        let live = match self.validate(surface)? {
            SurfaceValidity::Live(loc) => loc,
            SurfaceValidity::Stale { reason } | SurfaceValidity::HostUnavailable { reason } => {
                return Ok(FocusOutcome::StaleSurface {
                    reason,
                    resume_cmd: surface.resume_cmd.clone(),
                });
            }
        };
        self.focus_validated(&live)
    }

    #[allow(clippy::too_many_lines)]
    fn focus_validated(&self, live: &HostSurfaceLocation) -> Result<FocusOutcome, HostError> {
        let bin = self.resolve_bin();
        // Always select target window and pane inside the tmux server first.
        if let Some(ref win) = live.tab_id {
            let mut w_args = Self::base_args(live.socket_path.as_deref());
            w_args.extend(["select-window".to_string(), "-t".to_string(), win.clone()]);
            let out = self
                .runner
                .run(&bin, &w_args, &[], DEFAULT_HOST_CMD_TIMEOUT)?;
            if out.exit_code != 0 {
                return Ok(FocusOutcome::StaleSurface {
                    reason: format!("tmux select-window failed: {}", out.stderr.trim()),
                    resume_cmd: live.resume_cmd.clone(),
                });
            }
        }
        let mut p_args = Self::base_args(live.socket_path.as_deref());
        p_args.extend([
            "select-pane".to_string(),
            "-t".to_string(),
            live.surface_id.clone(),
        ]);
        let out = self
            .runner
            .run(&bin, &p_args, &[], DEFAULT_HOST_CMD_TIMEOUT)?;
        if out.exit_code != 0 {
            return Ok(FocusOutcome::StaleSurface {
                reason: format!("tmux select-pane failed: {}", out.stderr.trim()),
                resume_cmd: live.resume_cmd.clone(),
            });
        }

        // Inspect attached interactive clients cleanly (`I10`): never discard `switch-client`
        // failure or falsely claim `Focused` when 0 clients are attached!
        let mut lc_args = Self::base_args(live.socket_path.as_deref());
        lc_args.extend([
            "list-clients".to_string(),
            "-F".to_string(),
            "#{client_name}\t#{client_activity}".to_string(),
        ]);
        let clients: Vec<(String, i64)> =
            match self
                .runner
                .run(&bin, &lc_args, &[], DEFAULT_HOST_CMD_TIMEOUT)
            {
                Ok(o) if o.exit_code == 0 => o
                    .stdout
                    .lines()
                    .filter_map(|line| {
                        let mut parts = line.split('\t');
                        let name = parts.next()?.trim();
                        if name.is_empty() {
                            return None;
                        }
                        let activity = parts
                            .next()
                            .and_then(|s| s.trim().parse::<i64>().ok())
                            .unwrap_or(0);
                        Some((name.to_string(), activity))
                    })
                    .collect(),
                _ => Vec::new(),
            };

        if clients.is_empty() {
            return Ok(FocusOutcome::SelectedWindowNotRaised {
                detail: format!(
                    "selected tmux pane `{}` in detached server (no interactive tmux client attached)",
                    live.surface_id
                ),
            });
        }

        if let Some(ref ws) = live.workspace_id {
            // Switch the single attached client, or the most recently active client when multiple exist.
            let target_client = clients
                .iter()
                .max_by_key(|(_, act)| *act)
                .map(|(name, _)| name.as_str());
            let mut sw_args = Self::base_args(live.socket_path.as_deref());
            sw_args.push("switch-client".to_string());
            if let Some(cname) = target_client {
                sw_args.push("-c".to_string());
                sw_args.push(cname.to_string());
            }
            sw_args.push("-t".to_string());
            sw_args.push(ws.clone());
            match self
                .runner
                .run(&bin, &sw_args, &[], DEFAULT_HOST_CMD_TIMEOUT)
            {
                Ok(sw_out) if sw_out.exit_code == 0 => {
                    if clients.len() > 1 {
                        return Ok(FocusOutcome::SelectedWindowNotRaised {
                            detail: format!(
                                "switched most recent tmux client to `{ws}` ({} clients attached); terminal window may still need manual raise",
                                clients.len()
                            ),
                        });
                    }
                }
                Ok(sw_out) => {
                    return Ok(FocusOutcome::SelectedWindowNotRaised {
                        detail: format!(
                            "selected tmux pane `{}`, but switch-client failed: {}",
                            live.surface_id,
                            sw_out.stderr.trim()
                        ),
                    });
                }
                Err(err) => {
                    return Ok(FocusOutcome::SelectedWindowNotRaised {
                        detail: format!(
                            "selected tmux pane `{}`, but switch-client errored: {err}",
                            live.surface_id
                        ),
                    });
                }
            }
        }

        Ok(FocusOutcome::SelectedWindowNotRaised {
            detail: format!(
                "switched tmux client to pane `{}` (tmux cannot raise the enclosing OS terminal window)",
                live.surface_id
            ),
        })
    }

    fn notify_normal(
        &self,
        _surface: &HostSurfaceLocation,
        _title: &str,
        _body: &str,
    ) -> Result<NotifyNormalOutcome, HostError> {
        Ok(NotifyNormalOutcome::FallbackRequired {
            reason: "tmux has no native OS desktop notification; fall back to CallyardNotifier"
                .to_string(),
        })
    }

    fn probe_lifecycle(
        &self,
        host_instance: &str,
        surfaces: &[HostSurfaceLocation],
    ) -> Result<Vec<HostLifecycleEvent>, HostError> {
        let sock = surfaces
            .iter()
            .find_map(|s| s.socket_path.as_deref())
            .or_else(|| host_instance.rsplit_once(':').map(|(s, _)| s));
        let recorded_pid = surfaces
            .iter()
            .find_map(|s| s.os_window.app_pid)
            .or_else(|| {
                host_instance
                    .rsplit_once(':')
                    .and_then(|(_, p)| p.parse::<u32>().ok())
            });

        if let Some(pid) = recorded_pid
            && !self.runner.is_pid_alive(pid)
        {
            return Ok(vec![HostLifecycleEvent::HostQuit {
                host_kind: TerminalHostKind::Tmux,
                host_instance: host_instance.to_string(),
                reason: format!("tmux server pid {pid} exited"),
            }]);
        }

        let bin = self.resolve_bin();
        let mut args = Self::base_args(sock);
        args.extend([
            "list-panes".to_string(),
            "-a".to_string(),
            "-F".to_string(),
            "#{pane_id}\t#{pane_dead}".to_string(),
        ]);
        let out = match self.runner.run(&bin, &args, &[], DEFAULT_HOST_CMD_TIMEOUT) {
            Ok(o) if o.exit_code == 0 => o,
            Ok(o) => {
                // Re-check recorded server PID: if still alive, non-zero exit is transient and
                // MUST NOT falsely classify as `HostQuit` (`H3`).
                if let Some(pid) = recorded_pid
                    && self.runner.is_pid_alive(pid)
                {
                    return Ok(vec![HostLifecycleEvent::HostAlive {
                        host_kind: TerminalHostKind::Tmux,
                        host_instance: host_instance.to_string(),
                        host_pid: Some(pid),
                    }]);
                }
                if Self::stderr_indicates_server_gone(&o.stderr) {
                    return Ok(vec![HostLifecycleEvent::HostQuit {
                        host_kind: TerminalHostKind::Tmux,
                        host_instance: host_instance.to_string(),
                        reason: format!(
                            "tmux server gone (rc={}): {}",
                            o.exit_code,
                            o.stderr.trim()
                        ),
                    }]);
                }
                return Ok(Vec::new());
            }
            Err(_) => {
                // Spawn errors and 3s timeouts are UNKNOWN — NEVER classify as `HostQuit` (`H3`)!
                if let Some(pid) = recorded_pid
                    && self.runner.is_pid_alive(pid)
                {
                    return Ok(vec![HostLifecycleEvent::HostAlive {
                        host_kind: TerminalHostKind::Tmux,
                        host_instance: host_instance.to_string(),
                        host_pid: Some(pid),
                    }]);
                }
                return Ok(Vec::new());
            }
        };

        let mut events = vec![HostLifecycleEvent::HostAlive {
            host_kind: TerminalHostKind::Tmux,
            host_instance: host_instance.to_string(),
            host_pid: recorded_pid,
        }];
        let mut live_panes = std::collections::HashSet::new();
        for line in out.stdout.lines() {
            let mut cols = line.split('\t');
            if let Some(pid) = cols.next()
                && cols.next() != Some("1")
            {
                live_panes.insert(pid.to_string());
            }
        }
        for surf in surfaces {
            if !live_panes.contains(&surf.surface_id) {
                events.push(HostLifecycleEvent::SurfaceClosed {
                    host_kind: TerminalHostKind::Tmux,
                    host_instance: host_instance.to_string(),
                    surface_id: surf.surface_id.clone(),
                    reason: "tmux pane closed or dead".to_string(),
                });
            }
        }
        Ok(events)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CmdOutput, CommandRunner, OsWindowMeta};
    use std::sync::Mutex;
    use std::time::Duration;

    struct RecordingRunner {
        calls: Mutex<Vec<Vec<String>>>,
    }

    impl CommandRunner for RecordingRunner {
        fn run(
            &self,
            _program: &Path,
            args: &[String],
            _env_overrides: &[(&str, &str)],
            _timeout: Duration,
        ) -> Result<CmdOutput, HostError> {
            self.calls.lock().unwrap().push(args.to_vec());
            let stdout = if args.iter().any(|a| a == "list-clients") {
                "/dev/ttys001\t1000\n".to_string()
            } else {
                String::new()
            };
            Ok(CmdOutput {
                exit_code: 0,
                stdout,
                stderr: String::new(),
            })
        }
    }

    #[test]
    fn tmux_focus_validated_skips_redundant_validate_commands() {
        let runner = Arc::new(RecordingRunner {
            calls: Mutex::new(Vec::new()),
        });
        let host = TmuxHost::with_runner(Arc::clone(&runner) as Arc<dyn CommandRunner>);
        let live = HostSurfaceLocation {
            host_kind: TerminalHostKind::Tmux,
            host_instance: "/tmp/tmux.sock:42".to_string(),
            surface_id: "%7".to_string(),
            socket_path: Some("/tmp/tmux.sock".to_string()),
            workspace_id: Some("$1".to_string()),
            tab_id: Some("@2".to_string()),
            pane_id: Some("%7".to_string()),
            tty: None,
            cwd: None,
            os_window: OsWindowMeta::default(),
            resume_cmd: None,
        };
        let out = host.focus_validated(&live).expect("focus_validated");
        assert!(
            matches!(out, FocusOutcome::SelectedWindowNotRaised { .. }),
            "expected SelectedWindowNotRaised, got {out:?}"
        );
        let calls = runner.calls.lock().unwrap();
        assert!(
            calls.iter().all(|c| !c.iter().any(|a| a == "list-panes")),
            "M9: tmux focus_validated must NOT re-run validate (list-panes); calls={calls:?}"
        );
    }
}
