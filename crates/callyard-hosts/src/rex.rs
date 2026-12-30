//! `rex` (`rex 1.0.1`, API rev `31`, `com.superlogical.rex`) optional terminal host adapter (`M3-01`).
//!
//! - Always passes `--autostart=false` so probing a quit Rex server never spawns a new server.
//! - NEVER uses `rex send` / `rex send-key` for peer mail!
//! - Explicitly returns `NotifyNormalOutcome::FallbackRequired` because `rex 1.0.1` has no native
//!   desktop notification action.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::Value;

use crate::{
    CommandRunner, DEFAULT_HOST_CMD_TIMEOUT, FocusOutcome, HostError, HostLifecycleEvent,
    HostSurfaceLocation, NotifyNormalOutcome, OsCommandRunner, OsWindowMeta, SurfaceValidity,
    TerminalHost, TerminalHostKind, find_on_path,
};

const REX_BUNDLE_ID: &str = "com.superlogical.rex";

/// Optional host adapter for `rex` (`rex 1.0.1`, API rev `31`).
pub struct RexHost {
    runner: Arc<dyn CommandRunner>,
    bin_override: Option<PathBuf>,
}

impl Default for RexHost {
    fn default() -> Self {
        Self::new()
    }
}

impl RexHost {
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

    /// Resolves the `rex` binary (`CALLYARD_REX_BIN` -> `PATH` -> Rex Server.app bundle).
    pub fn resolve_bin(&self) -> PathBuf {
        if let Some(ref p) = self.bin_override {
            return p.clone();
        }
        if let Ok(p) = std::env::var("CALLYARD_REX_BIN")
            && !p.trim().is_empty()
        {
            return PathBuf::from(p);
        }
        if let Some(p) = find_on_path("rex") {
            return p;
        }
        if let Ok(home) = std::env::var("HOME") {
            let bundled = PathBuf::from(home).join(
                "Library/Application Support/com.superlogical.rex/RexServer/Versions/Current/Rex Server.app/Contents/MacOS/rex",
            );
            if bundled.is_file() {
                return bundled;
            }
        }
        PathBuf::from("rex")
    }

    fn stderr_indicates_server_gone(stderr: &str) -> bool {
        let lower = stderr.to_ascii_lowercase();
        lower.contains("no rex server is running")
            || lower.contains("not running")
            || lower.contains("connection refused")
            || lower.contains("no such file")
            || lower.contains("unreachable")
            || lower.contains("failed to connect")
            || lower.contains("cannot connect")
    }

    fn decode_unix_uri_path(ep: &str) -> Option<PathBuf> {
        if let Some(rest) = ep.strip_prefix("unix://") {
            let bytes = rest.as_bytes();
            let mut decoded = Vec::with_capacity(bytes.len());
            let mut i = 0;
            while i < bytes.len() {
                if bytes[i] == b'%'
                    && i + 2 < bytes.len()
                    && let (Some(hi), Some(lo)) = (
                        (bytes[i + 1] as char).to_digit(16),
                        (bytes[i + 2] as char).to_digit(16),
                    )
                {
                    #[allow(clippy::cast_possible_truncation)]
                    decoded.push(((hi << 4) | lo) as u8);
                    i += 3;
                    continue;
                }
                decoded.push(bytes[i]);
                i += 1;
            }
            return Some(PathBuf::from(
                String::from_utf8_lossy(&decoded).into_owned(),
            ));
        }
        if ep.starts_with('/') {
            return Some(PathBuf::from(ep));
        }
        None
    }

    fn validate_local_endpoint(ep: Option<&str>) -> Result<(), HostError> {
        if let Some(raw) = ep
            && !raw.trim().is_empty()
        {
            match Self::decode_unix_uri_path(raw) {
                Some(p) if p.is_absolute() => {}
                _ => {
                    return Err(HostError::InvalidSurface(format!(
                        "rejecting non-local rex server endpoint `{raw}`"
                    )));
                }
            }
        }
        Ok(())
    }

    fn base_args(server_endpoint: Option<&str>) -> Vec<String> {
        let mut args = vec!["--autostart=false".to_string()];
        if let Some(ep) = server_endpoint
            && !ep.trim().is_empty()
        {
            args.push("-S".to_string());
            args.push(ep.to_string());
        }
        args
    }

    fn find_connected_app_client(
        &self,
        bin: &Path,
        server_endpoint: Option<&str>,
    ) -> Option<(String, Option<u32>)> {
        let mut args = Self::base_args(server_endpoint);
        args.extend(["client".to_string(), "ls".to_string(), "--json".to_string()]);
        let out = self
            .runner
            .run(bin, &args, &[], DEFAULT_HOST_CMD_TIMEOUT)
            .ok()?;
        if out.exit_code != 0 {
            return None;
        }
        let val: Value = serde_json::from_str(&out.stdout).ok()?;
        let clients = val.get("clients")?.as_array()?;
        for c in clients {
            let state = c.get("connection_state").and_then(Value::as_str);
            let kind = c
                .get("info")
                .and_then(|i| i.get("kind"))
                .and_then(Value::as_str);
            if state == Some("connected") && kind == Some("app") {
                let cid = c.get("client_id").and_then(Value::as_str)?.to_string();
                let pid = c
                    .get("principal")
                    .and_then(|p| p.get("pid"))
                    .and_then(Value::as_u64)
                    .and_then(|n| u32::try_from(n).ok());
                return Some((cid, pid));
            }
        }
        None
    }
}

impl TerminalHost for RexHost {
    fn kind(&self) -> TerminalHostKind {
        TerminalHostKind::Rex
    }

    fn locate_from_env(
        &self,
        env: &HashMap<String, String>,
        _root_pid: u32,
        tty: Option<&str>,
        cwd: Option<&str>,
        resume_cmd: Option<&str>,
    ) -> Result<Option<HostSurfaceLocation>, HostError> {
        let Some(block_id) = env
            .get("REX_BLOCK")
            .filter(|s| !s.trim().is_empty())
            .cloned()
        else {
            return Ok(None);
        };

        let server_ep = env
            .get("REX_SERVER")
            .filter(|s| !s.trim().is_empty())
            .cloned();
        if let Some(ref ep) = server_ep {
            // Only accept local `unix://` or absolute Unix socket paths owned by the current user
            // (`M1`, `L1`); reject relative paths, host labels, or remote endpoints from untrusted hints.
            let Some(raw_path) = Self::decode_unix_uri_path(ep) else {
                return Err(HostError::InvalidSurface(format!(
                    "rex REX_SERVER `{ep}` must be a local unix:// or absolute socket path"
                )));
            };
            if !self.runner.validate_socket_owner(&raw_path) {
                return Err(HostError::InvalidSurface(format!(
                    "rex socket `{}` is missing, symlinked, or not owned by current user",
                    raw_path.display()
                )));
            }
        }
        let bin = self.resolve_bin();

        let mut who_args = Self::base_args(server_ep.as_deref());
        who_args.extend(["whoami".to_string(), "--json".to_string()]);
        let who_val: Option<Value> = self
            .runner
            .run(&bin, &who_args, &[], DEFAULT_HOST_CMD_TIMEOUT)
            .ok()
            .filter(|o| o.exit_code == 0)
            .and_then(|o| serde_json::from_str::<Value>(&o.stdout).ok());

        let host_instance = who_val
            .as_ref()
            .and_then(|v| v.get("instance_id"))
            .and_then(Value::as_str)
            .map_or_else(|| "rex-default".to_string(), ToString::to_string);
        let endpoint = server_ep.or_else(|| {
            who_val
                .as_ref()
                .and_then(|v| v.get("endpoint"))
                .and_then(Value::as_str)
                .map(ToString::to_string)
        });
        let server_pid = who_val
            .as_ref()
            .and_then(|v| v.get("pid"))
            .and_then(Value::as_u64)
            .and_then(|n| u32::try_from(n).ok());

        let mut blk_args = Self::base_args(endpoint.as_deref());
        blk_args.extend([
            "block".to_string(),
            "inspect".to_string(),
            block_id.clone(),
            "--json".to_string(),
        ]);
        let blk_val: Option<Value> = self
            .runner
            .run(&bin, &blk_args, &[], DEFAULT_HOST_CMD_TIMEOUT)
            .ok()
            .filter(|o| o.exit_code == 0)
            .and_then(|o| serde_json::from_str::<Value>(&o.stdout).ok());

        let blk_obj = blk_val.as_ref().and_then(|v| v.get("block").or(Some(v)));
        let session_id = blk_obj
            .and_then(|b| b.get("session_id"))
            .and_then(Value::as_str)
            .map(ToString::to_string);
        let window_id = blk_obj
            .and_then(|b| b.get("window_id"))
            .and_then(Value::as_str)
            .map(ToString::to_string);
        let title = blk_obj
            .and_then(|b| b.get("label"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        let app_pid = self
            .find_connected_app_client(&bin, endpoint.as_deref())
            .and_then(|(_, p)| p)
            .or(server_pid);

        Ok(Some(HostSurfaceLocation {
            host_kind: TerminalHostKind::Rex,
            host_instance,
            surface_id: block_id.clone(),
            socket_path: endpoint,
            workspace_id: session_id,
            pane_id: Some(block_id),
            tab_id: window_id.clone(),
            tty: tty.map(ToString::to_string),
            cwd: cwd.map(ToString::to_string),
            resume_cmd: resume_cmd.map(ToString::to_string),
            os_window: OsWindowMeta {
                window_id,
                bundle_id: Some(REX_BUNDLE_ID.to_string()),
                app_pid,
                title,
                tmux_client_pid: None,
            },
        }))
    }

    fn validate(&self, surface: &HostSurfaceLocation) -> Result<SurfaceValidity, HostError> {
        if let Err(err) = Self::validate_local_endpoint(surface.socket_path.as_deref()) {
            return Ok(SurfaceValidity::Stale {
                reason: err.to_string(),
            });
        }
        let bin = self.resolve_bin();
        let mut who_args = Self::base_args(surface.socket_path.as_deref());
        who_args.extend(["whoami".to_string(), "--json".to_string()]);
        let who_out = match self
            .runner
            .run(&bin, &who_args, &[], DEFAULT_HOST_CMD_TIMEOUT)
        {
            Ok(o) if o.exit_code == 0 => o,
            Ok(o) => {
                return Ok(SurfaceValidity::HostUnavailable {
                    reason: format!("rex whoami exited {}: {}", o.exit_code, o.stderr.trim()),
                });
            }
            Err(err) => {
                return Ok(SurfaceValidity::HostUnavailable {
                    reason: err.to_string(),
                });
            }
        };
        if let Ok(val) = serde_json::from_str::<Value>(&who_out.stdout)
            && let Some(inst) = val.get("instance_id").and_then(Value::as_str)
            && !surface.host_instance.is_empty()
            && surface.host_instance != "rex-default"
            && inst != surface.host_instance
        {
            return Ok(SurfaceValidity::Stale {
                reason: format!(
                    "rex server instance changed (`{}` -> `{inst}`)",
                    surface.host_instance
                ),
            });
        }

        let mut blk_args = Self::base_args(surface.socket_path.as_deref());
        blk_args.extend([
            "block".to_string(),
            "inspect".to_string(),
            surface.surface_id.clone(),
            "--json".to_string(),
        ]);
        let blk_out = match self
            .runner
            .run(&bin, &blk_args, &[], DEFAULT_HOST_CMD_TIMEOUT)
        {
            Ok(o) => o,
            Err(err) => {
                return Ok(SurfaceValidity::HostUnavailable {
                    reason: err.to_string(),
                });
            }
        };
        if blk_out.exit_code != 0 {
            return Ok(SurfaceValidity::Stale {
                reason: format!(
                    "rex block `{}` not found (rc={}): {}",
                    surface.surface_id,
                    blk_out.exit_code,
                    blk_out.stderr.trim()
                ),
            });
        }
        let mut refreshed = surface.clone();
        if let Ok(val) = serde_json::from_str::<Value>(&blk_out.stdout) {
            let blk = val.get("block").unwrap_or(&val);
            if let Some(sid) = blk.get("session_id").and_then(Value::as_str) {
                refreshed.workspace_id = Some(sid.to_string());
            }
            if let Some(wid) = blk.get("window_id").and_then(Value::as_str) {
                refreshed.tab_id = Some(wid.to_string());
                refreshed.os_window.window_id = Some(wid.to_string());
            }
        }
        Ok(SurfaceValidity::Live(Box::new(refreshed)))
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

    fn focus_validated(&self, live: &HostSurfaceLocation) -> Result<FocusOutcome, HostError> {
        let bin = self.resolve_bin();
        let mut args = Self::base_args(live.socket_path.as_deref());
        args.push("focus".to_string());
        if let Some(ref sid) = live.workspace_id {
            args.push("-s".to_string());
            args.push(sid.clone());
        }
        args.push(live.surface_id.clone());

        let out = self
            .runner
            .run(&bin, &args, &[], DEFAULT_HOST_CMD_TIMEOUT)?;
        if out.exit_code != 0 {
            return Ok(FocusOutcome::StaleSurface {
                reason: format!("rex focus failed: {}", out.stderr.trim()),
                resume_cmd: live.resume_cmd.clone(),
            });
        }

        // Select the session in a connected Rex GUI client so focus becomes visible (`I10`).
        // If no GUI app client is connected or `session.select` fails, honestly report
        // `SelectedWindowNotRaised` instead of falsely claiming `Focused`.
        if let Some(ref sid) = live.workspace_id {
            let Some((client_id, _)) =
                self.find_connected_app_client(&bin, live.socket_path.as_deref())
            else {
                return Ok(FocusOutcome::SelectedWindowNotRaised {
                    detail: format!(
                        "focused rex block `{}` in session `{sid}`, but no Rex GUI app client is connected",
                        live.surface_id
                    ),
                    client_pid: None,
                });
            };
            let mut sel_args = Self::base_args(live.socket_path.as_deref());
            sel_args.extend([
                "-C".to_string(),
                client_id,
                "do".to_string(),
                "session.select".to_string(),
                format!("session_id={sid}"),
            ]);
            match self
                .runner
                .run(&bin, &sel_args, &[], DEFAULT_HOST_CMD_TIMEOUT)
            {
                Ok(sel_out) if sel_out.exit_code == 0 => Ok(FocusOutcome::Focused),
                Ok(sel_out) => Ok(FocusOutcome::SelectedWindowNotRaised {
                    detail: format!(
                        "focused rex block `{}`, but Rex GUI session.select failed (rc={}): {}",
                        live.surface_id,
                        sel_out.exit_code,
                        sel_out.stderr.trim()
                    ),
                    client_pid: None,
                }),
                Err(err) => Ok(FocusOutcome::SelectedWindowNotRaised {
                    detail: format!(
                        "focused rex block `{}`, but Rex GUI session.select errored: {err}",
                        live.surface_id
                    ),
                    client_pid: None,
                }),
            }
        } else {
            Ok(FocusOutcome::SelectedWindowNotRaised {
                detail: format!(
                    "focused rex block `{}` without a resolved Rex GUI session_id",
                    live.surface_id
                ),
                client_pid: None,
            })
        }
    }

    fn notify_normal(
        &self,
        _surface: &HostSurfaceLocation,
        _title: &str,
        _body: &str,
    ) -> Result<NotifyNormalOutcome, HostError> {
        Ok(NotifyNormalOutcome::FallbackRequired {
            reason:
                "rex 1.0.1 has no native desktop notification action; fall back to CallyardNotifier"
                    .to_string(),
        })
    }

    fn probe_lifecycle(
        &self,
        host_instance: &str,
        surfaces: &[HostSurfaceLocation],
    ) -> Result<Vec<HostLifecycleEvent>, HostError> {
        let bin = self.resolve_bin();
        let ep = surfaces.iter().find_map(|s| s.socket_path.as_deref());
        if Self::validate_local_endpoint(ep).is_err() {
            // Never pass an unvalidated non-local/remote endpoint to `rex -S` (`R3-L6`).
            return Ok(Vec::new());
        }
        let mut who_args = Self::base_args(ep);
        who_args.extend(["whoami".to_string(), "--json".to_string()]);
        let who_out = match self
            .runner
            .run(&bin, &who_args, &[], DEFAULT_HOST_CMD_TIMEOUT)
        {
            Ok(o) if o.exit_code == 0 => o,
            Ok(o) => {
                // Only emit `HostQuit` when stderr explicitly indicates an unreachable/stopped
                // server (never on arbitrary CLI/transient errors, `H3`).
                if Self::stderr_indicates_server_gone(&o.stderr) {
                    return Ok(vec![HostLifecycleEvent::HostQuit {
                        host_kind: TerminalHostKind::Rex,
                        host_instance: host_instance.to_string(),
                        reason: format!(
                            "rex server unreachable (rc={}): {}",
                            o.exit_code,
                            o.stderr.trim()
                        ),
                    }]);
                }
                return Ok(Vec::new());
            }
            Err(_) => {
                // Spawn errors and 3s timeouts are UNKNOWN — NEVER classify as `HostQuit` (`H3`)!
                return Ok(Vec::new());
            }
        };

        let val: Value = serde_json::from_str(&who_out.stdout).unwrap_or(Value::Null);
        let cur_instance = val.get("instance_id").and_then(Value::as_str).unwrap_or("");
        let host_pid = val
            .get("pid")
            .and_then(Value::as_u64)
            .and_then(|n| u32::try_from(n).ok());

        if !cur_instance.is_empty()
            && !host_instance.is_empty()
            && host_instance != "rex-default"
            && cur_instance != host_instance
        {
            return Ok(vec![HostLifecycleEvent::HostQuit {
                host_kind: TerminalHostKind::Rex,
                host_instance: host_instance.to_string(),
                reason: format!("rex server restarted (`{host_instance}` -> `{cur_instance}`)"),
            }]);
        }

        // Do NOT spawn per-surface `rex block inspect` on periodic lifecycle ticks (`L5`):
        // per-session liveness is already tracked via zero-subprocess PID & start-time checks,
        // while `validate()`/`focus()` inspect individual blocks on demand.
        Ok(vec![HostLifecycleEvent::HostAlive {
            host_kind: TerminalHostKind::Rex,
            host_instance: host_instance.to_string(),
            host_pid,
        }])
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
            let stdout = if args.iter().any(|a| a == "clients") {
                serde_json::json!([{"client_id": "app-1", "kind": "app", "connected": true}])
                    .to_string()
            } else {
                "{}".to_string()
            };
            Ok(CmdOutput {
                exit_code: 0,
                stdout,
                stderr: String::new(),
            })
        }
    }

    #[test]
    fn rex_focus_validated_skips_redundant_validate_commands() {
        let runner = Arc::new(RecordingRunner {
            calls: Mutex::new(Vec::new()),
        });
        let host = RexHost::with_runner(Arc::clone(&runner) as Arc<dyn CommandRunner>);
        let live = HostSurfaceLocation {
            host_kind: TerminalHostKind::Rex,
            host_instance: "rex-inst-1".to_string(),
            surface_id: "blk-9".to_string(),
            socket_path: Some("/tmp/rex.sock".to_string()),
            workspace_id: Some("sess-1".to_string()),
            tab_id: Some("win-1".to_string()),
            pane_id: Some("blk-9".to_string()),
            tty: None,
            cwd: None,
            os_window: OsWindowMeta::default(),
            resume_cmd: None,
        };
        let out = host.focus_validated(&live).expect("focus_validated");
        assert!(
            matches!(
                out,
                FocusOutcome::Focused | FocusOutcome::SelectedWindowNotRaised { .. }
            ),
            "unexpected focus outcome: {out:?}"
        );
        let calls = runner.calls.lock().unwrap();
        assert!(
            calls
                .iter()
                .all(|c| !c.iter().any(|a| a == "whoami" || a == "block")),
            "M9: rex focus_validated must NOT re-run validate (whoami/block); calls={calls:?}"
        );
    }
}
