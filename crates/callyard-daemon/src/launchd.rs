//! Minimal reversible macOS `launchd` `LaunchAgent` helper (`M3-02`, `Claude #5`, `Codex #9`).
//!
//! Enables operator-controlled isolated temporary `LaunchAgents` (e.g., `dev.callyard.m3reboot.test`)
//! for real-reboot qualification in `M3`, graduating to full manifest-driven `callyard install`
//! in `M6`. Uses direct `execve` (`/bin/launchctl`) — NEVER shell interpolation — and records
//! an `external_intents` audit row before mutating the plist on disk.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use callyard_store::Store;

use crate::sys::current_euid;

/// Default `LaunchAgent` label for Callyard's per-user broker daemon.
pub const DEFAULT_LAUNCHD_LABEL: &str = "dev.callyard.daemon";

/// Configuration for generating and bootstrapping a reversible `LaunchAgent` plist.
#[derive(Debug, Clone)]
pub struct LaunchAgentConfig {
    pub label: String,
    pub callyard_bin: PathBuf,
    pub runtime_dir: PathBuf,
    pub state_dir: PathBuf,
    pub notifier_app: Option<PathBuf>,
    pub urgent_sound: Option<String>,
    pub launch_agents_dir: Option<PathBuf>,
}

/// Structured status returned by `launchd install|uninstall|status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchAgentStatus {
    pub label: String,
    pub plist_path: PathBuf,
    pub plist_exists: bool,
    pub loaded: bool,
    pub pid: Option<u32>,
    pub detail: String,
}

/// Validates a `LaunchAgent` label so path traversal, plist injection, and modifying non-Callyard
/// `LaunchAgents` are impossible (`M13`: strictly restricted to `dev.callyard.*`).
pub fn validate_launchd_label(label: &str) -> Result<&str, String> {
    let trimmed = label.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err("launchd label must be 1..=128 characters".to_string());
    }
    if trimmed.contains("..") || trimmed.starts_with('.') || trimmed.ends_with('.') {
        return Err(format!("invalid launchd label `{trimmed}`"));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        return Err(format!(
            "launchd label `{trimmed}` contains disallowed characters"
        ));
    }
    if !trimmed.starts_with("dev.callyard.") || trimmed.len() <= "dev.callyard.".len() {
        return Err(format!(
            "launchd label `{trimmed}` must start with `dev.callyard.`"
        ));
    }
    Ok(trimmed)
}

/// Resolves the `LaunchAgents` directory (`~/Library/LaunchAgents` unless overridden).
pub fn resolve_launch_agents_dir(override_dir: Option<&Path>) -> io::Result<PathBuf> {
    if let Some(dir) = override_dir {
        return Ok(dir.to_path_buf());
    }
    let home = std::env::var("HOME")
        .map_err(|_| io::Error::new(io::ErrorKind::NotFound, "HOME environment variable unset"))?;
    Ok(PathBuf::from(home).join("Library/LaunchAgents"))
}

/// Computes the exact plist path for `label`.
pub fn plist_path_for(label: &str, override_dir: Option<&Path>) -> io::Result<PathBuf> {
    let valid = validate_launchd_label(label)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    Ok(resolve_launch_agents_dir(override_dir)?.join(format!("{valid}.plist")))
}

fn xml_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if c.is_control() && !matches!(c, '\t' | '\n' | '\r') => {}
            c => out.push(c),
        }
    }
    out
}

/// Renders a minimal, reversible macOS `LaunchAgent` plist XML document.
pub fn render_launch_agent_plist(cfg: &LaunchAgentConfig) -> Result<String, String> {
    let label = validate_launchd_label(&cfg.label)?;
    let bin = cfg.callyard_bin.to_string_lossy();
    let rt = cfg.runtime_dir.to_string_lossy();
    let st = cfg.state_dir.to_string_lossy();
    let log_path = cfg.state_dir.join(format!("launchd-{label}.log"));
    let log_str = log_path.to_string_lossy();

    let mut env_vars = BTreeMap::new();
    env_vars.insert(
        "PATH",
        "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin".to_string(),
    );
    env_vars.insert("CALLYARD_RUNTIME_DIR", rt.to_string());
    env_vars.insert("CALLYARD_STATE_DIR", st.to_string());
    if let Some(ref app) = cfg.notifier_app {
        env_vars.insert("CALLYARD_NOTIFIER_APP", app.to_string_lossy().to_string());
    }
    if let Some(ref sound) = cfg.urgent_sound
        && !sound.trim().is_empty()
    {
        env_vars.insert("CALLYARD_URGENT_SOUND", sound.trim().to_string());
    }

    let mut env_xml = String::new();
    for (k, v) in env_vars {
        let _ = writeln!(
            env_xml,
            "    <key>{}</key>\n    <string>{}</string>",
            xml_escape(k),
            xml_escape(&v)
        );
    }

    Ok(format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{label_esc}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{bin_esc}</string>
    <string>daemon</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
{env_xml}  </dict>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <dict>
    <key>SuccessfulExit</key>
    <false/>
  </dict>
  <key>ProcessType</key>
  <string>Interactive</string>
  <key>StandardOutPath</key>
  <string>{log_esc}</string>
  <key>StandardErrorPath</key>
  <string>{log_esc}</string>
</dict>
</plist>
"#,
        label_esc = xml_escape(label),
        bin_esc = xml_escape(&bin),
        log_esc = xml_escape(&log_str),
    ))
}

/// Extracts an environment variable string value (e.g. `CALLYARD_STATE_DIR`) from an existing
/// Callyard `LaunchAgent` XML plist so `launchd uninstall` can still find the daemon's durable
/// SQLite store if it boots out the running daemon itself (`R3-L3`).
pub fn extract_plist_env_var(plist_path: &Path, key: &str) -> Option<String> {
    let raw = fs::read_to_string(plist_path).ok()?;
    let key_tag = format!("<key>{}</key>", xml_escape(key));
    let idx = raw.find(&key_tag)?;
    let after = &raw[idx + key_tag.len()..];
    let s_start = after.find("<string>")?;
    let val_start = s_start + "<string>".len();
    let rest = &after[val_start..];
    let s_end = rest.find("</string>")?;
    let val = xml_unescape(&rest[..s_end]);
    if val.trim().is_empty() {
        None
    } else {
        Some(val)
    }
}

fn xml_unescape(s: &str) -> String {
    s.replace("&apos;", "'")
        .replace("&quot;", "\"")
        .replace("&gt;", ">")
        .replace("&lt;", "<")
        .replace("&amp;", "&")
}

/// Writes the `LaunchAgent` plist (backing up any preexisting plist first) and optionally
/// bootstraps it via `/bin/launchctl` (`bootstrap: true`). Records an `external_intents` entry
/// fail-closed before touching the filesystem when `store` is supplied (`M13`).
pub fn install_launch_agent(
    cfg: &LaunchAgentConfig,
    bootstrap: bool,
    store: Option<&Store>,
    now: i64,
) -> io::Result<LaunchAgentStatus> {
    install_launch_agent_with_ctl(
        cfg,
        bootstrap,
        store,
        now,
        |args| {
            let out = Command::new("/bin/launchctl").args(args).output()?;
            Ok((
                out.status.success(),
                String::from_utf8_lossy(&out.stderr).trim().to_string(),
            ))
        },
        launch_agent_status,
    )
}

#[allow(clippy::too_many_lines)]
fn install_launch_agent_with_ctl<F, S>(
    cfg: &LaunchAgentConfig,
    bootstrap: bool,
    store: Option<&Store>,
    now: i64,
    mut run_launchctl: F,
    mut query_status: S,
) -> io::Result<LaunchAgentStatus>
where
    F: FnMut(&[&str]) -> io::Result<(bool, String)>,
    S: FnMut(&str, Option<&Path>) -> io::Result<LaunchAgentStatus>,
{
    let label = validate_launchd_label(&cfg.label)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let plist_path = plist_path_for(label, cfg.launch_agents_dir.as_deref())?;
    let xml = render_launch_agent_plist(cfg)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;

    let target_paths = vec![plist_path.to_string_lossy().into_owned()];
    let intent_id = if let Some(s) = store {
        let id = s
            .record_external_intent(
                "launchd_install",
                &target_paths,
                &format!("install LaunchAgent {label}"),
                now,
            )
            .map_err(|e| io::Error::other(format!("record external intent failed: {e}")))?;
        Some(id)
    } else {
        None
    };

    let apply_res: io::Result<String> = (|| {
        if let Some(parent) = plist_path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::create_dir_all(&cfg.state_dir)?;
        let _ = fs::set_permissions(&cfg.state_dir, fs::Permissions::from_mode(0o700));

        // Preserve the original pre-callyard `.plist.bak` across repeated installs (`M13`, `L3`),
        // AND snapshot the immediate previous plist bytes + loaded state in memory so a failed
        // v3 install rolls back to v2 (NOT stale v1) and re-bootstraps it if previously loaded (`R3-L2`).
        let bak_path = plist_path.with_extension("plist.bak");
        let existed_before = plist_path.exists();
        let prev_plist_bytes = if existed_before {
            Some(fs::read(&plist_path)?)
        } else {
            None
        };
        if existed_before && !bak_path.exists() {
            fs::copy(&plist_path, &bak_path)?;
        }
        let was_loaded_before = if bootstrap && existed_before {
            query_status(label, cfg.launch_agents_dir.as_deref()).is_ok_and(|s| s.loaded)
        } else {
            false
        };

        let tmp_path = plist_path.with_extension("plist.tmp");
        fs::write(&tmp_path, xml.as_bytes())?;
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o644));
        fs::rename(&tmp_path, &plist_path)?;

        let mut detail = format!("wrote {}", plist_path.display());
        if bootstrap {
            let domain = format!("gui/{}", current_euid());
            let target = format!("{domain}/{label}");
            let plist_str = plist_path.to_string_lossy().into_owned();
            // Best-effort bootout of any stale service under the same label first.
            let _ = run_launchctl(&["bootout", &target]);
            let boot_err = match run_launchctl(&["bootstrap", &domain, &plist_str]) {
                Ok((true, _)) => None,
                Ok((false, stderr)) => Some(io::Error::other(format!(
                    "launchctl bootstrap failed: {stderr}"
                ))),
                Err(err) => Some(err),
            };
            if let Some(err) = boot_err {
                // Roll back to the immediate previous plist (`prev_plist_bytes`, `R3-L2`) and
                // restart the previously loaded service, surfacing any rollback failure in the
                // returned error so the operator is never left believing the prior service is
                // still running when recovery failed (`R4-L3`).
                let mut rollback_warnings: Vec<String> = Vec::new();
                if let Some(ref prev) = prev_plist_bytes {
                    match fs::write(&tmp_path, prev)
                        .and_then(|()| {
                            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o644))
                        })
                        .and_then(|()| fs::rename(&tmp_path, &plist_path))
                    {
                        Ok(()) => {
                            if was_loaded_before {
                                match run_launchctl(&["bootstrap", &domain, &plist_str]) {
                                    Ok((true, _)) => {}
                                    Ok((false, rb_stderr)) => rollback_warnings.push(format!(
                                        "failed to re-bootstrap previous service: {rb_stderr}"
                                    )),
                                    Err(rb_err) => rollback_warnings.push(format!(
                                        "failed to re-bootstrap previous service: {rb_err}"
                                    )),
                                }
                            }
                        }
                        Err(rb_err) => rollback_warnings
                            .push(format!("failed to restore previous plist: {rb_err}")),
                    }
                } else if let Err(rb_err) = fs::remove_file(&plist_path) {
                    rollback_warnings.push(format!("failed to remove new plist: {rb_err}"));
                }
                if rollback_warnings.is_empty() {
                    return Err(err);
                }
                return Err(io::Error::other(format!(
                    "{err} (rollback warning: {})",
                    rollback_warnings.join("; ")
                )));
            }
            detail = format!("bootstrapped {target} from {}", plist_path.display());
        }
        Ok(detail)
    })();

    let detail = match apply_res {
        Ok(d) => d,
        Err(err) => {
            if let (Some(s), Some(id)) = (store, intent_id.as_deref()) {
                let _ = s.complete_external_intent(id, "interrupted", &err.to_string(), now);
            }
            return Err(err);
        }
    };

    if let (Some(s), Some(id)) = (store, intent_id.as_deref()) {
        s.complete_external_intent(id, "completed", &detail, now)
            .map_err(|e| io::Error::other(format!("complete external intent failed: {e}")))?;
    }

    if bootstrap {
        let mut status = query_status(label, cfg.launch_agents_dir.as_deref())?;
        status.detail = detail;
        Ok(status)
    } else {
        Ok(LaunchAgentStatus {
            label: label.to_string(),
            plist_path,
            plist_exists: true,
            loaded: false,
            pid: None,
            detail,
        })
    }
}

/// Unloads (`launchctl bootout`) a `LaunchAgent` without removing its plist file — used when
/// `callyard uninstall` preserves a user-edited plist (`M8`).
pub fn bootout_launch_agent_only(label: &str) -> io::Result<()> {
    let valid = validate_launchd_label(label)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let target = format!("gui/{}/{valid}", current_euid());
    let _ = Command::new("/bin/launchctl")
        .args(["bootout", &target])
        .output()?;
    Ok(())
}

/// Starts (bootstraps if unloaded, or kickstarts if loaded without a live PID) an installed
/// `LaunchAgent` plist cleanly without modifying the plist file, verifying that a live PID comes up.
pub fn start_launch_agent(
    label: &str,
    override_dir: Option<&Path>,
) -> io::Result<LaunchAgentStatus> {
    let valid = validate_launchd_label(label)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let plist_path = plist_path_for(valid, override_dir)?;
    if !plist_path.exists() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "LaunchAgent plist not found at {} (run `callyard install` or `callyard launchd install` first)",
                plist_path.display()
            ),
        ));
    }
    let domain = format!("gui/{}", current_euid());
    let target = format!("{domain}/{valid}");
    let cur = launch_agent_status(valid, override_dir)?;
    if !cur.loaded {
        let out = Command::new("/bin/launchctl")
            .args(["bootstrap", &domain, &plist_path.to_string_lossy()])
            .output()?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(io::Error::other(format!(
                "launchctl bootstrap {domain} {} failed: {stderr}",
                plist_path.display()
            )));
        }
    } else if cur.pid.is_none() {
        let out = Command::new("/bin/launchctl")
            .args(["kickstart", &target])
            .output()?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(io::Error::other(format!(
                "launchctl kickstart {target} failed: {stderr}"
            )));
        }
    }
    wait_for_loaded_pid(valid, override_dir)
}

/// Stops (boots out) a running `LaunchAgent` while keeping its plist file on disk so it can be
/// started again via `callyard launchd start` or `callyard launch`.
pub fn stop_launch_agent(
    label: &str,
    override_dir: Option<&Path>,
) -> io::Result<LaunchAgentStatus> {
    let valid = validate_launchd_label(label)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let target = format!("gui/{}/{valid}", current_euid());
    let bootout_out = Command::new("/bin/launchctl")
        .args(["bootout", &target])
        .output()?;
    // Fail closed if `launchctl print` itself cannot execute rather than treating unavailable as stopped.
    let print_out = Command::new("/bin/launchctl")
        .args(["print", &target])
        .output()?;
    if print_out.status.success() {
        let stderr = String::from_utf8_lossy(&bootout_out.stderr)
            .trim()
            .to_string();
        return Err(io::Error::other(format!(
            "launchctl bootout did not stop {valid} (still loaded; bootout stderr: {stderr})"
        )));
    }
    let mut st = launch_agent_status(valid, override_dir)?;
    if st.loaded {
        return Err(io::Error::other(format!(
            "LaunchAgent {valid} reloaded immediately after bootout (pid={:?})",
            st.pid
        )));
    }
    if !st.detail.starts_with("launchctl unavailable:") {
        st.detail = if st.plist_exists {
            "stopped cleanly (plist preserved on disk)".to_string()
        } else {
            "stopped cleanly (no plist on disk)".to_string()
        };
    }
    Ok(st)
}

/// Restarts a `LaunchAgent` cleanly (`launchctl kickstart -k` if loaded, or `start_launch_agent`
/// if currently stopped), verifying that a live PID is running after restart.
pub fn restart_launch_agent(
    label: &str,
    override_dir: Option<&Path>,
) -> io::Result<LaunchAgentStatus> {
    let valid = validate_launchd_label(label)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let cur = launch_agent_status(valid, override_dir)?;
    if cur.loaded {
        let target = format!("gui/{}/{valid}", current_euid());
        let out = Command::new("/bin/launchctl")
            .args(["kickstart", "-k", &target])
            .output()?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(io::Error::other(format!(
                "launchctl kickstart -k {target} failed: {stderr}"
            )));
        }
        wait_for_loaded_pid(valid, override_dir)
    } else {
        start_launch_agent(valid, override_dir)
    }
}

fn wait_for_loaded_pid(
    valid_label: &str,
    override_dir: Option<&Path>,
) -> io::Result<LaunchAgentStatus> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        let st = launch_agent_status(valid_label, override_dir)?;
        if st.loaded && st.pid.is_some() {
            return Ok(st);
        }
        if std::time::Instant::now() >= deadline {
            return Err(io::Error::other(format!(
                "LaunchAgent `{valid_label}` did not report a running PID within 2s (loaded={}, detail={})",
                st.loaded, st.detail
            )));
        }
        std::thread::sleep(std::time::Duration::from_millis(80));
    }
}

/// Unloads (`launchctl bootout`), verifies unload, and removes the `LaunchAgent` plist cleanly
/// (reversible teardown, fail-closed intent tracking, `M13`).
pub fn uninstall_launch_agent(
    label: &str,
    override_dir: Option<&Path>,
    bootout: bool,
    store: Option<&Store>,
    now: i64,
) -> io::Result<LaunchAgentStatus> {
    let valid = validate_launchd_label(label)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let plist_path = plist_path_for(valid, override_dir)?;

    let target_paths = vec![plist_path.to_string_lossy().into_owned()];
    let intent_id = if let Some(s) = store {
        let id = s
            .record_external_intent(
                "launchd_uninstall",
                &target_paths,
                &format!("uninstall LaunchAgent {valid}"),
                now,
            )
            .map_err(|e| io::Error::other(format!("record external intent failed: {e}")))?;
        Some(id)
    } else {
        None
    };

    let apply_res: io::Result<(bool, LaunchAgentStatus)> = (|| {
        if bootout {
            let target = format!("gui/{}/{valid}", current_euid());
            let _ = Command::new("/bin/launchctl")
                .args(["bootout", &target])
                .output()?;
        }

        let removed = match fs::remove_file(&plist_path) {
            Ok(()) => true,
            Err(err) if err.kind() == io::ErrorKind::NotFound => false,
            Err(err) => return Err(err),
        };
        // `L10`: Also remove any Callyard-created `.plist.bak` sidecar left by reinstalls.
        let bak_path = plist_path.with_extension("plist.bak");
        let _ = fs::remove_file(&bak_path);

        let status = if bootout {
            // Verify unload via `launchctl print` instead of blindly assuming `loaded: false` (`M13`)!
            let mut st = launch_agent_status(valid, override_dir)?;
            if st.loaded {
                return Err(io::Error::other(format!(
                    "launchctl bootout did not unload {valid} (still loaded, pid={:?})",
                    st.pid
                )));
            }
            st.detail = if removed {
                format!("booted out and removed {}", plist_path.display())
            } else {
                format!(
                    "booted out; plist already absent at {}",
                    plist_path.display()
                )
            };
            st
        } else {
            LaunchAgentStatus {
                label: valid.to_string(),
                plist_path: plist_path.clone(),
                plist_exists: false,
                loaded: false,
                pid: None,
                detail: if removed {
                    format!("removed {}", plist_path.display())
                } else {
                    format!("plist already absent at {}", plist_path.display())
                },
            }
        };
        Ok((removed, status))
    })();

    let (_removed, status) = match apply_res {
        Ok(v) => v,
        Err(err) => {
            if let (Some(s), Some(id)) = (store, intent_id.as_deref()) {
                let _ = s.complete_external_intent(id, "interrupted", &err.to_string(), now);
            }
            return Err(err);
        }
    };

    if let (Some(s), Some(id)) = (store, intent_id.as_deref()) {
        s.complete_external_intent(id, "completed", &status.detail, now)
            .map_err(|e| io::Error::other(format!("complete external intent failed: {e}")))?;
    }

    Ok(status)
}

/// Queries whether the `LaunchAgent` plist exists and is loaded in `gui/<uid>`.
pub fn launch_agent_status(
    label: &str,
    override_dir: Option<&Path>,
) -> io::Result<LaunchAgentStatus> {
    let valid = validate_launchd_label(label)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let plist_path = plist_path_for(valid, override_dir)?;
    let plist_exists = plist_path.exists();
    let target = format!("gui/{}/{valid}", current_euid());

    let out = Command::new("/bin/launchctl")
        .args(["print", &target])
        .output();
    match out {
        Ok(o) if o.status.success() => {
            let stdout = String::from_utf8_lossy(&o.stdout);
            let pid = parse_launchctl_pid(&stdout);
            Ok(LaunchAgentStatus {
                label: valid.to_string(),
                plist_path,
                plist_exists,
                loaded: true,
                pid,
                detail: format!("{target} loaded (pid={pid:?})"),
            })
        }
        Ok(o) => {
            let stderr = String::from_utf8_lossy(&o.stderr).trim().to_string();
            Ok(LaunchAgentStatus {
                label: valid.to_string(),
                plist_path,
                plist_exists,
                loaded: false,
                pid: None,
                detail: if stderr.is_empty() {
                    format!("{target} not loaded")
                } else {
                    stderr
                },
            })
        }
        Err(err) => Ok(LaunchAgentStatus {
            label: valid.to_string(),
            plist_path,
            plist_exists,
            loaded: false,
            pid: None,
            detail: format!("launchctl unavailable: {err}"),
        }),
    }
}

fn parse_launchctl_pid(print_stdout: &str) -> Option<u32> {
    for line in print_stdout.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("pid = ") {
            return rest.trim().parse::<u32>().ok();
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_labels_and_escapes_xml_cleanly() {
        assert!(validate_launchd_label("dev.callyard.daemon").is_ok());
        assert!(validate_launchd_label("dev.callyard.m3reboot.test").is_ok());
        assert!(validate_launchd_label("com.apple.something").is_err());
        assert!(validate_launchd_label("dev.callyard.").is_err());
        assert!(validate_launchd_label("../escape").is_err());
        assert!(validate_launchd_label("bad/label").is_err());
        assert!(validate_launchd_label("bad label").is_err());

        let tmp = tempfile::tempdir().expect("tempdir");
        let cfg = LaunchAgentConfig {
            label: "dev.callyard.m3.unit".to_string(),
            callyard_bin: PathBuf::from("/tmp/bin/callyard"),
            runtime_dir: tmp.path().join("rt<&>"),
            state_dir: tmp.path().join("state"),
            notifier_app: Some(PathBuf::from("/tmp/CallyardNotifier.app")),
            urgent_sound: Some("Glass".to_string()),
            launch_agents_dir: Some(tmp.path().join("LaunchAgents")),
        };
        let xml = render_launch_agent_plist(&cfg).expect("render plist");
        assert!(xml.contains("<string>dev.callyard.m3.unit</string>"));
        assert!(xml.contains("rt&lt;&amp;&gt;"));
        assert!(xml.contains("CALLYARD_NOTIFIER_APP"));
        assert!(xml.contains("CALLYARD_URGENT_SOUND"));

        // Install without touching live launchctl (`bootstrap = false`), verify backup on
        // overwrite (`M13`), and uninstall cleanly.
        let store = Store::open_in_memory().expect("store");
        let st = install_launch_agent(&cfg, false, Some(&store), 1000).expect("install");
        assert!(st.plist_exists);
        assert!(st.plist_path.exists());

        // Overwrite preexisting plist -> must create `.plist.bak` preserving original content (`M13`).
        fs::write(&st.plist_path, "<!-- prior plist -->\n").expect("seed prior");
        let st2 = install_launch_agent(&cfg, false, Some(&store), 1002).expect("reinstall");
        assert!(st2.plist_exists);
        let bak_path = st2.plist_path.with_extension("plist.bak");
        assert!(bak_path.exists(), "overwrite must create .plist.bak backup");
        assert_eq!(
            fs::read_to_string(&bak_path).expect("read bak"),
            "<!-- prior plist -->\n"
        );

        let unst = uninstall_launch_agent(
            "dev.callyard.m3.unit",
            Some(&tmp.path().join("LaunchAgents")),
            false,
            Some(&store),
            1005,
        )
        .expect("uninstall");
        assert!(!unst.plist_exists);
        assert!(!unst.plist_path.exists());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn failed_third_install_rolls_back_to_immediate_v2_and_restarts_loaded_service_r3_l2() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let la_dir = tmp.path().join("LaunchAgents");
        fs::create_dir_all(&la_dir).expect("mkdir");
        let plist_path = la_dir.join("dev.callyard.m3.rollback.plist");
        let bak_path = la_dir.join("dev.callyard.m3.rollback.plist.bak");

        // Seed v1 (original pre-callyard plist).
        fs::write(&plist_path, "<!-- v1 original -->\n").expect("seed v1");

        // v2 install succeeds (captures v1 in `.plist.bak` and writes v2 plist).
        let cfg_v2 = LaunchAgentConfig {
            label: "dev.callyard.m3.rollback".to_string(),
            callyard_bin: PathBuf::from("/tmp/bin/callyard-v2"),
            runtime_dir: tmp.path().join("rt-v2"),
            state_dir: tmp.path().join("state-v2"),
            notifier_app: None,
            urgent_sound: None,
            launch_agents_dir: Some(la_dir.clone()),
        };
        let _ = install_launch_agent(&cfg_v2, false, None, 1000).expect("v2 install");
        let v2_xml = fs::read_to_string(&plist_path).expect("read v2");
        assert!(v2_xml.contains("callyard-v2"));
        assert_eq!(
            extract_plist_env_var(&plist_path, "CALLYARD_STATE_DIR").as_deref(),
            Some(tmp.path().join("state-v2").to_string_lossy().as_ref()),
            "extract_plist_env_var must recover custom CALLYARD_STATE_DIR (`R3-L3`)"
        );
        assert_eq!(
            fs::read_to_string(&bak_path).expect("read bak"),
            "<!-- v1 original -->\n"
        );

        // v3 install fails bootstrap while v2 was loaded -> MUST restore v2 (NOT v1!), keep v1 in
        // `.plist.bak`, AND issue a recovery `bootstrap` for the restored v2 plist (`R3-L2`)!
        let cfg_v3 = LaunchAgentConfig {
            callyard_bin: PathBuf::from("/tmp/bin/callyard-v3-broken"),
            ..cfg_v2
        };
        let mut ctl_calls: Vec<Vec<String>> = Vec::new();
        let mut bootstrap_attempts = 0usize;
        let store = Store::open_in_memory().expect("store");
        let err = install_launch_agent_with_ctl(
            &cfg_v3,
            true,
            Some(&store),
            1010,
            |args| {
                ctl_calls.push(args.iter().map(|s| (*s).to_string()).collect());
                if args.first() == Some(&"bootstrap") {
                    bootstrap_attempts += 1;
                    if bootstrap_attempts == 1 {
                        return Ok((false, "simulated v3 bootstrap failure".to_string()));
                    }
                }
                Ok((true, String::new()))
            },
            |label, dir| {
                Ok(LaunchAgentStatus {
                    label: label.to_string(),
                    plist_path: plist_path_for(label, dir).unwrap(),
                    plist_exists: true,
                    loaded: true,
                    pid: Some(4242),
                    detail: "loaded".to_string(),
                })
            },
        )
        .expect_err("v3 bootstrap must fail");
        assert!(err.to_string().contains("simulated v3 bootstrap failure"));

        // Rolled back to v2, NOT v1!
        assert_eq!(
            fs::read_to_string(&plist_path).expect("read restored"),
            v2_xml,
            "failed v3 install MUST roll back to v2, never stale v1 (`R3-L2`)"
        );
        // Original `.plist.bak` still preserves v1 untouched!
        assert_eq!(
            fs::read_to_string(&bak_path).expect("read bak still v1"),
            "<!-- v1 original -->\n"
        );
        // Recovery `bootstrap` call restarted the previously loaded v2 service!
        let bootstrap_calls: Vec<_> = ctl_calls
            .iter()
            .filter(|c| c.first().map(String::as_str) == Some("bootstrap"))
            .collect();
        assert_eq!(
            bootstrap_calls.len(),
            2,
            "expected failed v3 bootstrap + recovery v2 re-bootstrap: {ctl_calls:?}"
        );

        // `R4-L3`: When recovery `bootstrap` ALSO fails, the error MUST surface the rollback warning!
        let cfg_v4 = LaunchAgentConfig {
            callyard_bin: PathBuf::from("/tmp/bin/callyard-v4-broken"),
            ..cfg_v3
        };
        let err_rb = install_launch_agent_with_ctl(
            &cfg_v4,
            true,
            Some(&store),
            1020,
            |args| {
                if args.first() == Some(&"bootstrap") {
                    return Ok((false, "bootstrap rejected".to_string()));
                }
                Ok((true, String::new()))
            },
            |label, dir| {
                Ok(LaunchAgentStatus {
                    label: label.to_string(),
                    plist_path: plist_path_for(label, dir).unwrap(),
                    plist_exists: true,
                    loaded: true,
                    pid: Some(4242),
                    detail: "loaded".to_string(),
                })
            },
        )
        .expect_err("v4 bootstrap + rollback failure must error");
        let msg = err_rb.to_string();
        assert!(
            msg.contains("rollback warning") && msg.contains("re-bootstrap previous service"),
            "rollback recovery failure MUST be surfaced to operator (`R4-L3`): got `{msg}`"
        );
    }
}
