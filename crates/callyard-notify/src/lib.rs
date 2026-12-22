//! Human notification routing, OOB confirmation prompts, and configurable alert sound policy
//! (`M2b-01`, expanded in `M4`).
//!
//! Backed by `adapters/swift-notifier` (`CallyardNotifier.app`, ad-hoc signed outside `/tmp`
//! with zero restricted entitlements per `ADR-0011`) on macOS. Alert sounds are always
//! configurable (`AlertSoundPolicy`) and never hardcoded to a specific sound name in APIs.

use std::io::{ErrorKind, Read};
#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(unix)]
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Alert urgency levels supported by `callyard alert`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertUrgency {
    Normal,
    Urgent,
}

/// Configurable sound policy for alerts (`alerts.urgent_sound`, `ADR-0011`).
///
/// Open-source design: never ties production symbols or flags to any single system sound file.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertSoundPolicy {
    /// Use the operating system's default notification sound.
    #[default]
    SystemDefault,
    /// Use a named system sound (e.g. `"Glass.aiff"`, `"Ping.aiff"`, `"Sosumi.aiff"`).
    Named(String),
    /// Use a custom local sound file path.
    CustomPath(PathBuf),
    /// Silent notification (no sound).
    Silent,
}

impl AlertSoundPolicy {
    /// Renders the exact `--sound` argument passed to `CallyardNotifier`.
    pub fn as_cli_arg(&self) -> String {
        match self {
            Self::SystemDefault => "default".to_string(),
            Self::Named(name) => name.trim().to_string(),
            Self::CustomPath(path) => path.to_string_lossy().into_owned(),
            Self::Silent => "none".to_string(),
        }
    }
}

/// Out-of-band operator confirmation prompt dispatched to a local notifier (`ADR-0004`, `M2b-01`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfirmationNotice {
    pub confirmation_id: String,
    pub action_kind: String,
    pub binding_sha256: String,
    pub summary: String,
    pub timeout_secs: u64,
}

/// Basic human notification payload (`M2b-01`, expanded with Focus/quiet-hours/click-to-focus in `M4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BasicAlert {
    pub alert_id: String,
    pub title: String,
    pub body: String,
    pub urgency: AlertUrgency,
    pub sound: AlertSoundPolicy,
}

/// Outcome returned by an interactive OOB confirmation prompt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfirmationOutcome {
    /// Operator clicked Approve and the echoed `(confirmation_id, binding_sha256)` matched.
    Approved {
        confirmation_id: String,
        binding_sha256: String,
    },
    /// Operator clicked Deny or dismissed the prompt.
    Denied,
    /// Prompt timed out with no operator action.
    TimedOut,
    /// Notifier backend unavailable or refused (operator can still run `callyard confirm <id>`).
    Unavailable(String),
}

/// Errors returned by notification backends.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum NotifyError {
    #[error("refusing notifier bundle inside temporary directory `{0}` (ADR-0011)")]
    UnsafeTempBundlePath(String),
    #[error("notifier executable not found at `{0}`")]
    MissingExecutable(String),
    #[error("notifier invocation failed: {0}")]
    ExecutionFailed(String),
    #[error("invalid notifier JSON response: {0}")]
    InvalidResponse(String),
}

fn is_temp_path_str(text: &str) -> bool {
    text == "/tmp"
        || text.starts_with("/tmp/")
        || text == "/private/tmp"
        || text.starts_with("/private/tmp/")
        || text == "/var/tmp"
        || text.starts_with("/var/tmp/")
        || text == "/private/var/tmp"
        || text.starts_with("/private/var/tmp/")
        || ((text.starts_with("/var/folders/") || text.starts_with("/private/var/folders/"))
            && (text.contains("/T/") || text.ends_with("/T")))
}

/// Validates that `bundle_or_bin` is NOT located under `/tmp`, `/private/tmp`, `/var/tmp`,
/// or macOS per-user `/var/folders/.../T/` temp directories (`ADR-0011`), resolving `..`
/// segments and symlinks on the path or its nearest existing ancestor.
pub fn validate_non_temp_bundle_path(path: &Path) -> Result<(), NotifyError> {
    // Reject lexical `..` traversal or direct temp prefixes first.
    let raw_text = path.to_string_lossy();
    if is_temp_path_str(&raw_text) {
        return Err(NotifyError::UnsafeTempBundlePath(raw_text.into_owned()));
    }
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        // Canonicalize if possible; fail closed if `..` cannot be resolved safely.
        let canon = std::fs::canonicalize(path)
            .map_err(|_| NotifyError::UnsafeTempBundlePath(raw_text.into_owned()))?;
        let canon_text = canon.to_string_lossy();
        if is_temp_path_str(&canon_text) {
            return Err(NotifyError::UnsafeTempBundlePath(canon_text.into_owned()));
        }
        return Ok(());
    }
    // Canonicalize the path or its deepest existing ancestor to defeat symlinks pointing to `/tmp`.
    let mut cur = Some(path);
    while let Some(p) = cur {
        if let Ok(canon) = std::fs::canonicalize(p) {
            let canon_text = canon.to_string_lossy();
            if is_temp_path_str(&canon_text) {
                return Err(NotifyError::UnsafeTempBundlePath(canon_text.into_owned()));
            }
            break;
        }
        cur = p.parent();
    }
    Ok(())
}

/// Pluggable local notifier backend trait (`M2b-01` minimal; expanded in `M4`).
pub trait NotifierBackend: Send + Sync {
    /// Sends a basic human alert notification.
    fn send_alert(&self, alert: &BasicAlert) -> Result<(), NotifyError>;

    /// Presents an interactive OOB confirmation prompt bound to `notice.binding_sha256`.
    fn prompt_confirmation(&self, notice: &ConfirmationNotice) -> ConfirmationOutcome;
}

/// Default no-op notifier used in headless tests or when `CallyardNotifier.app` is not installed.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopNotifier;

impl NotifierBackend for NoopNotifier {
    fn send_alert(&self, _alert: &BasicAlert) -> Result<(), NotifyError> {
        Ok(())
    }

    fn prompt_confirmation(&self, _notice: &ConfirmationNotice) -> ConfirmationOutcome {
        ConfirmationOutcome::Unavailable(
            "no local GUI notifier configured; run `callyard confirm <id>` from an outside operator terminal".to_string(),
        )
    }
}

/// macOS `CallyardNotifier.app` backend invoking the bundled executable strictly via direct
/// `execve` fixed argument vectors (NEVER shell interpolation) (`ADR-0011`, `M2b-01`).
#[derive(Debug, Clone)]
pub struct MacOsSwiftNotifier {
    app_bundle_path: PathBuf,
    urgent_sound: AlertSoundPolicy,
}

impl MacOsSwiftNotifier {
    /// Constructs a backend targeting `app_bundle_path` (e.g. `~/.local/share/callyard/CallyardNotifier.app`),
    /// failing closed if the bundle path lives in a temporary directory (`ADR-0011`).
    pub fn new(
        app_bundle_path: PathBuf,
        urgent_sound: AlertSoundPolicy,
    ) -> Result<Self, NotifyError> {
        validate_non_temp_bundle_path(&app_bundle_path)?;
        Ok(Self {
            app_bundle_path,
            urgent_sound,
        })
    }

    /// Resolves the Mach-O executable inside `CallyardNotifier.app/Contents/MacOS/CallyardNotifier`.
    pub fn executable_path(&self) -> PathBuf {
        self.app_bundle_path.join("Contents/MacOS/CallyardNotifier")
    }

    /// Builds the fixed `execve` argument vector for a basic alert (never passed through a shell).
    pub fn build_alert_argv(&self, alert: &BasicAlert) -> Vec<String> {
        let level = match alert.urgency {
            AlertUrgency::Normal => "active",
            AlertUrgency::Urgent => "timeSensitive",
        };
        vec![
            "notify".to_string(),
            "--id".to_string(),
            alert.alert_id.clone(),
            "--title".to_string(),
            alert.title.clone(),
            "--body".to_string(),
            alert.body.clone(),
            "--level".to_string(),
            level.to_string(),
            "--sound".to_string(),
            alert.sound.as_cli_arg(),
        ]
    }

    /// Builds the fixed `execve` argument vector for an OOB confirmation prompt.
    pub fn build_confirm_argv(&self, notice: &ConfirmationNotice) -> Vec<String> {
        vec![
            "confirm".to_string(),
            "--id".to_string(),
            notice.confirmation_id.clone(),
            "--title".to_string(),
            format!("Callyard Confirm: {}", notice.action_kind),
            "--body".to_string(),
            notice.summary.clone(),
            "--action".to_string(),
            notice.action_kind.clone(),
            "--binding".to_string(),
            notice.binding_sha256.clone(),
            "--sound".to_string(),
            self.urgent_sound.as_cli_arg(),
            "--timeout-sec".to_string(),
            notice.timeout_secs.clamp(5, 300).to_string(),
        ]
    }

    /// Parses and verifies the structured JSON confirmation response against the expected
    /// `(confirmation_id, binding_sha256)` tuple (fail-closed on any mismatch!).
    pub fn parse_confirm_response(
        raw_stdout: &str,
        expected: &ConfirmationNotice,
    ) -> ConfirmationOutcome {
        #[derive(Deserialize)]
        struct ConfirmJson {
            #[serde(rename = "confirmationId")]
            confirmation_id: Option<String>,
            #[serde(rename = "bindingSha256")]
            binding_sha256: Option<String>,
            decision: Option<String>,
            error: Option<String>,
        }

        let Ok(parsed) = serde_json::from_str::<ConfirmJson>(raw_stdout.trim()) else {
            return ConfirmationOutcome::Unavailable(
                "malformed JSON from CallyardNotifier".to_string(),
            );
        };
        if let Some(err) = parsed.error {
            return ConfirmationOutcome::Unavailable(err);
        }
        match parsed.decision.as_deref() {
            Some("approved") => {
                if parsed.confirmation_id.as_deref() == Some(expected.confirmation_id.as_str())
                    && parsed.binding_sha256.as_deref() == Some(expected.binding_sha256.as_str())
                {
                    ConfirmationOutcome::Approved {
                        confirmation_id: expected.confirmation_id.clone(),
                        binding_sha256: expected.binding_sha256.clone(),
                    }
                } else {
                    ConfirmationOutcome::Unavailable(
                        "notifier confirmation binding mismatch (fail-closed)".to_string(),
                    )
                }
            }
            Some("denied" | "dismissed") => ConfirmationOutcome::Denied,
            Some("timeout") => ConfirmationOutcome::TimedOut,
            other => ConfirmationOutcome::Unavailable(format!(
                "unexpected notifier confirmation decision: {other:?}"
            )),
        }
    }
    /// Executes the notifier binary via direct `execve` with a strict wall-clock timeout,
    /// non-blocking `libc::poll` stdout/stderr multiplexing, process-group isolation, and a
    /// <= 50 ms post-exit grace drain so neither hung children nor inherited-FD grandchildren
    /// can ever block the daemon (`R4-M5`, Round 5 note).
    #[allow(unsafe_code, clippy::too_many_lines)]
    fn run_bounded_exec(
        &self,
        argv: &[String],
        hard_timeout: Duration,
    ) -> Result<(std::process::ExitStatus, Vec<u8>, Vec<u8>), NotifyExecFailure> {
        const MAX_NOTIFY_OUTPUT_BYTES: usize = 64 * 1024;
        const MAX_IO_PER_TICK: usize = 16 * 1024;

        if let Err(err) = validate_non_temp_bundle_path(&self.app_bundle_path) {
            return Err(NotifyExecFailure::Error(err));
        }
        let exe = self.executable_path();
        if !exe.is_file() {
            return Err(NotifyExecFailure::Error(NotifyError::MissingExecutable(
                exe.to_string_lossy().into_owned(),
            )));
        }
        let mut cmd = Command::new(&exe);
        cmd.args(argv)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(unix)]
        cmd.process_group(0);

        let mut child = cmd.spawn().map_err(|e| {
            NotifyExecFailure::Error(NotifyError::ExecutionFailed(format!(
                "failed to spawn CallyardNotifier: {e}"
            )))
        })?;
        let child_pid = child.id();

        let mut stdout_pipe = child.stdout.take();
        let mut stderr_pipe = child.stderr.take();
        #[cfg(unix)]
        {
            if let Some(ref s) = stdout_pipe
                && !set_fd_nonblocking(s.as_raw_fd())
            {
                kill_notify_group(child_pid);
                let _ = child.kill();
                let _ = child.wait();
                return Err(NotifyExecFailure::Error(NotifyError::ExecutionFailed(
                    "failed setting non-blocking stdout pipe for CallyardNotifier".to_string(),
                )));
            }
            if let Some(ref s) = stderr_pipe
                && !set_fd_nonblocking(s.as_raw_fd())
            {
                kill_notify_group(child_pid);
                let _ = child.kill();
                let _ = child.wait();
                return Err(NotifyExecFailure::Error(NotifyError::ExecutionFailed(
                    "failed setting non-blocking stderr pipe for CallyardNotifier".to_string(),
                )));
            }
        }

        let hard_deadline = Instant::now() + hard_timeout;
        let mut stdout_bytes = Vec::new();
        let mut stderr_bytes = Vec::new();
        let mut timed_out = false;

        let exit_status = loop {
            drain_notify_pipes(
                &mut stdout_pipe,
                &mut stdout_bytes,
                &mut stderr_pipe,
                &mut stderr_bytes,
                MAX_NOTIFY_OUTPUT_BYTES,
                MAX_IO_PER_TICK,
                hard_deadline,
                hard_deadline
                    .saturating_duration_since(Instant::now())
                    .min(Duration::from_millis(20)),
            );
            match child.try_wait() {
                Ok(Some(st)) => break Some(st),
                Ok(None) => {
                    if Instant::now() >= hard_deadline {
                        timed_out = true;
                        break None;
                    }
                }
                Err(_) => break None,
            }
        };

        kill_notify_group(child_pid);
        if timed_out {
            let _ = child.kill();
            let _ = child.wait();
            drop(stdout_pipe);
            drop(stderr_pipe);
            return Err(NotifyExecFailure::TimedOut);
        }
        let Some(status) = exit_status else {
            let _ = child.kill();
            let _ = child.wait();
            drop(stdout_pipe);
            drop(stderr_pipe);
            return Err(NotifyExecFailure::Error(NotifyError::ExecutionFailed(
                "failed waiting for CallyardNotifier exit".to_string(),
            )));
        };

        // Short bounded grace drain (<= 50 ms) after exit so normal JSON finishes flushing while
        // inherited stdout/stderr FDs in a detached descendant can NEVER block (`R4-M5`)!
        let grace_deadline = hard_deadline.min(Instant::now() + Duration::from_millis(50));
        while (stdout_pipe.is_some() || stderr_pipe.is_some()) && Instant::now() < grace_deadline {
            let rem = grace_deadline
                .saturating_duration_since(Instant::now())
                .min(Duration::from_millis(10));
            drain_notify_pipes(
                &mut stdout_pipe,
                &mut stdout_bytes,
                &mut stderr_pipe,
                &mut stderr_bytes,
                MAX_NOTIFY_OUTPUT_BYTES,
                MAX_IO_PER_TICK,
                grace_deadline,
                rem,
            );
        }
        drop(stdout_pipe);
        drop(stderr_pipe);

        Ok((status, stdout_bytes, stderr_bytes))
    }

    /// Runs an OOB confirmation prompt bounded by an explicit hard Rust-side subprocess timeout
    /// (`R2-L3`, `R4-M5`).
    pub fn prompt_confirmation_with_timeout(
        &self,
        notice: &ConfirmationNotice,
        hard_timeout: Duration,
    ) -> ConfirmationOutcome {
        let argv = self.build_confirm_argv(notice);
        match self.run_bounded_exec(&argv, hard_timeout) {
            Ok((status, stdout_bytes, stderr_bytes)) => {
                if !status.success() {
                    return ConfirmationOutcome::Unavailable(
                        String::from_utf8_lossy(&stderr_bytes).trim().to_string(),
                    );
                }
                Self::parse_confirm_response(&String::from_utf8_lossy(&stdout_bytes), notice)
            }
            Err(NotifyExecFailure::TimedOut) => ConfirmationOutcome::TimedOut,
            Err(NotifyExecFailure::Error(err)) => ConfirmationOutcome::Unavailable(err.to_string()),
        }
    }
}

enum NotifyExecFailure {
    TimedOut,
    Error(NotifyError),
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn set_fd_nonblocking(fd: libc::c_int) -> bool {
    // SAFETY: valid open pipe descriptor owned by this process.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        flags >= 0 && libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) >= 0
    }
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn kill_notify_group(leader_pid: u32) {
    if let Ok(pgid) = libc::pid_t::try_from(leader_pid)
        && pgid > 1
    {
        // SAFETY: child spawned in its own process group (`process_group(0)`).
        unsafe {
            libc::kill(-pgid, libc::SIGKILL);
        }
    }
}

#[cfg(not(unix))]
fn kill_notify_group(_leader_pid: u32) {}

#[allow(unsafe_code, clippy::too_many_arguments)]
fn drain_notify_pipes<R1: Read + AsRawFd, R2: Read + AsRawFd>(
    stdout_pipe: &mut Option<R1>,
    stdout_kept: &mut Vec<u8>,
    stderr_pipe: &mut Option<R2>,
    stderr_kept: &mut Vec<u8>,
    cap: usize,
    max_per_tick: usize,
    deadline: Instant,
    wait_budget: Duration,
) {
    #[cfg(unix)]
    {
        let mut pfds = [libc::pollfd {
            fd: -1,
            events: 0,
            revents: 0,
        }; 2];
        let mut nfds = 0usize;
        if let Some(ref s) = *stdout_pipe {
            pfds[nfds] = libc::pollfd {
                fd: s.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            nfds += 1;
        }
        if let Some(ref s) = *stderr_pipe {
            pfds[nfds] = libc::pollfd {
                fd: s.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            nfds += 1;
        }
        let timeout_ms = i32::try_from(wait_budget.as_millis())
            .unwrap_or(10)
            .clamp(0, 50);
        if nfds > 0 {
            // SAFETY: `pfds` contains `nfds <= 2` valid open pipe descriptors.
            unsafe {
                let _ = libc::poll(
                    pfds.as_mut_ptr(),
                    libc::nfds_t::try_from(nfds).unwrap_or(0),
                    timeout_ms,
                );
            }
        } else if timeout_ms > 0 {
            std::thread::sleep(wait_budget);
        }
    }

    drain_single_notify_pipe(stdout_pipe, stdout_kept, cap, max_per_tick, deadline);
    drain_single_notify_pipe(stderr_pipe, stderr_kept, cap, max_per_tick, deadline);
}

fn drain_single_notify_pipe<R: Read>(
    pipe_opt: &mut Option<R>,
    kept: &mut Vec<u8>,
    cap: usize,
    max_per_tick: usize,
    deadline: Instant,
) {
    let Some(mut r) = pipe_opt.take() else {
        return;
    };
    let mut buf = [0u8; 4096];
    let mut keep = true;
    let mut drained = 0usize;
    while drained < max_per_tick && Instant::now() < deadline {
        let max_read = (max_per_tick - drained).min(buf.len());
        match r.read(&mut buf[..max_read]) {
            Ok(0) => {
                keep = false;
                break;
            }
            Ok(n) => {
                drained = drained.saturating_add(n);
                if kept.len() < cap {
                    let take = (cap - kept.len()).min(n);
                    kept.extend_from_slice(&buf[..take]);
                }
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(_) => {
                keep = false;
                break;
            }
        }
    }
    if keep {
        *pipe_opt = Some(r);
    }
}

impl NotifierBackend for MacOsSwiftNotifier {
    fn send_alert(&self, alert: &BasicAlert) -> Result<(), NotifyError> {
        let argv = self.build_alert_argv(alert);
        match self.run_bounded_exec(&argv, Duration::from_secs(10)) {
            Ok((status, _, stderr_bytes)) => {
                if !status.success() {
                    return Err(NotifyError::ExecutionFailed(
                        String::from_utf8_lossy(&stderr_bytes).trim().to_string(),
                    ));
                }
                Ok(())
            }
            Err(NotifyExecFailure::TimedOut) => Err(NotifyError::ExecutionFailed(
                "CallyardNotifier alert subprocess timed out after 10s".to_string(),
            )),
            Err(NotifyExecFailure::Error(err)) => Err(err),
        }
    }

    fn prompt_confirmation(&self, notice: &ConfirmationNotice) -> ConfirmationOutcome {
        let hard_timeout =
            std::time::Duration::from_secs(notice.timeout_secs.clamp(5, 300).saturating_add(10));
        self.prompt_confirmation_with_timeout(notice, hard_timeout)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_temporary_bundle_paths_per_adr_0011() {
        for bad in [
            "/tmp/CallyardNotifier.app",
            "/private/tmp/CallyardNotifier.app",
            "/var/tmp/CallyardNotifier.app",
            "/var/folders/ab/cd/T/CallyardNotifier.app",
            "/private/var/folders/ab/cd/T/CallyardNotifier.app",
            "/Users/example/../../../tmp/CallyardNotifier.app",
        ] {
            assert!(
                matches!(
                    MacOsSwiftNotifier::new(PathBuf::from(bad), AlertSoundPolicy::SystemDefault),
                    Err(NotifyError::UnsafeTempBundlePath(_))
                ),
                "temp path `{bad}` must be refused"
            );
        }

        // Symlink located outside `/tmp` pointing INTO `/tmp` MUST also be refused (`Low #9`).
        let link_parent = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(format!(
                "callyard-notify-symlink-test-{}",
                std::process::id()
            ));
        let _ = std::fs::remove_dir_all(&link_parent);
        std::fs::create_dir_all(&link_parent).expect("create test dir");
        let symlink_path = link_parent.join("link-to-tmp");
        std::os::unix::fs::symlink("/tmp", &symlink_path).expect("symlink to /tmp");
        let symlink_bundle = symlink_path.join("CallyardNotifier.app");
        assert!(
            matches!(
                MacOsSwiftNotifier::new(symlink_bundle, AlertSoundPolicy::SystemDefault),
                Err(NotifyError::UnsafeTempBundlePath(_))
            ),
            "symlink resolving into `/tmp` must be refused"
        );
        let _ = std::fs::remove_dir_all(&link_parent);

        assert!(
            MacOsSwiftNotifier::new(
                PathBuf::from("/Users/example/.local/share/callyard/CallyardNotifier.app"),
                AlertSoundPolicy::Named("Glass.aiff".to_string()),
            )
            .is_ok()
        );

        // `CustomPath` preserves the full path string instead of dropping directory components (`Low #10`).
        let custom =
            AlertSoundPolicy::CustomPath(PathBuf::from("/Users/example/sounds/chime.aiff"));
        assert_eq!(custom.as_cli_arg(), "/Users/example/sounds/chime.aiff");
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn builds_safe_fixed_execve_argv_and_verifies_confirmation_binding() {
        let notifier = MacOsSwiftNotifier::new(
            PathBuf::from("/Users/example/.local/share/callyard/CallyardNotifier.app"),
            AlertSoundPolicy::Named("Ping.aiff".to_string()),
        )
        .expect("valid bundle path");

        // Shell metacharacters stay pure argv strings (never interpolated into a shell).
        let alert = BasicAlert {
            alert_id: "alrt-1".to_string(),
            title: "Alert $(whoami)".to_string(),
            body: "body `id`; rm -rf /".to_string(),
            urgency: AlertUrgency::Urgent,
            sound: AlertSoundPolicy::Silent,
        };
        let argv = notifier.build_alert_argv(&alert);
        assert_eq!(argv[0], "notify");
        assert!(argv.contains(&"timeSensitive".to_string()));
        assert!(argv.contains(&"none".to_string()));
        assert!(argv.contains(&"body `id`; rm -rf /".to_string()));

        let notice = ConfirmationNotice {
            confirmation_id: "cfm-abc123".to_string(),
            action_kind: "event_cmd_add".to_string(),
            binding_sha256: "deadbeef0011".to_string(),
            summary: "add event command $(touch /tmp/pwn)".to_string(),
            timeout_secs: 45,
        };
        let c_argv = notifier.build_confirm_argv(&notice);
        assert_eq!(c_argv[0], "confirm");
        assert!(c_argv.contains(&"Ping.aiff".to_string()));
        assert!(c_argv.contains(&"deadbeef0011".to_string()));

        // Matching binding approves; tampered binding or mismatched ID fails closed!
        let ok_json = r#"{"confirmationId":"cfm-abc123","bindingSha256":"deadbeef0011","decision":"approved"}"#;
        assert_eq!(
            MacOsSwiftNotifier::parse_confirm_response(ok_json, &notice),
            ConfirmationOutcome::Approved {
                confirmation_id: "cfm-abc123".to_string(),
                binding_sha256: "deadbeef0011".to_string(),
            }
        );

        let bad_binding = r#"{"confirmationId":"cfm-abc123","bindingSha256":"tampered9999","decision":"approved"}"#;
        assert!(matches!(
            MacOsSwiftNotifier::parse_confirm_response(bad_binding, &notice),
            ConfirmationOutcome::Unavailable(_)
        ));

        let denied =
            r#"{"confirmationId":"cfm-abc123","bindingSha256":"deadbeef0011","decision":"denied"}"#;
        assert_eq!(
            MacOsSwiftNotifier::parse_confirm_response(denied, &notice),
            ConfirmationOutcome::Denied
        );

        let timeout = r#"{"confirmationId":"cfm-abc123","bindingSha256":"deadbeef0011","decision":"timeout"}"#;
        assert_eq!(
            MacOsSwiftNotifier::parse_confirm_response(timeout, &notice),
            ConfirmationOutcome::TimedOut
        );

        // Hard Rust-side subprocess timeout kills a hung notifier executable promptly (`R2-L3`, `R3-L2`).
        let fake_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(format!(
                "callyard-notify-timeout-test-{}",
                std::process::id()
            ));
        let _ = std::fs::remove_dir_all(&fake_root);
        let fake_app = fake_root.join("CallyardNotifier.app");
        let macos_dir = fake_app.join("Contents/MacOS");
        std::fs::create_dir_all(&macos_dir).expect("mkdir fake app");
        let hung_exe = macos_dir.join("CallyardNotifier");
        std::fs::write(&hung_exe, "#!/bin/sh\nsleep 30\n").expect("write hung exe");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&hung_exe, std::fs::Permissions::from_mode(0o700))
                .expect("chmod 0700");
        }
        let hung_notifier =
            MacOsSwiftNotifier::new(fake_app, AlertSoundPolicy::SystemDefault).expect("notifier");
        let t0 = std::time::Instant::now();
        let outcome = hung_notifier
            .prompt_confirmation_with_timeout(&notice, std::time::Duration::from_millis(200));
        assert_eq!(outcome, ConfirmationOutcome::TimedOut);
        assert!(
            t0.elapsed() < std::time::Duration::from_secs(2),
            "hung notifier must be killed promptly (took {:?})",
            t0.elapsed()
        );

        // Inherited stdout FD held by a `setsid()` grandchild MUST NOT block after child exits (`R4-M5`).
        let pidfile = fake_root.join("gc.pid");
        let pidfile_lit = serde_json::to_string(&pidfile.to_string_lossy().into_owned()).unwrap();
        let gc_script = format!(
            "#!/usr/bin/env python3\nimport json, subprocess\np = subprocess.Popen(['/bin/sleep', '30'], start_new_session=True)\nopen({pidfile_lit}, 'w').write(str(p.pid))\nprint(json.dumps({{'confirmationId': 'cfm-abc123', 'bindingSha256': 'deadbeef0011', 'decision': 'approved'}}), flush=True)\n"
        );
        std::fs::write(&hung_exe, gc_script).expect("write gc exe");
        let t_gc = std::time::Instant::now();
        let gc_outcome = hung_notifier
            .prompt_confirmation_with_timeout(&notice, std::time::Duration::from_secs(5));
        assert_eq!(
            gc_outcome,
            ConfirmationOutcome::Approved {
                confirmation_id: "cfm-abc123".to_string(),
                binding_sha256: "deadbeef0011".to_string(),
            }
        );
        assert!(
            t_gc.elapsed() < std::time::Duration::from_secs(2),
            "setsid grandchild holding stdout must not block notifier return (took {:?})",
            t_gc.elapsed()
        );
        if let Ok(raw) = std::fs::read_to_string(&pidfile)
            && let Ok(pid) = raw.trim().parse::<i32>()
            && pid > 1
        {
            let _ = Command::new("/bin/kill")
                .args(["-9", &pid.to_string()])
                .status();
        }
        let _ = std::fs::remove_dir_all(&fake_root);
    }
}
